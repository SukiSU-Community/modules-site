import {
  CONFIG,
  url,
  IS_API_CONFIGURED,
  IS_TURNSTILE_CONFIGURED,
  IS_UID_VERIFY_ON,
} from "./config.js";
import { normalizeEditsView } from "./coedit-model.js";

export class BackendError extends Error {
  constructor(kind, message, detail, extra) {
    super(message);
    this.name = "BackendError";
    this.kind = kind; // 'not-configured' | 'network' | 'rejected' | 'bad-response'
    this.detail = detail || "";
    // 后端回的机器可读码，与由此判出的归属（'you' 改包 / 'us' 改服务 / 'both' / 'unknown'）。
    // 放这儿是因为 app.js 的失败格要说清「这一句该谁去修」，而不是因为它好取。
    this.code = extra && typeof extra.code === "string" ? extra.code : "";
    this.owner = (extra && extra.owner) || "unknown";
    // 实际 HTTP 状态码（网络层失败为 0）：仓库导入失败层要区分 429/409/5xx 与一次性票据错误，
    // 不能只凭文案猜。backendFailure 统一透传；其余构造点缺省 0。
    this.status = extra && Number.isFinite(Number(extra.status)) ? Number(extra.status) : 0;
  }
}

/** 整包 sha256 的形状：64 位小写十六进制。批量声明里逐枚强制（§16 第 1 句）。 */
export const SHA256_HEX_RE = /^[0-9a-f]{64}$/;

/**
 * 版本代号：非负整数、最长 12 位、无前导零（"0001" 不收）—— 与 Worker 的 VERSION_CODE_RE 逐字一致。
 * 以前前端六处各写各的 `/^\d+$/`（"0001"、"99999999999999999999" 都能过前端这一格），
 * 到后端才被 400 拒掉；现在全站只认这一条正则。
 */
export const VERSION_CODE_RE = /^(0|[1-9][0-9]{0,11})$/;

// /check 的四种 status，以及对应的界面提示。
// 这个端点任何情况都返回 HTTP 200，客户端只读 status，不看状态码。
export const CHECK_STATUS = {
  new: {
    tone: "ok",
    label: "新模块",
  title: "新模块，索引中尚无记录",
  hint: "可以上传。审核通过后即可在管理器中搜索到该模块。",
  },
  version_update: {
    tone: "ok",
    label: "可更新",
    title: "已有同名模块，本次为更新版本",
    // 这句曾经写「不会被自动合进索引 —— 本站只有机器审核，没有人可以签它进来」，那是**假话**：
    // 版本更新走的是与首投同一套机器判据，过了就自动进索引。四个键与四档语义不动（App 在读），
    // 只有这句陈述改成真的 —— 否则页面在教用户「更新永远进不去」，而它其实进得去。
    hint: "可以上传。版本更新与首次上传使用同一套自动判据，通过后进入索引。",
  },
  recorded: {
    tone: "muted",
    label: "已收录",
    title: "该模块已收录，无需重复上传",
    hint: "索引中已存在该 ID，且线上版本不低于本次提交。",
  },
  unknown: {
    tone: "muted",
    label: "无法确认",
    title: "无法确认是否已收录",
    hint: "服务端查询失败（网络异常或索引不可用）。可以继续上传。",
  },
};

const NETWORK_HINT =
  "无法连接服务端：可能是网络异常，也可能是服务端暂时不可用。请稍后重试。";

// 只读 GET JSON 请求的统一超时：后台读取与互动请求分档，这里给 10 秒。
// 上传走 XHR，单独在 submitContribution 里设超时。
const READ_TIMEOUT_MS = 10000;

// 上传整套包的超时：大包 + 后端多次 GitHub API 往返，留 180 秒；到点 abort，不让界面永久转圈。
const SUBMIT_TIMEOUT_MS = 180000;

/* ==========================================================================
 * Task G（计划 §14）：公共投影静态快照 data/pub/* 与 /check 本地推导
 *
 * 原则「读走静态、写才走 Worker」：归属台账、我的模块、进度、举报队列、评论、共建、
 * 合并索引等公共只读数据，由 Worker 导出器（contrib/worker/src/pub-export.ts，Task F）
 * 汇总到 modules-repo 的 json/pub/，tools/sync-module-data.mjs 按 manifest 增量同步到
 * 本站 public/data/pub/，Pages 当普通静态资源托管（不耗 Worker / Functions 额度）。
 *
 * 本块只负责：
 *   ① fetchPub 读静态 JSON（404 / 非 JSON / 网络失败一律 null，由调用方回落 Worker）；
 *   ② parseIndexVersionMap / classifyCheckStatus —— 与 Worker parseIndex/classifyStatus
 *      逐字同规则的纯函数（selftest 用同一组样本做一致性对照）；
 *   ③ ownership 快照（单文件或 8MiB 分片指针）加载与 update_eligible 宽松推导。
 *
 * 快照只做前端展示与早期拦截；提交闸门、会话校验、归属冲突等权威判定仍实时查 Worker。
 * ========================================================================== */

const PUB_TIMEOUT_MS = 10000;
// 同一页面会话内对「索引原始 JSON / ownership 快照」的内存去重窗口：
// 静态文件本身还有 _headers 的 60~300s 浏览器缓存，这里再挡住同一次操作里的重复读取。
const PUB_SNAPSHOT_TTL_MS = 60000;
// 快照拉取失败后的短退避：避免一次静态故障在批量查重里对同一文件连打十几次。
const PUB_FAILURE_TTL_MS = 15000;

/** data/pub/ 下静态文件的同源地址；node 自测无 location 时退回相对路径字符串。 */
function pubUrl(rel) {
  const clean = String(rel || "").replace(/^\/+/, "");
  const base = "data/pub/";
  try {
    if (typeof location !== "undefined" && location.href) return new URL(base + clean, location.href).href;
  } catch {
    /* 解析不了就用相对路径 */
  }
  return base + clean;
}

/**
 * 读一个公共投影静态文件（相对 data/pub/ 的路径，如 "comments/demo.json"）。
 * 成功返回解析后的对象；任何失败（网络 / 超时 / 404 / 非 2xx / 坏 JSON）都返回 null，
 * 不抛错 —— 调用方据此静默回落原 Worker 端点。
 * 缓存策略走 readCacheOpts：同源静态文件按 _headers 的 max-age 走浏览器缓存，
 * 跨域（本地调试指向线上）用 no-cache 重新验证。
 */
export async function fetchPub(path) {
  const rel = String(path || "").replace(/^\/+/, "");
  if (!rel) return null;
  const target = pubUrl(rel);
  let res;
  try {
    res = await fetchWithTimeout(
      target,
      { method: "GET", headers: { Accept: "application/json" }, ...readCacheOpts(target) },
      PUB_TIMEOUT_MS
    );
  } catch {
    return null;
  }
  if (!res.ok) return null;
  try {
    return await res.json();
  } catch {
    return null;
  }
}

/** 把导出器分片指针里的 path（完整仓路径 json/pub/ownership/owners-a.json）归一成 data/pub 相对路径。 */
function pubRelFromRef(refPath) {
  let p = String(refPath || "").replace(/\\/g, "/").replace(/^\/+/, "");
  if (p.startsWith("json/pub/")) p = p.slice("json/pub/".length);
  if (!p || p.includes("\0") || p.split("/").some((seg) => seg === "" || seg === "." || seg === "..")) return "";
  return p;
}

// 索引原始 JSON 缓存（保留模块层 versionCode，口径与 Worker parseIndex 一致）。
let indexRawCache = { at: 0, raw: null, failedAt: 0, inflight: null };

async function loadIndexRaw() {
  const now = Date.now();
  if (indexRawCache.raw && now - indexRawCache.at < PUB_SNAPSHOT_TTL_MS) return indexRawCache.raw;
  if (indexRawCache.failedAt && now - indexRawCache.failedAt < PUB_FAILURE_TTL_MS) return null;
  if (indexRawCache.inflight) return indexRawCache.inflight;
  indexRawCache.inflight = (async () => {
    const target = CONFIG.INDEX_URL.trim();
    let raw = null;
    if (target) {
      let res;
      try {
        res = await fetchWithTimeout(target, readCacheOpts(target), READ_TIMEOUT_MS);
        if (res.ok) {
          const json = await res.json();
          if (json && Array.isArray(json.modules)) raw = json;
        }
      } catch {
        raw = null;
      }
    }
    indexRawCache = raw
      ? { at: Date.now(), raw, failedAt: 0, inflight: null }
      : { at: 0, raw: null, failedAt: Date.now(), inflight: null };
    return raw;
  })();
  return indexRawCache.inflight;
}

/** 索引 JSON → id → 最大 versionCode。逐字对齐 Worker parseIndex（含模块顶层 versionCode）。 */
export function parseIndexVersionMap(json) {
  const ids = new Map();
  const modules = json && Array.isArray(json.modules) ? json.modules : [];
  for (const m of modules) {
    const id = m && typeof m.id === "string" ? m.id : null;
    if (!id) continue;
    let best = ids.has(id) ? ids.get(id) : -Infinity;
    const versions = Array.isArray(m.versions) ? m.versions : [];
    for (const v of versions) {
      const vc = Number(v && v.versionCode);
      if (Number.isFinite(vc)) best = Math.max(best, vc);
    }
    // 有些索引把 versionCode 直接放在模块层
    const topVc = Number(m && m.versionCode);
    if (Number.isFinite(topVc)) best = Math.max(best, topVc);
    if (Number.isFinite(best)) ids.set(id, best);
  }
  return ids;
}

/**
 * 四档状态推导，逐字对齐 Worker classifyStatus：
 * 索引缺失 / id 空 / versionCode 非法 → unknown；索引无此 id → new；
 * 提交版本号大于已收录最大版本号 → version_update，否则 recorded。
 */
export function classifyCheckStatus(id, versionCode, ids) {
  if (!ids || !id) return "unknown";
  const vc = Number(versionCode);
  if (versionCode === null || versionCode === undefined || !Number.isFinite(vc)) return "unknown";
  const recorded = ids.get(id);
  if (recorded === undefined) return "new";
  return vc > recorded ? "version_update" : "recorded";
}

// ownership 快照缓存：单文件模式直接用；分片模式先读指针再并行拉分片合并。
let ownershipCache = { at: 0, doc: null, failedAt: 0, inflight: null };

async function loadOwnershipSnapshot() {
  const now = Date.now();
  if (ownershipCache.doc && now - ownershipCache.at < PUB_SNAPSHOT_TTL_MS) return ownershipCache.doc;
  if (ownershipCache.failedAt && now - ownershipCache.failedAt < PUB_FAILURE_TTL_MS) return null;
  if (ownershipCache.inflight) return ownershipCache.inflight;
  ownershipCache.inflight = (async () => {
    const pointer = await fetchPub("ownership.json");
    let doc = null;
    if (pointer && pointer.v === 1) {
      if (pointer.sharded === true && Array.isArray(pointer.shards)) {
        const owners = {};
        const mine = {};
        const subs = {};
        let ok = true;
        await Promise.all(
          pointer.shards.map(async (ref) => {
            const rel = pubRelFromRef(ref && ref.path);
            if (!rel) return;
            const shard = await fetchPub(rel);
            if (!shard || shard.v !== 1 || !shard.kind) {
              ok = false;
              return;
            }
            const bucket = shard.kind === "owners" ? owners : shard.kind === "mine" ? mine : shard.kind === "subs" ? subs : null;
            if (!bucket) return;
            const body = shard[shard.kind];
            if (body && typeof body === "object") Object.assign(bucket, body);
          })
        );
        if (ok) doc = { owners, mine, subs };
      } else if (pointer.owners && typeof pointer.owners === "object") {
        doc = {
          owners: pointer.owners,
          mine: pointer.mine && typeof pointer.mine === "object" ? pointer.mine : {},
          subs: pointer.subs && typeof pointer.subs === "object" ? pointer.subs : {},
        };
      }
    }
    ownershipCache = doc
      ? { at: Date.now(), doc, failedAt: 0, inflight: null }
      : { at: 0, doc: null, failedAt: Date.now(), inflight: null };
    return doc;
  })();
  return ownershipCache.inflight;
}

/**
 * 归属判定，对齐 Worker lookupOwner 成功后的公式：
 *   eligible = ownerUid === uid || !updateJson
 * 静态快照没有 Worker 的 git 历史对账能力：快照有效但 owners 里查不到该 id 时，
 * 按「没有 updateJson 独占声明」的宽松方向判 eligible=true（与对账成功但无 updateJson
 * 同方向，避免误拦合法更新）；权威提交闸门仍在 Worker /submit。
 * 返回 { eligible, reason }；ownership 整体不可用时由调用方决定回落。
 */
function deriveUpdateEligibility(ownership, id, uid) {
  const has = ownership.owners && Object.prototype.hasOwnProperty.call(ownership.owners, id);
  const rec = has ? ownership.owners[id] : null;
  if (!rec) return { eligible: true, reason: "" };
  const ownerUid = String(rec.uid || "");
  const updateJson = typeof rec.updateJson === "string" ? rec.updateJson.trim() : "";
  const eligible = ownerUid === uid || !updateJson;
  return {
    eligible,
    reason: eligible ? "" : "该模块自带更新源（module.prop 的 updateJson），更新版本只接受原作者发布",
  };
}

/**
 * 单枚本地查重。索引快照不可用时返回 null（调用方整问回落 Worker）；
 * 索引可用但需要归属判定、ownership 快照不可用时同样返回 null（保持 Worker 对账口径）。
 * 成功返回与 checkModule 同形的对象，额外带 via:"local"。
 */
async function localCheckOne(id, versionCode, uid) {
  const ids = await loadIndexRaw().then((raw) => (raw ? parseIndexVersionMap(raw) : null));
  if (!ids) return null;
  const status = classifyCheckStatus(id, versionCode, ids);
  let updateEligible = null;
  let updateReason = "";
  const who = String(uid || "").trim();
  if (status === "version_update" && isCoolapkUid(who)) {
    const ownership = await loadOwnershipSnapshot();
    if (!ownership) return null;
    const verdict = deriveUpdateEligibility(ownership, id, who);
    updateEligible = verdict.eligible;
    updateReason = verdict.reason;
  }
  return { status, updateEligible, updateReason, via: "local" };
}

/** 测试专用：清空静态快照内存缓存（selftest 多组 mock 用例之间隔离）。 */
export function __resetPubCachesForTest() {
  indexRawCache = { at: 0, raw: null, failedAt: 0, inflight: null };
  ownershipCache = { at: 0, doc: null, failedAt: 0, inflight: null };
}

/**
 * 单枚查重：`GET /check?id=&versionCode=&uid=` —— §17.6 明写「一字不改」，因为 App 在读它，
 * 而这个端点任何情况都回 HTTP 200、客户端只读 status。批量那一头见下面的 checkModulesBatch。
 *
 * Task G 起优先用同源静态索引 + ownership 快照在本地推导（与 Worker 同规则）；
 * 快照缺失/损坏时才回落下面的 Worker 原端点，返回形状保持不变：
 * `{ status, updateEligible, updateReason }`。
 */
export async function checkModule(id, versionCode, uid) {
  const local = await localCheckOne(id, versionCode, uid);
  if (local) {
    return { status: local.status, updateEligible: local.updateEligible, updateReason: local.updateReason };
  }
  if (!IS_API_CONFIGURED) {
    throw new BackendError("not-configured", "后端地址尚未配置，暂时无法查重。");
  }
  return checkModuleRemote(id, versionCode, uid);
}

async function checkModuleRemote(id, versionCode, uid) {
  const qs = new URLSearchParams({ id, versionCode: String(versionCode) });
  const who = String(uid || "").trim();
  if (who) qs.set("uid", who);
  let res;
  try {
    res = await fetchWithTimeout(
      `${url("/check")}?${qs.toString()}`,
      { method: "GET", headers: { Accept: "application/json" } },
      READ_TIMEOUT_MS
    );
  } catch {
    throw new BackendError("network", NETWORK_HINT);
  }
  let status = "unknown";
  // 归属三态：true / false / null（= 这一问没有答案：没传 uid、不是版本更新、后端没这一格）。
  // 只有后端明确给 true/false 才写进来 —— 缺省留 null，界面上「不知道」与「不行」必须能分开。
  let updateEligible = null;
  let updateReason = "";
  try {
    const json = await res.json();
    if (typeof json.status === "string" && CHECK_STATUS[json.status]) status = json.status;
    if (json.update_eligible === true || json.update_eligible === false) {
      updateEligible = json.update_eligible;
    }
    if (typeof json.reason === "string") updateReason = json.reason;
  } catch {
    status = "unknown";
  }
  return { status, updateEligible, updateReason };
}

/**
 * 提交**一整套**（§17.1：`POST /submit` 里存在名为 `manifest` 的 text field ⇒ 走批量）。
 * 形状逐条对着设计文档 §17.2 / §17.3，一个字段都不许多、一个都不能换形状。
 *
 * 为什么一次动作只发一个请求（而不是像以前那样一枚发一次）：签名串 v2 把绑的对象从
 * 「(模块 id, 整包 sha256) 这一对」换成「这一次上传的整套」，而 `used-nonce` 用过即废 ⇒
 * 签名串只有在**一个请求带整套**时语义才干净。拆成 N 次的话要么第一次就把这串烧掉
 * （后 N-1 次全被当成「这一串已经用过了」拒掉），要么把记账降成一枚一次，那攻击者读到串就能逐枚预占。
 * 这条不是省事，是 §15 写下来的硬约束：「不能只做前端」。
 *
 * 三条规矩各自守一件会静默坏掉的事：
 * ① manifest 排成 FormData 的**第一个 part** —— §17.2：闸前移之后签名串的输入来自这份声明，
 *    解析器若在读到 manifest 之前就看见 file part ⇒ 400 `manifest_late`。FormData 的插入序
 *    就是线上的 part 序（浏览器按 append 顺序编码边界，实测过，见本文件末尾那条注释），
 *    所以这一条在客户端能真做到，不是「应该没问题」。
 * ② 逐枚必须带 sha256，缺一枚就不发请求 —— §16 第 1 句：声明从「顺手上报的元信息」升级成
 *    「判据的输入」，缺声明的批量在服务端是 `manifest_invalid`，而那种失败在页面上完全看不出
 *    是哪一枚没算出来。这里拦的是「已知必然被拒的请求」，不是后端的一条安全闸（判定仍在 Worker）。
 * ③ 一个 `zip` file part 都不缺 —— 少一枚是 `batch_incomplete`（少递），整单拒、零 GitHub 写入。
 *    客户端在发之前就凑不齐，说明这一枚的字节根本还没读进来，那发出去就是白烧一次限流格。
 *
 * ⚠ 线上部署次序（§15「换代次序」）：Worker 先读 v1∪v2 并上线，**前端这份才能切过来** ——
 *   现在这份发给还没接 `manifest` 的后端会失败。失败不是静默的：本函数会原样回 4xx 与 code。
 */
export function submitContribution(batch, { onProgress } = {}) {
  if (!IS_API_CONFIGURED) {
    return Promise.reject(
    new BackendError("not-configured", "后端地址尚未配置：请在 config.js 中填写 API_BASE 后重试。")
    );
  }
  const modules = Array.isArray(batch.modules) ? batch.modules : [];
  if (!modules.length) {
  return Promise.reject(new BackendError("rejected", "本次提交为空：尚未选择任何安装包。"));
  }
  const noSha = modules.filter((m) => !SHA256_HEX_RE.test(String(m.sha256 || "")));
  if (noSha.length) {
    return Promise.reject(
      new BackendError(
        "rejected",
    `有 ${noSha.length} 个模块的整包 sha256 尚未计算完成（${noSha.map((m) => m.id || "（未填写模块 ID）").join("、")}）—— ` +
    "批量上传需逐个模块声明整包校验值；缺少任何一项，服务端都会拒绝整次提交。"
      )
    );
  }
  const noFile = modules.filter((m) => !m.zip);
  if (noFile.length) {
    return Promise.reject(
    new BackendError("rejected", "队列中仍有模块未读取到安装包字节，本次提交无法发出。请重新选择该文件。")
    );
  }

  const form = new FormData();
  // ① manifest 必须是第一个 part，早于任何一个 file part。
  form.append("manifest", buildManifest(modules));
  // 共享字段留在顶层，不进 manifest（§17.3）：一次上传只有一个人、一个承诺、一份签名串。
  form.append("uploader", batch.uploader || "");
  form.append(CONFIG.COOLAPK_UID_FIELD, batch.coolapkUid || "");
  form.append("pledge", batch.pledge || "");
  form.append("nonce", batch.nonce || "");
  // Turnstile 预留位：没接入时也是发空字符串，不做任何前端假验证码。
  // 一次 POST 一份令牌 —— 整套一次提交只需要解一次题，比逐枚提交少 N-1 次。
  form.append(CONFIG.TURNSTILE_FIELD, IS_TURNSTILE_CONFIGURED ? batch.turnstile || "" : "");
  // 会话凭据令牌：手里有就带上（这一次不用改签名），没有就发空串（照旧走签名那条路）。
  // 必须排在第一个 file part 之前 —— 与上面那几个共享字段同一条规矩（见 ① 与 manifest_late）。
  form.append("session", batch.session || "");
  // ③ N 个 name="zip" 的 file part，按 manifest 的顺序追加（配对不看顺序、看包内 module.prop
  //   的 id，§17.3；但顺序一致能让失败文案里的「第几枚」对得上用户认得出的那一枚）。
  let totalBytes = 0;
  for (const m of modules) {
    form.append("zip", m.zip, m.zip.name);
    totalBytes += Number(m.zip.size) || 0;
  }

  return new Promise((resolve, reject) => {
    const xhr = new XMLHttpRequest();
    xhr.open("POST", url("/submit"));
    xhr.responseType = "text";
    xhr.timeout = SUBMIT_TIMEOUT_MS;
    // 进度按**这一整套**的字节数走（xhr.upload 给的就是整个请求体的进度），
    // 所以那根条现在说的是这一批，不再假装是一枚。
    xhr.upload.addEventListener("progress", (event) => {
      if (event.lengthComputable && onProgress) onProgress(event.loaded, event.total, totalBytes);
    });
    xhr.addEventListener("load", () => {
      const body = (xhr.responseText || "").trim();
      let json = null;
      try {
        json = JSON.parse(body);
      } catch {
        json = null;
      }
      if (xhr.status >= 200 && xhr.status < 300) {
        if (json && json.ok === true && json.pr) {
          // §17.5：应答是 { ok, pr, modules:[{ id, versionCode, sha256, assetName }] }。
          // `pr` 键名与今天逐字兼容；单枚批量时 `modules` 也有一份 ⇒ 前端只写一条处理路径。
          // 会话令牌随成功应答一起回来（`session` 恒有这个键：签成了是 { token, expiresAt }，
          // 走令牌来的这一笔不重签、是 null）。在这里丢掉它，等于让「90 天免改签名」在页面上
          // 根本不存在 —— 令牌只留在 localStorage 里，从来没有被发出去过。
          resolve({
            pr: json.pr,
            modules: Array.isArray(json.modules) ? json.modules : [],
            session: json.session ?? null,
          });
        } else {
          reject(backendFailure(xhr.status, json, body));
        }
        return;
      }
      reject(backendFailure(xhr.status, json, body));
    });
    xhr.addEventListener("error", () => reject(new BackendError("network", NETWORK_HINT)));
  xhr.addEventListener("abort", () => reject(new BackendError("network", "上传已中断。")));
  xhr.addEventListener("timeout", () => reject(new BackendError("network", "上传超时：服务端在限定时间内没有响应，请稍后重试。")));
    xhr.send(form);
  });
}

/**
 * §17.3 那份 JSON：`{ version:'batch-v1', modules:[{ id, sha256, name, version, versionCode,
 * author, authorCoolapkUrl?, authorGithubUrl?, description, source, repoUrl }] }`。
 * 带 `?` 的两格是作者主页（契约 §2）：选填，没值就不出现（理由见下面那段注释）。
 */
export function buildManifest(modules) {
  // versionCode 必须是非负整数：Number("")/非数字会得到 NaN，JSON 序列化成 null，
  // 到后端才被拒。API 层先把形状兜住，错误归到「你填的包」这一档。
  for (const m of modules) {
    const vc = Number(m.versionCode);
    if (!Number.isInteger(vc) || vc < 0) {
      throw new BackendError("rejected", `模块 ${String(m.id || "?")} 的 versionCode 不是非负整数`);
    }
  }
  return JSON.stringify({
    version: "batch-v1",
    modules: modules.map((m) => ({
      id: String(m.id || "").trim(),
      sha256: String(m.sha256 || "").trim().toLowerCase(),
      name: String(m.name || "").trim(),
      version: String(m.version || "").trim(),
      versionCode: Number(m.versionCode),
      author: String(m.author || ""),
      /* 作者主页两格（契约 §2）**只在有值时出现**，这一点与上面那些固定字段不同：
         Worker 的继承与 owner-lock 是按「请求里给没给」判的（§4 第 2 条）。空串照发会被读成
         「要清空」—— 非归属人清一次就是 403 author_locked，而页面上那句「留空将沿用」
         说的正好相反。所以「空」在这里的意思是**没说**，键直接不出现。 */
      ...(String(m.authorCoolapkUrl || "").trim()
        ? { authorCoolapkUrl: String(m.authorCoolapkUrl).trim() }
        : {}),
      ...(String(m.authorGithubUrl || "").trim()
        ? { authorGithubUrl: String(m.authorGithubUrl).trim() }
        : {}),
      description: String(m.description || ""),
      source: String(m.source || ""),
      // 空串照发：契约 §1 要求「没填就省略键」是索引侧的写法，投稿清单这里固定字段更好对账
      repoUrl: String(m.repoUrl || "").trim(),
    })),
  });
}

/* ------------------------------------------------ §17.4 错误码 → 说人话
   这张表守的是一句很具体的话：**「是你的包的问题」与「是我们的服务的问题」不许混成同一句**。
   两者要用户做的事相反 —— 前者改包/改字段再来一次，后者什么都别改、等站点修好再来一次。
   混起来写过一次：网关没接 CORS 时页面说「提交内容不合法」，用户来回改了半小时字段。
   所以每条带 owner：'you'（这一套里要改的东西）/ 'us'（本站或后端要动的东西）/ 'both'。
   后端没回 code（旧网关的 HTML、纯文本、还没发码的旧部署）时不许编一条原因 ——
   那时只能用服务端原话，并明说是「我们没能把它归到哪一种」。 */
export const SUBMIT_ERROR_TEXT = {
  zip_too_large: {
    owner: "you",
    text: "本次提交中有模块超过服务端提供的单文件上限，服务端在接收数据阶段即拒绝。超限模块已在页面标出：请更换该文件，或将其拆分为单独一次上传。",
  },
  batch_too_large: {
    owner: "you",
    text: "本次提交的总字节数超过服务端提供的整次提交上限。安装包本身没有问题：将本次提交拆成两次上传即可（每次需修改一次签名，只保留容量范围内的模块）。",
  },
  too_many_modules: {
    owner: "you",
    text: "单次上传的模块数量超过服务端提供的上限。请拆分为两次上传，其余安装包可留待下次选择。",
  },
  manifest_invalid: {
    owner: "us",
    text: "服务端无法解析本次提交的结构。该项通常需要本站处理：前端字段结构与后端口径不一致，或后端尚未支持批量提交。无需修改模块包，也无需修改签名串；请把本提示原文发给站点。",
  },
  manifest_late: {
    owner: "us",
    text: "服务端提示提交顺序不符，而前端始终先发送清单、再发送文件。两者不一致时需要本站处理，你无需修改任何内容。",
  },
  batch_incomplete: {
    owner: "you",
    text: "声明的模块集合与实际提交的字节不一致：缺少、多余或重复均会触发此提示，服务端将拒绝整次提交。请先在页面核对队列中的模块数量与各模块 ID，然后重试；若仍然失败，属于前端集合计算错误，请将本提示反馈给站点。",
  },
  install_script_missing: {
    owner: "you",
    text: "包内没有安装脚本（根目录的 customize.sh、install.sh 或 META-INF/com/google/android/update-binary）。最常见的原因是从手机上已安装的模块目录现打的包：模块安装完成后宿主已经把安装脚本删掉了，这种包无法再次安装，站点不会收录。本次未写入 GitHub；请上传作者发布的原始安装包（含安装脚本），不要自行重新打包。",
  },
  sha_mismatch: {
    owner: "you",
    text: "某模块的字节与声明的整包 sha256 不一致，常见原因是选择文件后文件被修改，或下载不完整。请重新选择该模块的文件后重试。若确认文件未变动，则属于前端哈希计算口径与后端不一致，请将本提示一并反馈。",
  },
  proof_used: {
    owner: "you",
    text: "该签名已在服务端登记（使用后即失效）。前端会自动生成新签名：请先将新签名填入酷安并保存，再返回重试；签名未修改时重试将得到同一提示。",
  },
  duplicate_submission: {
    owner: "you",
    text: "该模块的这个版本已收录，且包体校验值与本次完全相同：这是重复提交，不用再交一次。本次未写入 GitHub，签名串也没有失效；若要修正内容，请先升一个版本代号再提交。",
  },
  version_conflict: {
    owner: "you",
    text: "该模块的这个版本代号已被另一份包体占用（索引里的校验值与本次不同）：同一个版本号只能对应一份字节。本次未写入 GitHub，签名串也没有失效；请升一个版本代号后重新提交。",
  },
  submit_in_progress: {
    owner: "you",
    text: "同一模块的这个版本正在另一次提交中（服务端短锁用于防止并发重复投稿）。安装包与签名均无问题：请稍等片刻再重试；若多次出现，请把服务端原始提示反馈给站点。",
  },
  /* ── POST /report（举报入口，下架侧第一步）那九条 ──────────────────────────
     同一条规矩（§17.7）：后端加一个 code，这张表必须同轮加一条，否则页面只能拿一句通用
     文案去糊两种相反的失败。举报这一格最要紧的分别是：
       · 「你引用的那段不在包里」（要他改材料）
       · 「这个包我们读不出来」（要我们补能力）—— 两者的修法完全相反，混一次就是一条
         对具体的人的假结论。
     这一片的应答一律 publicAction:「none」：判定只落一份待办记录，公开索引一个字都没改。
     04 那一屏（举报页）读的就是这张表 —— 后端加一个码而这里少一条，页面就只能拿一句通用文案
     去糊两种相反的失败，所以 tools/selftest.mjs 有一根跨端钉子按后端源码里出现的 code 逐条对账。 */
  not_in_index: {
    owner: "you",
    text: "服务端返回该模块 ID 不在公开索引中，因此没有可下架的条目。举报仅适用于已收录模块：请在模块商店页面确认 ID 完全一致（复制，不要手动输入）。若尚未收录，应走上传流程，而非举报。",
  },
  version_not_in_index: {
    owner: "you",
    text: "填写的版本代号不在该模块的已收录版本中，服务端会列出可用版本。请选择其中一个，或留空：留空时按最新版本判定，并在记录中注明。",
  },
  index_unavailable: {
    owner: "us",
    text: "服务端无法读取公开索引，或该条目缺少可用的 sha256 / zipUrl。此为本站问题，你无需修改任何内容；请稍后重试，若持续出现，请将服务端原始提示反馈给站点。",
  },
  /* 「/submit 没带有效会话」这件事，后端此刻**没有**回 `identity_required` 这个码的
     生产者（worker 的 /session/issue 用 `identity_invalid` 表示「请求本身发得不对」）。
     §17.4 有一条反方向判据：前端表里留着后端永远不会回的码，就等于留一句没人会看到的
     文案，还会把「码表条数」这个读数带偏 —— 所以这里不预埋，等 worker 真回这个码的
     那一天再补（补的时候连同 owner 一起想清楚是哪一侧的事）。 */
  identity_invalid: {
    owner: "us",
    text: "本次请求本身不合法（字段缺失或错误、content-type 不正确、nonce 格式错误）。这与「未携带会话」是两件事，也与安装包无关：请返回身份页重新生成 UID、签名与承诺，再执行核实；无需重新选择安装包。若持续出现，请按本页内容联系站点维护者。",
  },
  /* 下面这三是 POST /session/issue 的三种「没换成令牌」，共同点是**都没开始收包**：
     状态码都落在 4xx，但下一步要做的事完全不同 —— 自己去升等级 / 去酷安把签名改对 /
     等我们修。混成一句「验证失败」就等于把「你等级不够」与「我们这边坏了」说成同一件事。 */
  level_too_low: {
    owner: "you",
    text: "服务端已识别该账号，但等级不足：此入口要求酷安等级 Lv2 及以上。请先在酷安提升等级（此步骤只能由你完成），再返回点击「已完成升级，重新核实」；在此之前请求会被拒绝。等级与令牌无关，签名与安装包均无需修改。",
  },
  session_missing: {
    owner: "us",
    text: "服务端提示本次请求未携带会话令牌。前端在无令牌时不应发出该请求，通常是因为本机凭据丢失，或从较早的标签页发起；与安装包无关。请返回身份页重新核实以获取新令牌；若核实后仍出现，属于前端未携带令牌，请将本页内容反馈给站点。",
  },
  session_invalid: {
    owner: "you",
    text: "服务端已不认可该会话令牌（90 天到期，或在其他位置被作废）。凭据本身未损坏：返回身份页重新核实即可，同一签名仍可使用，无需修改酷安签名，也无需重新选择安装包。",
  },
  body_too_large: {
    owner: "you",
    text: "本次提交的安装包过大（或某字段过长），服务端在接收数据阶段即拒绝，未继续读取。请减少选择数量：一次上传一个，或将本次提交拆成两次（每次需修改一次签名）。",
  },
  rate_limited: {
    owner: "you",
    text: "一小时内可用的核实次数已用尽（额度按 IP 与账号合计）。这与令牌、安装包、签名均无关；请保留本地会话，稍后再次核实，期间无需重新选择安装包。",
  },
  not_owner: {
    owner: "you",
    text: "该模块已被他人收录，仅最初首发该模块的账号可以发布更新版本。整次提交被拒绝，未发生任何 GitHub 写入，签名串也未失效。请确认「上传者酷安 UID」填写的是首发时使用的账号：归属按首发记录中的 UID 判定，更换账号提交同一模块会被视为他人。若该模块确实不属于你，请通过举报流程处理。",
  },
  owner_unknown: {
    owner: "us",
    text: "服务端无法确定该模块的归属（归属记录不可读，提交历史核对也未成功），因此按最严规则拒绝整次提交。这不是安装包的问题：安装包、字段与签名均无需修改，请稍后重试；若持续出现，请按本页内容联系站点维护者。这与「模块不属于你」是两件事，请勿通过更换 UID 规避。",
  },
  bad_repo_url: {
    owner: "you",
    text: "「源码仓库」字段格式不合法。仅接受 https://github.com/<owner>/<repo>（恰好两段，不包含 /tree、/releases 等后缀，也不会自动补全协议）。请将地址改为该格式后重试：来源字段保持不变，无需重新选择安装包；本次请求在接收数据前即被拒绝。",
  },
  repo_locked: {
    owner: "you",
    text: "「源码仓库」只能由模块归属人设置或修改。你不是该模块的归属人，整次提交被拒绝。可选处理：① 将仓库字段留空（留空时沿用索引中作者已登记的地址，不影响提交）；② 使用最初首发该模块的账号提交。请勿通过更换 UID 规避：归属按首发记录中的账号判定。",
  },
  // 作者主页那两格（契约 §2 / §3.3）：与仓库那条同一种「字段形状 / 归属」失败，
  // 但说的对象不同 —— 这两格是上传者替作者写的声明，写错了被拒的是声明，不是包。
  bad_author_coolapk_url: {
    owner: "you",
    text: "作者酷安主页必须为 https://www.coolapk.com/u/<4–12 位数字>：该字段要求作者的个人主页，而非帖子链接或其他站点。整次提交在接收数据前即被拒绝：请改为该格式后重试，无需重新选择安装包，签名仍然有效。作者没有酷安账号时请将字段留空。",
  },
  bad_author_github_url: {
    owner: "you",
    text: "作者 GitHub 主页必须为 https://github.com/<用户名>：仅一段路径，不是仓库地址（/owner/repo 两段会被拒绝），也不包含 ?tab=repositories 之类后缀。整次提交在接收数据前即被拒绝：请改为该格式后重试，无需重新选择安装包。作者没有 GitHub 账号时请将字段留空。",
  },
  author_locked: {
    owner: "you",
    text: "作者主页只能由模块归属人设置或修改：该模块已登记作者主页，而你不是其归属人（归属按首发上传记录的酷安 UID 判定），整次提交被拒绝。可选处理：① 将两个字段留空（留空时沿用索引中已登记的版本，不影响提交）；② 使用最初首发该模块的账号提交。请勿通过更换 UID 规避。",
  },
  no_evidence_cited: {
    owner: "you",
    text: "该举报未成立：逐字门槛要求引用安装包中的实际字节，而本次没有可定位的引用（截图、转述、自行描述均不算）。请将需要指控的那一行从安装包中原样复制后重试。",
  },
  evidence_not_in_package: {
    owner: "you",
    text: "与安装包内容不符：服务端已读取该归档的每个条目，你引用的字节不在其中。请从安装包中原样复制该行（修改过的文本、全角与半角标点差异、被换行拆分的行均不算逐字）。该记录不会作为对作者的指控。",
  },
  package_unreadable: {
    owner: "us",
    text: "服务端无法读取该安装包（存在无法解压的条目，或归档获取失败）。这并非材料问题，服务端不会在此情况下判定「不在包内」。该举报已记录为待办，由站点维护者根据记录补充读取能力；你无需修改任何内容。",
  },
  archive_digest_mismatch: {
    owner: "us",
    text: "从归档获取的字节与公开索引中记录的 sha256 不一致，属于索引或归档自身故障，与你提交的材料无关。该举报已记录为待办，由维护者核对该 asset；请稍后重试，或直接反馈给站点。",
  },
  located: {
    owner: "us",
    text: "该举报成立：举报人已通过身份门槛，引用的字节在归档中逐字定位成功。后续处理不在此处：由自动流程写入公示并发起下架 PR；在此之前公开索引未做任何改动。",
  },
  report_record_failed: {
    owner: "us",
    text: "服务端已完成判定，但无法将举报写入记录（内部存储写入失败）。这不视为已受理：判定未落记录即未生效。请重试；若反复出现，请将服务端原始提示反馈给站点。",
  },
  // ↓ 以下四条来自具体请求的通用失败（多个端点共用同一枚码）：归到某一侧后文案才说得清「谁去改」。
  invalid_content_type: {
    owner: "us",
    text: "服务端收到的请求头不是 application/json。前端所有请求都会带这个请求头；出现此提示说明转发层改写了请求头，属于本站问题——无需修改你的文件或签名，请把这一句原样发给站点。",
  },
  invalid_body: {
    owner: "us",
    text: "服务端无法读取本次请求的内容（请求体不是合法 JSON，或字段形状不符合约定）。若是偶发的网络截断，重试一次即可；若反复出现，说明前后端字段口径不一致，属于本站问题，无需修改你的材料，请把这一句原样发给站点。",
  },
  report_config_missing: {
    owner: "us",
    text: "服务端尚未配置举报记账与限流所需的存储，这条举报没有被受理。这是本站的配置问题，你不需要修改任何内容；请把这一句原样发给站点。",
  },
  report_rate_limited: {
    owner: "you",
    text: "举报太频繁：同一 IP 每小时可提交的举报条数，或同一酷安 UID 每小时可提交的条数已达上限（与上传的 5 次/小时是两根独立的桶，互不占用）。请把要指控的多枚证据合并成一条举报，或稍后再来。",
  },
};

/**
 * 仓库导入（/repo-import/*，计划 §4.2 / §4.3 / §6.2）专用错误码文案。
 * 与 SUBMIT_ERROR_TEXT 分开两张表：前者是 multipart 投稿主链路的码（selftest 对它做
 * 严格的「前后端同集」反向校验），后者是仓库导入这条新链路的码，由 Task B 后端落地；
 * 后端尚未合入时 selftest 对本表只做「后端一旦出现 /repo-import 就必须全覆盖」的门禁。
 * backendFailure 会先查 SUBMIT_ERROR_TEXT，再回退到本表，因此 showFailure 无需分叉。
 * 通用码（bad_repo_url / rate_limited / invalid_body / invalid_content_type 等）仍在主表。
 */
export const REPO_IMPORT_ERROR_TEXT = {
  session_required: {
    owner: "you",
    text: "仓库导入需要已核实身份的 90 天免签名会话令牌：请先在「身份核实」里完成酷安核实，再回来获取仓库。令牌只保存在本浏览器，不会随仓库地址外发。",
  },
  too_many_tickets: {
    owner: "you",
    text: "仓库导入太频繁：同一酷安账号 30 分钟内最多保留 5 张进行中的票据。请先完成或等待当前导入（后台归档通常只需一两分钟），再发起新的获取。",
  },
  repo_import_disabled: {
    owner: "us",
    text: "服务端暂时没有开启仓库导入（缺少归档所需的密钥或 Actions 配置）。这是本站配置问题，你无需修改仓库地址或任何材料，请稍后再试，或反馈给站点维护者。",
  },
  dispatch_failed: {
    owner: "us",
    text: "后台任务调度失败：服务端没能启动 GitHub Actions 解析任务（GitHub 限流或网络抖动都可能导致）。服务端已回滚本次提交并释放提交锁，票据仍可提交；请点「重试提交」重新发起，若反复出现，请把本提示发给站点维护者。",
  },
  ticket_mismatch: {
    owner: "you",
    text: "提交内容与后台解析出的包内信息不一致（模块 ID 或 versionCode 被改动），或票据已失效。仓库导入的模块信息以 Release 内 module.prop 为准，请重新「从仓库获取」后再提交，不要手动改只读字段。",
  },
  ticket_unreadable: {
    owner: "us",
    text: "暂时没读到后台生成的票据状态文件（GitHub raw 或加速镜像不可达、中间缓存同步延迟，或状态文件还没写出来）。这只表示本页暂未取到回执，不代表导入失败，也不代表已经合并：已受理的解析或归档可能仍在后台进行，不会因为这次读取失败而重复发起。请稍后点「继续查询进度」重试，或在右上角头像菜单的「上传记录」查看；也可以直接访问 modules-repo 仓库的 import-<票据> 分支确认。",
  },
  asset_changed: {
    owner: "you",
    text: "归档时发现 Release 资产的校验值与解析时不一致：该资产在你选择之后被重新上传或替换了。本次导入已中止且不会创建 PR，请重新获取该仓库的最新候选后再提交。",
  },
  plan_expired: {
    owner: "you",
    text: "这张导入票据已过期或已被处理（票据有效期约 30 分钟，归档计划也可能已结算）。请重新「从仓库获取」并选择候选包。",
  },
  /* —— Worker Task B 落地后（contrib/worker/src/repo-import.ts）实际会回的票据/候选码 —— */
  ticket_not_found: {
    owner: "you",
    text: "服务端找不到这张导入票据：它可能已过期（约 30 分钟）、已被清理，或页面停留太久。请重新「从仓库获取」。",
  },
  ticket_forbidden: {
    owner: "you",
    text: "这张票据不属于当前登录的酷安 UID（发起获取时的身份与现在不一致）。请用同一酷安账号的会话令牌重新获取。",
  },
  ticket_submitted: {
    owner: "you",
    text: "这张票据已经提交过或已完结，不能重复提交或再改选候选。如需重新导入，请移除该卡片后重新「从仓库获取」。",
  },
  ticket_not_ready: {
    owner: "you",
    text: "后台解析还没完成（状态尚未到 ready）。请稍等片刻后重新点击提交；若长时间无进展，请重新获取候选。",
  },
  ticket_status_invalid: {
    owner: "us",
    text: "后台写出的状态文件内容不完整或格式不正确（缺少模块 ID、版本代号或校验值等）。这是后台任务的问题，请稍后重新获取；若反复出现请反馈站点维护者。",
  },
  bad_asset: {
    owner: "you",
    text: "所选 Release 资产不合法：必须是带 releaseId / assetId 的 .zip 资产。请在候选列表里重新选择一个模块 ZIP。",
  },
  bad_request: {
    owner: "us",
    text: "服务端收到的仓库导入请求格式不正确（通常是后台 Actions 回调参数问题）。如在页面上看到此提示，请把票据号与本页信息反馈给站点维护者。",
  },
};

/**
 * 把服务端的失败分成三格：你的包 / 我们的服务 / 说不清。
 * 归类只认后端回的 code（机器可读），中文文案原样跟着显示，**不在这里改写它**。
 *
 * 403 不单独兜一条「大概是被归属闸拒了」：这一族在表里已经有自己的码
 * （`not_owner` = 确实不是你的 / `owner_unknown` = 查不出来、fail-closed），
 * 两个码说的是完全不同的两件事，凭状态码猜一个等于把「我们查不出来」说成「你不是本人」。
 * 表外的 403 就照 serviceSideHint 说「拒了但没归到哪一种」，那是实话。
 */
function backendFailure(status, json, body, scene = "upload") {
  const code = json && typeof json.code === "string" ? json.code : "";
  // 主表（multipart 投稿/举报/身份等）优先；仓库导入专用码回退到 REPO_IMPORT_ERROR_TEXT。
  const known = SUBMIT_ERROR_TEXT[code] || REPO_IMPORT_ERROR_TEXT[code];
  const reason = (json && readReason(json)) || stripHtml(body) || "";
  const detail = known ? known.text : serviceSideHint(status, reason, scene);
  return new BackendError(
    "rejected",
    `${detail}${reason ? `。服务端原话：「${reason}」` : `（HTTP ${status}，服务端未提供原因）`}`,
    body,
    { code, owner: known ? known.owner : status >= 500 ? "us" : "unknown", status }
  );
}

/**
 * 没有 code 时**不许替用户猜原因**：按 HTTP 段说是哪一侧的问题，剩下的交回服务端原话。
 * 文案按场景（upload 投稿 / report 举报 / identity 身份 / 其它）分开写：
 * 以前无论哪个接口都写成「拒绝了本次上传」，于是举报页上的 403 会告诉用户「服务端拒绝了本次上传」。
 */
const SCENE_NOUN = {
  upload: "本次上传",
  report: "本次举报",
  identity: "本次身份核实",
  comment: "本次评论",
  edit: "本次资料修改",
  vote: "本次投票",
  repoImport: "本次仓库导入",
};
function serviceSideHint(status, reason, scene = "upload") {
  const noun = SCENE_NOUN[scene] || "本次请求";
  if (status >= 500) {
    return scene === "upload"
      ? "后端自身错误（5xx）。这是本站问题：你的安装包与签名均无需修改，请稍后重试；若持续出现，请将本提示反馈给站点。"
      : `后端自身错误（5xx）。这是本站问题：${noun}的材料无需修改，请稍后重试；若持续出现，请将本提示反馈给站点。`;
  }
  if (reason) return `服务端拒绝了${noun}，但该错误未能归入具体类别。`;
  return `服务端拒绝了${noun}。`;
}

/**
 * GET /reports（举报队列的读数）。
 *
 * 返回 `null` 的意思是「这一格现在没有可信的数」—— 后端没配、网络失败、HTTP 非 2xx、
 * 以及后端自己回 `available:false`（定时器还没跑过第一轮 / 那一格读不懂 / 不是定时器写的）
 * 全归到这里来。调用方拿 null 就**什么都不显示**。
 *
 * 为什么这里不许兜一个 0：这一格的用处是让人看出「自动下架那条链还在动」。
 * 一个假的 0 与一个真的空在页面上长得一模一样，于是它把「下架停住了」伪装成「没人被举报」。
 * 数字的来源只有那一定时器（`by` 不是它就整格作废），这条链上没有第二个能写它的人。
 */
/**
 * 举报队列读数解析（静态 reports.json 与 Worker GET /reports 共用同一套严格校验）。
 * 任何一格不合法都返回 null：这一页宁可少说一句，也不把「我们不知道」说成一个数。
 */
export function parseReportQueue(json) {
  if (!json || json.available !== true) return null;
  // 来源与版本也在这儿认一遍：后端 reportQueueStats 已经挡过一次，但这一格要写进一个
  // 对公众的页面 —— 万一后端那层校验哪天漂了，页面不该跟着把一个来路不明的数显示成结论。
  if (json.schema !== "sukisu-report-queue-v1" || json.by !== "ledger-cron") return null;
  const n = (v) => (Number.isInteger(Number(v)) && Number(v) >= 0 ? Number(v) : null);
  const artifacts = n(json.artifacts);
  const reports = n(json.reports);
  // 两个数缺任何一个都不显示：这一页宁可少说一句，也不把「我们不知道」说成一个数。
  if (artifacts === null || reports === null) return null;
  return {
    artifacts,
    reports,
    opened: n(json.opened) ?? 0,
    at: typeof json.at === "string" ? json.at : "",
    pr: typeof json.pr === "string" ? json.pr : "",
    truncated: json.truncated === true,
  };
}

/**
 * 举报队列计数（Task G）：优先读 Actions 同步的公共投影 data/pub/reports.json
 * （Worker 导出器每 10~15 分钟写一次，静态资源不耗 Worker 额度）；
 * 静态文件缺失 / 校验不过时回落 Worker GET /reports（原端点保留兜底）。
 * 任何失败都返回 null（页面按「暂时读不到」处理），不抛错。
 */
export async function fetchReportQueue() {
  const staticParsed = parseReportQueue(await fetchPub("reports.json"));
  if (staticParsed) return staticParsed;
  return fetchReportQueueRemote();
}

async function fetchReportQueueRemote() {
  if (!IS_API_CONFIGURED) return null;
  let json = null;
  try {
    const res = await fetchWithTimeout(url("/reports"), { method: "GET", headers: { Accept: "application/json" } }, READ_TIMEOUT_MS);
    if (!res.ok) return null;
    json = await res.json();
  } catch {
    return null;
  }
  return parseReportQueue(json);
}

/**
 * POST /report（04 那一屏的举报）。成功形状：
 * `{ ok, established, verdict, owner, reportId, publicAction, nextStep }` —— 判定成立与否都在 200 里，
 * 因为「不成立」不是请求失败，而是一条要如实展示的结论（把不成立报成 HTTP 4xx 会让人以为没提交成功）。
 * 失败那一侧照走 `backendFailure`：那九个码各有一条人话，而这里最要不得的两种失败
 * （「你引用的那段不在包里」要他改材料 / 「这个包我们读不出来」要我们补能力）修法相反。
 *
 * 这一发会消耗服务端的一次实名额度，也可能烧掉你填进酷安签名的那一串（受理之后才烧，
 * 判「我们读不出」那一档不烧）—— 所以调用方必须先把签名串的来源逐字确认过：
 * 被举报 id、索引里那一版的 sha256、nonce，三者任一不对，签名就对不上。
 */
export async function reportModule(body) {
  if (!IS_API_CONFIGURED) {
  throw new BackendError("not-configured", "后端地址尚未配置：请在 config.js 中填写 API_BASE 后再举报。");
  }
  let res;
  let text = "";
  try {
    res = await fetchWithTimeout(
      url("/report"),
      {
        method: "POST",
        headers: { "content-type": "application/json", Accept: "application/json" },
        body: JSON.stringify(body),
      },
      READ_TIMEOUT_MS
    );
    text = await res.text();
  } catch {
    throw new BackendError("network", NETWORK_HINT);
  }
  let json = null;
  try {
    json = JSON.parse(text);
  } catch {
    json = null;
  }
  if (!res.ok) throw backendFailure(res.status, json, text, "report");
  return json;
}

/**
 * 批量查重（§17.6）：`POST /check` 收 `{ modules:[{ id, versionCode, uid? }] }`
 * ⇒ `{ results:[{ id, status, update_eligible, reason }] }`，`status` 沿用今天那四个值。
 * 上面那条 `GET /check` 一字没动 —— App 在读它。
 *
 * `uid` 是**每枚可选**的（后端按枚判）：带上它，`status === "version_update"` 的那几枚才会
 * 多回一格归属判断。为什么非要在这里带上：这条路是「一批包解析完就一次问完」的入口，
 * 而归属闸要的正是每一枚的归属 —— 不带的话，批量回来的 `updateEligible` 全是 null，
 * 上传页那张「这不是你的模块」的闸对这条路就是空的，用户会填完一整页、烧完一次签名，
 * 最后被 `/submit` 的 403 打回来。
 *
 * 读回来的形状逐条判过才认：非 2xx、不是 JSON、results 不是数组、status 不在那四个值里，
 * 任何一种都算「这一档没判成」而不是「没重复」。失效方向必须是**不拦**：
 * 把「读不懂」说成「已被上传过」，就是把一个查不到的东西说成查到了。
 * 逐枚落状态用 `single` 那条路兜底（上面那个端点今天就在跑），所以后端还没上批量这一条时
 * 这里退回逐枚 GET，功能不降级、只是多打几个请求。
 *
 * 返回值从 `statuses: Map<id, status字符串>` 改成 `statuses: Map<key, {status, updateEligible, updateReason}>`（key = `id\0versionCode`，无版本代号时为 id）：
 * 归属那一格与 status 属于**同一次判定**，分两个 Map 返回就迟早有一处只读了一个。
 * 调用点只有 app.js 的 runBatchCheck 一处，改形状比给字符串挂属性安全。
 */
export async function checkModulesBatch(modules) {
  if (!IS_API_CONFIGURED) {
  return { statuses: new Map(), why: "后端地址尚未配置，查重未执行；已收录状态暂时无法拦截。", via: "single" };
  }
  const payload = {
    modules: (Array.isArray(modules) ? modules : [])
      .filter((m) => m && String(m.id || "").trim())
      .map((m) => {
        const one = { id: String(m.id).trim(), versionCode: m.versionCode };
        // 只在真有值时带上：`uid: ""` 与「没带」在后端是同一件事，但少带一个键让
        // 「这次请求里有没有问归属」在网络上就能看出来（排障时不用去猜）。
        const who = String(m.uid || "").trim();
        if (who) one.uid = who;
        return one;
      }),
  };
  if (!payload.modules.length) return { statuses: new Map(), why: "", via: "single" };

  // Task G ①：本地推导优先。索引快照可用时，status 完全由静态索引计算（与 Worker 同规则）；
  // 只有 version_update 且带合法 uid 的枚才需要 ownership 快照判归属。
  // 只要有一枚需要归属、而 ownership 快照整体不可用，就整批回落 Worker POST /check，
  // 保持 Worker 的 git 对账与「无法确认归属」口径，不在前端猜。
  const indexRaw = await loadIndexRaw();
  if (indexRaw) {
    const ids = parseIndexVersionMap(indexRaw);
    const rows = payload.modules.map((m) => {
      const status = classifyCheckStatus(m.id, m.versionCode, ids);
      return { m, status, needOwner: status === "version_update" && isCoolapkUid(String(m.uid || "").trim()) };
    });
    const ownership = rows.some((r) => r.needOwner) ? await loadOwnershipSnapshot() : null;
    if (!rows.some((r) => r.needOwner) || ownership) {
      const statuses = new Map();
      for (const row of rows) {
        let updateEligible = null;
        let updateReason = "";
        if (row.needOwner && ownership) {
          const verdict = deriveUpdateEligibility(ownership, row.m.id, String(row.m.uid || "").trim());
          updateEligible = verdict.eligible;
          updateReason = verdict.reason;
        }
        const vc = row.m.versionCode === undefined || row.m.versionCode === null ? "" : String(row.m.versionCode);
        const key = vc !== "" ? `${row.m.id}\u0000${vc}` : row.m.id;
        statuses.set(key, { status: row.status, updateEligible, updateReason });
      }
      return { statuses, why: "", via: "local" };
    }
  }

  // Task G ②：静态索引缺失 / 损坏，或归属快照不可用 → 回落 Worker POST /check（原逻辑不变）。
  try {
    const res = await fetchWithTimeout(
      url("/check"),
      {
        method: "POST",
        headers: { "Content-Type": "application/json", Accept: "application/json" },
        body: JSON.stringify(payload),
      },
      READ_TIMEOUT_MS
    );
    if (!res.ok) {
      // 404/405 最常见的原因是后端还没上这一条路 ⇒ 交回逐枚那条，不是「查不到」。
    return { statuses: new Map(), why: `批量查重返回 HTTP ${res.status}`, via: "single" };
    }
    const json = await res.json();
    const rows = json && Array.isArray(json.results) ? json.results : null;
  if (!rows) return { statuses: new Map(), why: "批量查重的响应中没有 results 数组", via: "single" };
    const statuses = new Map();
    const asked = payload.modules;
    for (let i = 0; i < rows.length; i++) {
      const row = rows[i];
      if (!row || typeof row.id !== "string") continue;
      if (!(typeof row.status === "string" && CHECK_STATUS[row.status])) continue;
      // 归属三态与 GET 那条同一个读法：只有后端明确给 true/false 才写进来，
      // 缺省留 null（= 这一问没有答案）。把「没这一格」读成 false 会在屏幕上诬告一次。
      let updateEligible = null;
      if (row.update_eligible === true || row.update_eligible === false) updateEligible = row.update_eligible;
      const updateReason = typeof row.reason === "string" ? row.reason : "";
      // 结论必须按 (id, versionCode) 配对，不能只按 id：同一套里可能有两张同 id 不同版本代号的卡，
      // 只按 id 建 Map 后一张会把前一张的结论盖掉（两张都显示成后一张的结果）。
      // 后端按请求顺序逐条回，且新后端会回 version_code；老后端没回时按同位置回填。
      const askedOne = asked[i] && asked[i].id === row.id ? asked[i] : null;
      const vc =
        row.version_code !== undefined && row.version_code !== null
          ? String(row.version_code)
          : askedOne
            ? String(askedOne.versionCode)
            : "";
      const key = vc !== "" ? `${row.id}\u0000${vc}` : row.id;
      statuses.set(key, { status: row.status, updateEligible, updateReason });
    }
    return { statuses, why: "", via: "batch" };
  } catch {
    return { statuses: new Map(), why: NETWORK_HINT, via: "single" };
  }
}


function readReason(json) {
  if (!json || typeof json !== "object") return "";
  for (const key of ["error", "message", "reason", "detail"]) {
    const value = json[key];
    if (typeof value === "string" && value.trim()) return value.trim();
  }
  return "";
}

function stripHtml(text) {
  if (!text) return "";
  if (/^\s*</.test(text)) return ""; // Cloudflare 的错误页之类，不拿来当原因
  return text.length > 300 ? `${text.slice(0, 300)}…` : text;
}

/* ------------------------------------------- 酷安身份、来源与源码仓库规则 */

// UID 就是 https://www.coolapk.com/u/<UID> 末尾那串数字。4 位起收，避免把
// 「1」「123」这种明显不是 UID 的输入当成合法值送去核实。
const UID_RE = /^\d{4,12}$/;

export function isCoolapkUid(value) {
  return UID_RE.test(String(value || "").trim());
}

// 「来源」只收酷安站内的链接（www / m / api 等子域都行）。
// 用 URL 解析而不是正则匹配字符串，避免 coolapk.com.evil.tld 这类假通过。
export function normalizeCoolapkUrl(raw) {
  const v = String(raw || "").trim();
  if (!v) return "";
  let u;
  try {
    u = new URL(/^https?:\/\//i.test(v) ? v : `https://${v}`);
  } catch {
    return "";
  }
  if (u.protocol !== "https:" && u.protocol !== "http:") return "";
  const host = u.hostname.toLowerCase();
  if (host !== "coolapk.com" && !host.endsWith(".coolapk.com")) return "";
  return u.href;
}

/* --------------------------------------------- 作者主页（契约 §2 / §3.1 / §3.2）
   这两格是**上传者替作者填的声明**，与「来源」那格（帖子链接）不是一回事：一个指向人，
   一个指向那条动态。两格都选填，填了就必须是「个人主页」的形状 —— 帖子、仓库、组织页都不算。
   索引里那一串属于外部数据：渲染前要拿这两个函数**再归一一次**，形状不对只当文本显示，
   绝不把它直接塞进 href（`javascript:`、`//evil` 这类串不可能靠「看着像」过滤干净）。 */

const COOLAPK_USER_HOSTS = new Set(["coolapk.com", "www.coolapk.com"]);
const COOLAPK_USER_PATH_RE = /^\/u\/(\d{4,12})\/?$/;

export function normalizeCoolapkUserUrl(raw) {
  const v = String(raw || "").trim();
  if (!v) return "";
  let u;
  try {
    u = new URL(/^https?:\/\//i.test(v) ? v : `https://${v}`);
  } catch {
    return "";
  }
  // http 只是升级成 https 再接受（与「来源」同一档宽容）；端口 / userinfo / query / fragment
  // 一个都不属于个人主页 —— 带着它们说明粘错了，不该「多了一点也认」。
  if (u.protocol !== "https:" && u.protocol !== "http:") return "";
  if (u.search || u.hash || u.port || u.username || u.password) return "";
  if (!COOLAPK_USER_HOSTS.has(u.hostname.toLowerCase())) return "";
  const m = COOLAPK_USER_PATH_RE.exec(u.pathname);
  if (!m || !UID_RE.test(m[1])) return "";
  // 输出 host 固定 www：索引里只留这一个规范形，读取端不必再猜「这条是哪个子域」。
  return `https://www.coolapk.com/u/${m[1]}`;
}

// GitHub 的个人主页是 github.com 下**一段**路径；两段就是仓库，不算作者主页。
// 保留路径（settings / orgs / topics 这些）不是某个人，按非法处理 —— 允许它们等于
// 允许一个指向「页面」而不是「作者」的链接冒充作者。
const GITHUB_USER_RESERVED = new Set([
  // 与 Worker / 索引仓共用同一张 76 项保留路径表，顺序无关，全部小写。
  "about", "account", "admin", "api", "apps", "blog", "business", "codespaces", "collections",
  "contact", "customer-stories", "dashboard", "developer", "discussions", "download", "downloads",
  "edu", "education", "enterprise", "events", "explore", "features", "followers", "following",
  "gist", "git", "git-guides", "github", "help", "home", "hovercards", "issues", "join", "login",
  "logout", "marketplace", "mobile", "new", "nonprofit", "notifications", "open-source",
  "organizations", "orgs", "pages", "partners", "personal", "plans", "prebuilds", "pricing",
  "privacy", "projects", "pulls", "readme", "resources", "search", "security", "sessions",
  "settings", "shop", "showcases", "signup", "site", "solutions", "sponsors", "stars", "status",
  "team", "teams", "terms", "topics", "trending", "users", "watching", "welcome", "wiki",
  "workflows",
]);

function isGithubLogin(login) {
  // 1-39 个 [A-Za-z0-9-]；不许以 - 开头/结尾，不许连续 --。
  // 带 `.git` 尾巴的会自动在这一步被拒（`.` 不在字符集里），不需要另外剥。
  if (!/^[A-Za-z0-9-]{1,39}$/.test(login)) return false;
  if (login.startsWith("-") || login.endsWith("-") || login.includes("--")) return false;
  return !GITHUB_USER_RESERVED.has(login.toLowerCase());
}

export function normalizeGithubUserUrl(raw) {
  const v = String(raw || "").trim();
  if (!v) return "";
  let u;
  try {
    u = new URL(/^https?:\/\//i.test(v) ? v : `https://${v}`);
  } catch {
    return "";
  }
  if (u.protocol !== "https:" && u.protocol !== "http:") return "";
  // 主机必须正好是 github.com：www.github.com 会 301，但那不是规范形，让用户自己改；
  // 端口 / userinfo / query / fragment 同样不属于个人主页。
  if (u.search || u.hash || u.port || u.username || u.password) return "";
  if (u.hostname.toLowerCase() !== "github.com") return "";
  const parts = u.pathname.split("/").filter(Boolean);
  if (parts.length !== 1) return "";
  if (!isGithubLogin(parts[0])) return "";
  // login 保留原始大小写：GitHub 自己不区分，但作者写下的那个写法是他的签名。
  return `https://github.com/${parts[0]}`;
}

/**
 * 上传者主页不落库（契约 §2）：由 `coolapkUid` 现拼。
 * UID 不是 4-12 位纯数字时返回空串 —— 界面据此只显示昵称，不画一个猜出来的链接。
 */
export function uploaderCoolapkUrl(uid) {
  const v = String(uid || "").trim();
  return UID_RE.test(v) ? `https://www.coolapk.com/u/${v}` : "";
}

/**
 * 源码仓库只认 `https://github.com/<owner>/<repo>`（契约 §0）：
 * 协议必须 https、主机必须正好是 github.com、路径正好两段。
 *
 * 同样用 URL 解析，别用字符串正则：`https://github.com.evil.tld/a/b`、
 * `https://evil.tld/github.com/a/b` 这两种都要在主机这一层被挡掉。
 * 末尾的 `/` 与 `.git` 是粘贴时最常见的两种多余尾巴，统一去掉；
 * owner/repo 的大小写照原样留着（GitHub 自己不区分）。
 */
const REPO_OWNER_RE = /^[A-Za-z0-9](?:[A-Za-z0-9-]{0,37}[A-Za-z0-9])?$/;
const REPO_NAME_RE = /^[A-Za-z0-9._-]{1,100}$/;
// github.com 的一级路径里这些是站点功能页，不是用户名；从更新地址里认出它们时不能当仓库
const GITHUB_RESERVED_OWNERS = new Set([
  "settings", "notifications", "features", "marketplace", "sponsors", "explore", "topics",
  "search", "apps", "collections", "events", "pricing", "enterprise", "security", "codespaces",
  "organizations", "orgs", "users", "account", "login", "join", "signup", "new", "issues",
  "pulls", "dashboard", "home", "about", "contact", "readme", "site", "mobile", "team",
]);

export function normalizeRepoUrl(raw) {
  const v = String(raw || "").trim();
  if (!v) return "";
  let u;
  try {
    u = new URL(v);
  } catch {
    return "";
  }
  if (u.protocol !== "https:") return "";
  if (u.hostname.toLowerCase() !== "github.com") return "";
  // query / hash 不是仓库地址的一部分；带了就说明粘错了（比如 /tree/main）。
  // userinfo 与显式非标端口同样不属于仓库地址，与 App 端 normalize 同一口径拒绝
  // （显式写默认端口 443 不算非标，放行）。
  if (u.search || u.hash || u.username || u.password || (u.port && u.port !== "443")) return "";
  const parts = u.pathname.split("/").filter(Boolean);
  if (parts.length !== 2) return "";
  const owner = parts[0];
  // .git 是可选的传输尾巴，不算仓库名的一部分
  const repo = parts[1].replace(/\.git$/i, "");
  if (!REPO_OWNER_RE.test(owner)) return "";
  if (!REPO_NAME_RE.test(repo)) return "";
  return `https://github.com/${owner}/${repo}`;
}

/**
 * 从模块的「更新地址」（module.prop 的 `updateJson`，也就是管理器模块页里显示的更新地址）
 * 推断 GitHub 源码仓库。更新地址常常直接放在仓库里，或者经由加速镜像指向仓库里的文件，例如：
 *   https://raw.githubusercontent.com/<owner>/<repo>/main/update.json
 *   https://github.com/<owner>/<repo>/raw/main/update.json
 *   https://github.com/<owner>/<repo>/releases/latest/download/update.json
 *   https://api.github.com/repos/<owner>/<repo>/releases/latest
 *   https://cdn.jsdelivr.net/gh/<owner>/<repo>@main/update.json
 *   https://ghproxy.net/https://raw.githubusercontent.com/<owner>/<repo>/main/update.json
 *   https://gh-proxy.com/raw.githubusercontent.com/<owner>/<repo>/main/update.json
 * 这些都能明确看出 owner/repo，于是把仓库根地址还给表单当预填。
 *
 * 只做**纯字符串推断**，不发任何网络请求（省额度，也避免把上传页变成抓取器）；
 * 认不出来（非 GitHub 域名、路径里看不出仓库、http 等）一律返回空串，绝不猜。
 */
const UPDATE_RAW_HOSTS = new Set([
  "raw.githubusercontent.com",
  "raw.github.com",
  "raw.gitmirror.com",
  "raw.githack.com",
  "rawcdn.githack.com",
  "raw.kkgithub.com",
]);
const UPDATE_GITHUB_HOSTS = new Set([
  "github.com",
  "www.github.com",
  "github.kkgithub.com",
  // 直接镜像：把 github.com 整体换了域名，路径形状与主站一致
  "kkgithub.com",
  "hub.fastgit.xyz",
  "github.com.cnpmjs.org",
  "bgithub.xyz",
]);
const UPDATE_GH_SUBPATHS = new Set([
  "raw", "releases", "blob", "tree", "archive", "tags", "commits", "actions", "refs",
]);
const UPDATE_CDN_HOSTS = new Set(["jsdelivr.net", "jsd.onmicrosoft.cn", "cdn.statically.io", "statically.io", "gitcdn.link"]);

function isKnownUpdateHost(host) {
  const h = String(host || "").toLowerCase();
  return (
    UPDATE_RAW_HOSTS.has(h) ||
    UPDATE_GITHUB_HOSTS.has(h) ||
    UPDATE_CDN_HOSTS.has(h) ||
    h === "api.github.com" ||
    h.endsWith(".jsdelivr.net")
  );
}

function decodeUrlSafe(s) {
  try {
    return decodeURIComponent(s);
  } catch {
    return s;
  }
}

/** 加速镜像会把原地址整段塞进路径或查询参数里：取外层协议之后的第一个 http(s):// 起头的那段。 */
// 这类「前缀代理」（如 gh.llkk.cc、ghproxy.net）自身路径不带 owner/repo，外层主机名
// 不在上面任何一张直连主机集合里，统一靠下面的内嵌地址兜底认出后面的 GitHub 原地址。
function embeddedUpdateUrl(u) {
  const href = decodeUrlSafe(u.href);
  const re = /https?:\/\//gi;
  re.lastIndex = href.indexOf("://") + 3;
  const m = re.exec(href);
  return m ? href.slice(m.index) : "";
}

function repoFromUpdateUrl(raw, depth) {
  const v = String(raw || "").trim();
  if (!v) return "";
  let u;
  try {
    u = new URL(v);
  } catch {
    return "";
  }
  if (u.protocol !== "https:") return "";
  // 与 normalizeRepoUrl 同一口径：userinfo 与非标端口不属于仓库地址，拒绝推断
  // （显式写默认端口 443 不算非标，放行）。
  if (u.username || u.password) return "";
  if (u.port && u.port !== "443") return "";
  const host = u.hostname.toLowerCase();
  const parts = u.pathname.split("/").filter(Boolean);
  let owner = "";
  let repo = "";
  if (UPDATE_RAW_HOSTS.has(host)) {
    // raw 地址的形状是 /<owner>/<repo>/<ref>/<file...>；至少要有 owner、repo、ref 三段
    if (parts.length < 3) return "";
    owner = parts[0];
    repo = parts[1];
  } else if (UPDATE_GITHUB_HOSTS.has(host)) {
    if (parts.length < 2) return "";
    if (GITHUB_RESERVED_OWNERS.has(parts[0].toLowerCase())) return "";
    // 只认「仓库根，或仓库下常见能放 update.json 的子路径」；/owner/repo/issues 这类不对应仓库文件
    const sub = parts.length === 2 ? "" : parts[2].toLowerCase();
    if (sub && !UPDATE_GH_SUBPATHS.has(sub)) return "";
    owner = parts[0];
    repo = parts[1];
  } else if (host === "api.github.com") {
    // /repos/<owner>/<repo>/...
    if (parts.length < 3 || parts[0].toLowerCase() !== "repos") return "";
    owner = parts[1];
    repo = parts[2];
  } else if (host === "jsdelivr.net" || host.endsWith(".jsdelivr.net") || host === "jsd.onmicrosoft.cn") {
    // /gh/<owner>/<repo>@<ref>/...（jsDelivr 的 GitHub 镜像路径）
    if (parts.length < 3 || parts[0].toLowerCase() !== "gh") return "";
    owner = parts[1];
    repo = parts[2].split("@")[0];
  } else if (host === "cdn.statically.io" || host === "statically.io") {
    // /gh/<owner>/<repo>/<ref>/...
    if (parts.length < 3 || parts[0].toLowerCase() !== "gh") return "";
    owner = parts[1];
    repo = parts[2].split("@")[0];
  } else if (host === "gitcdn.link") {
    // /repo/<owner>/<repo>/<branch>/...
    if (parts.length < 3 || parts[0].toLowerCase() !== "repo") return "";
    owner = parts[1];
    repo = parts[2];
  } else {
    if (depth < 2) {
      // ① 原地址整段内嵌（https://ghproxy.net/https://raw.githubusercontent.com/...，
      //    或 ?url=https%3A%2F%2Fraw.githubusercontent.com%2F...）
      const embedded = embeddedUpdateUrl(u);
      if (embedded) {
        const r = repoFromUpdateUrl(embedded, depth + 1);
        if (r) return r;
      }
      // ② 镜像省略了协议，直接把 GitHub 主机名放在路径第一段
      //    （https://gh-proxy.com/raw.githubusercontent.com/...）
      const segs = decodeUrlSafe(u.pathname).replace(/^\/+/, "").split("/").filter(Boolean);
      if (segs.length >= 3 && isKnownUpdateHost(segs[0])) {
        const r = repoFromUpdateUrl(`https://${segs.join("/")}`, depth + 1);
        if (r) return r;
      }
    }
    return "";
  }
  return normalizeRepoUrl(`https://github.com/${owner}/${repo}`);
}

export function repoUrlFromUpdateJson(raw) {
  return repoFromUpdateUrl(raw, 0);
}

/**
 * 换包后撤不撤「按更新地址推出来」的仓库格：纯判据，不碰 DOM 与卡状态。
 * 入参：
 *  - prior: 上一枚包推断出的仓库（card.repoFromUpdate）；空表示没有自动值
 *  - autoRepoUrl: 这格是否带自动标记（card.auto.repoUrl）
 *  - valuesRepoUrl: 当前格值
 *  - next: 新包更新地址推断出的仓库
 *  - indexRepo: 索引登记的仓库（已归一）
 * 返回 "none" 不动 / "clear-mark" 只清自动标记、保留格内值 / "keep" 自动值仍成立 /
 * "reset" 连格内值一起撤掉。
 */
export function planResetUpdateRepo({ prior, autoRepoUrl, valuesRepoUrl, next, indexRepo }) {
  if (!prior) return "none";
  if (valuesRepoUrl !== prior || !autoRepoUrl) return "clear-mark";
  if (next && next === prior && (!indexRepo || indexRepo === prior)) return "keep";
  return "reset";
}

/**
 * 按更新地址往空格里预填仓库的纯判据：索引登记仓库优先；用户已手填的不动。
 * 入参 hasIndexRepo=索引是否绑了仓库；derived=新包推断值；prior=上次推断值；valuesRepoUrl=当前格值。
 * 返回 "keep" 不填 / "fill" 填 derived。
 */
export function planInheritRepoFromUpdate({ hasIndexRepo, derived, prior, valuesRepoUrl }) {
  if (hasIndexRepo) return "keep";
  if (!derived) return "keep";
  const holdsPrior = Boolean(prior) && valuesRepoUrl === prior;
  if (valuesRepoUrl && !holdsPrior) return "keep";
  return "fill";
}

/** 清掉一张卡上仓库格的自动标记（纯数据操作，不碰输入框 DOM）。 */
export function clearRepoAutoMark(card) {
  if (!card) return;
  if (card.auto) delete card.auto.repoUrl;
  card.repoFromUpdate = "";
}

export const USER_STATUS = {
  off: {
    tone: "muted",
    label: "未核实",
    title: "署名未经核实",
    hint: "本站尚未接入酷安核实：本次 UID 仅校验格式，未确认该账号是否存在。",
  },
  verified: {
    tone: "ok",
    label: "已核实",
    title: "酷安用户已核实",
    hint: "",
  },
  not_found: {
    tone: "bad",
    label: "查无此人",
    title: "酷安查不到这个 UID",
    hint: "在酷安「我的」点开头像进入个人主页，再点右上角三点 →「查看我的资料」，即可看到用户 UID。",
  },
  unavailable: {
    tone: "warn",
    label: "暂时无法核实",
    title: "暂时无法核实",
    hint:
      "酷安接口无响应，或本站核实服务暂不可用。本次署名将标为未核实；签名串需核实通过后才会生成，因此暂时无法提交。" +
      "重新输入 UID 会再次查询；持续失败说明核实服务尚未接通。",
  },
  // 后端明确告诉我们「只收到、没核实」。和 unavailable（想核实但没核实成）不同，
  // 这一档是后端目前压根没有核实能力 —— 界面必须说清楚是哪一种，
  // 否则上传者会以为「显示未核实」只是网络抖动，而实际上是这条能力还没接。
  self_reported: {
    tone: "muted",
    label: "自报署名",
    title: "署名未经核实",
    hint:
      "本站已收到 UID，但暂不具备核实能力，无法确认它对应哪个酷安账号。" +
      "该署名按「上传者自报」处理；核实未接通时不会生成签名串，上传通道暂不开放。",
  },
};

/** 从酷安链接里取帖子号（/feed/<数字>）；不是帖子链接返回 ""。 */
function coolapkFeedIdOf(source) {
  const norm = normalizeCoolapkUrl(String(source || "").trim());
  if (!norm) return "";
  try {
    const u = new URL(norm);
    const m = /^\/feed\/(\d{4,12})(?:[/?#]|$)/.exec(u.pathname);
    return m ? m[1] : "";
  } catch {
    return "";
  }
}

/**
 * 读取酷安原帖内容（模块详情页「自述」tab 用）。
 * 数据由 GitHub Actions 定时抓取并生成在站点静态目录 /data/coolapk-feeds/<帖子号>.json，
 * 浏览器只读 Cloudflare Pages 静态文件，不经过 Worker，也不消耗 Worker 请求额度。
 */
export async function fetchCoolapkFeed(source) {
  const src = String(source || "").trim();
  const feedId = coolapkFeedIdOf(src);
  if (!feedId) return { ok: false, code: "bad_source", error: "出处链接里没有可用的帖子号" };
  const target = new URL(`../data/coolapk-feeds/${feedId}.json`, import.meta.url).href;
  let res;
  try {
    res = await fetchWithTimeout(
      target,
      // 不强制 no-cache：/data/coolapk-feeds/* 由 _headers 给 max-age=300，
      // 5 分钟内重新打开同一模块详情可直接用浏览器缓存。
      { headers: { Accept: "application/json" } },
      READ_TIMEOUT_MS
    );
  } catch {
    return { ok: false, code: "network", error: "读取酷安原帖静态数据超时或网络异常" };
  }
  if (res.status === 404) {
    return {
      ok: false,
      code: "not_synced",
      error: "这篇酷安原帖还没有同步到站点，请直接点下方链接到酷安查看",
    };
  }
  if (!res.ok) {
    return { ok: false, code: "network", error: `读取酷安原帖静态数据失败（HTTP ${res.status}）` };
  }
  let body;
  try {
    body = await res.json();
  } catch {
    return { ok: false, code: "bad_response", error: "酷安原帖静态数据无法解析" };
  }
  if (!body || typeof body !== "object") {
    return { ok: false, code: "bad_response", error: "酷安原帖静态数据没有有效内容" };
  }
  if (body.ok !== true) {
    return {
      ok: false,
      code: typeof body.code === "string" ? body.code : "unavailable",
      error: typeof body.error === "string" && body.error ? body.error : "暂时读不到这篇酷安帖子",
    };
  }
  const sanitizeFeedRuns = (rawRuns) => {
    if (!Array.isArray(rawRuns)) return [];
    const out = [];
    for (const run of rawRuns.slice(0, 400)) {
      if (!run || typeof run !== "object" || typeof run.text !== "string" || !run.text) continue;
      const next = { text: run.text.slice(0, 8000) };
      for (const key of ["bold", "italic", "underline", "strike", "code", "sub", "sup"]) {
        if (run[key] === true) next[key] = true;
      }
      const href = httpUrl(run.href);
      if (href) {
        next.href = href;
        if (run.kind === "topic" || run.kind === "url" || run.kind === "mention") next.kind = run.kind;
      }
      out.push(next);
    }
    return out;
  };
  const hasRichRuns = (runs) =>
    runs.length > 1 ||
    runs.some((r) => r.href || ["bold", "italic", "underline", "strike", "code", "sub", "sup"].some((k) => r[k]));
  const sanitizeFeedBlock = (b) => {
    if (!b || typeof b !== "object") return null;
    if (b.type === "text") {
      if (typeof b.text !== "string" || !b.text.trim()) return null;
      const out = { type: "text", text: b.text.slice(0, 8000) };
      const runs = sanitizeFeedRuns(b.runs);
      if (hasRichRuns(runs)) out.runs = runs;
      return out;
    }
    if (b.type === "image") {
      const url = String(b.url || "");
      if (!/^https:\/\//i.test(url)) return null;
      const out = { type: "image", url };
      if (typeof b.caption === "string" && b.caption.trim()) out.caption = b.caption.slice(0, 200);
      return out;
    }
    if (b.type === "heading") {
      if (typeof b.text !== "string" || !b.text.trim()) return null;
      const level = Math.min(6, Math.max(1, Number(b.level) || 2));
      const out = { type: "heading", level, text: b.text.slice(0, 8000) };
      const runs = sanitizeFeedRuns(b.runs);
      if (hasRichRuns(runs)) out.runs = runs;
      return out;
    }
    if (b.type === "quote") {
      const blocks = (Array.isArray(b.blocks) ? b.blocks : []).map(sanitizeFeedBlock).filter(Boolean).slice(0, 80);
      return blocks.length ? { type: "quote", blocks } : null;
    }
    if (b.type === "list") {
      const items = [];
      for (const item of Array.isArray(b.items) ? b.items.slice(0, 120) : []) {
        if (!item || typeof item !== "object" || typeof item.text !== "string" || !item.text.trim()) continue;
        const next = {
          marker: String(item.marker || "•").slice(0, 8),
          depth: Math.min(3, Math.max(0, Number(item.depth) || 0)),
          text: item.text.slice(0, 4000),
        };
        const runs = sanitizeFeedRuns(item.runs);
        if (hasRichRuns(runs)) next.runs = runs;
        items.push(next);
      }
      return items.length ? { type: "list", ordered: b.ordered === true, items } : null;
    }
    if (b.type === "code") {
      if (typeof b.text !== "string" || !b.text.trim()) return null;
      return { type: "code", text: b.text.slice(0, 8000) };
    }
    if (b.type === "hr") return { type: "hr" };
    if (b.type === "linkcard") {
      const url = httpUrl(b.url);
      if (!url) return null;
      return {
        type: "linkcard",
        url,
        title: String(b.title || url).slice(0, 140),
        subtitle: String(b.subtitle || "").slice(0, 200),
        urlText: String(b.urlText || url).slice(0, 180),
      };
    }
    return null;
  };
  const blocks = (Array.isArray(body.blocks) ? body.blocks : []).map(sanitizeFeedBlock).filter(Boolean);
  const author = body.author && typeof body.author === "object" ? body.author : {};
  return {
    ok: true,
    data: {
      id: String(body.id || feedId),
      sourceUrl: typeof body.sourceUrl === "string" ? body.sourceUrl : src,
      title: typeof body.title === "string" ? body.title : "",
      author: {
        uid: typeof author.uid === "string" ? author.uid : "",
        nickname: typeof author.nickname === "string" ? author.nickname : "",
        avatar: typeof author.avatar === "string" && /^https:\/\//i.test(author.avatar) ? author.avatar : "",
      },
      publishedAt: Number(body.publishedAt) || 0,
      blocks,
      tags: (Array.isArray(body.tags) ? body.tags : []).filter((t) => typeof t === "string" && t.trim()).slice(0, 12),
      truncated: body.truncated === true,
    },
  };
}

/**
 * 核实上传者的酷安 UID。契约照 /check 的风格：任何情况都回 HTTP 200，
 * 前端只读 status，所以 Worker 挂了也不会让表单卡死。
 */
export async function lookupCoolapkUser(uid) {
  if (!IS_UID_VERIFY_ON) return { status: "off" };
  if (!isCoolapkUid(uid)) return { status: "invalid" };
  let res;
  try {
    res = await fetchWithTimeout(
      `${url(CONFIG.COOLAPK_USER_PATH)}?uid=${encodeURIComponent(uid)}`,
      { headers: { Accept: "application/json" } },
      READ_TIMEOUT_MS
    );
  } catch {
    return { status: "unavailable" };
  }
  if (!res.ok) {
    // 只有 404（端点未实现 / 用户不存在）才是「没有核实能力 ⇒ 退回自报」；
    // 5xx / 429 / 403 等是「这一次没核实成」，必须归到 unavailable（暂时无法核实）。
    // 以前所有非 2xx 一律归 self_reported，一次后端抖动就能让已经核实过的人显示成「未经核实」。
    if (res.status === 404) return { status: "self_reported", uid };
    return { status: "unavailable" };
  }
  let json;
  try {
    json = await res.json();
  } catch {
    return { status: "unavailable" };
  }
  if (!json || typeof json !== "object") return { status: "unavailable" };
  if (json.status === "verified") {
    return {
      status: "verified",
      uid: String(json.uid || uid),
      nickname: typeof json.nickname === "string" ? json.nickname : "",
      avatar: httpUrl(json.avatar),
    };
  }
  if (json.status === "not_found") return { status: "not_found" };
  // Worker 只做原样回显时给的就是这个值 —— 它诚实，所以照原样呈现，不升格成 verified
  if (json.status === "self_reported") return { status: "self_reported", uid: String(json.uid || uid) };
  return { status: "unavailable" };
}

/* --------------------------------------------- 会话凭据令牌（90 天免改签名） */

// 会话令牌的形状与整包 sha256 恰好同形（64 位小写十六进制），但**不共用** SHA256_HEX_RE：
// 那一条的名字与注释说的都是「整包哈希」，两条口径将来谁动都不该牵动另一条。
const SESSION_TOKEN_RE = /^[0-9a-f]{64}$/;

// 这两条会话请求是**页面启动时**发的，不是用户点了什么才发 —— 后端抖动时它俩不能把首屏吊住。
// 8 秒是「够它自己回来、又不至于让人盯着白屏」的那一档；超时按「这次没有会话」处理，
// 用户最多多改一次签名，而不会被卡在上传页门口。
const SESSION_TIMEOUT_MS = 8000;

/**
 * 带超时的 fetch。这个文件里此前没有超时工具（上传走 XHR、其余 fetch 都不设闸），
 * 所以这里补一个最小的：到点 abort，异常照常往上抛，由调用方归到 `{ ok: false }`。
 */
async function fetchWithTimeout(target, options, ms) {
  const ctl = new AbortController();
  const timer = setTimeout(() => ctl.abort(), ms);
  try {
    return await fetch(target, { ...options, signal: ctl.signal });
  } finally {
    clearTimeout(timer);
  }
}

/**
 * 校验会话凭据令牌（90 天免改签名）。
 *
 * 为什么「恒 200、只读 ok」：契约照 /check 那一套 —— **令牌过期、被注销、后端压根不认这一串，
 * 都是 HTTP 200 里的一条结论**，不是一次请求失败。状态码在这一格没有信息量：
 * 401 与 404 会把「这个令牌不能用了」和「这个端点还没上线」混成同一种，而这两件事对页面的
 * 意思正好相反 —— 前者要让人重改签名，后者要照常按「每次都得改签名」走。
 *
 * 为什么失败也返回 `{ ok: false }` 而不是抛：这个函数是**页面启动时**调的，它只回答
 * 「这一次还要不要让用户改签名」。后端抖一下就抛，等于让一次与用户无关的刷新把整个上传页
 * 按成红的 —— 多抄一次签名只是麻烦，把能用的页面报成坏的是骗人。失效方向必须是「按没会话处理」。
 *
 * 但「按没会话处理」不等于「把令牌删掉」—— 这两件事被压成同一个 ok:false 之后，
 * 一次断网就能把 90 天的令牌永久销毁（调用方看 !ok 就 clearSession）。所以这里分出 transient 档：
 *
 *   transient: true  —— 这一次问不到答案，令牌本身未必有事。**不许清本地**。
 *                       · fetch 抛异常（断网 / 超时 abort / 跨域被拦 / DNS 挂了）
 *                       · res.json() 抛（网关错误页、非 JSON 应答）
 *                       · !res.ok 且不是 401/403（5xx / 429 / 404 端点没上线 / 别的网关码）
 *   transient 缺席（即确定无效）—— 服务端明确说「这串不能用」：
 *                       · HTTP 200 里 json.ok !== true（过期 / 注销 / 不认）
 *                       · !res.ok 且 401/403（服务端看了令牌并拒了）
 *                       · 本地形状校验就没过（SESSION_TOKEN_RE 不匹配）、API 未配置
 *                     这几种调用方可以放心 clearSession。
 */
export async function checkSession(token) {
  const t = String(token || "").trim();
  // 形状不对的令牌不发请求：它不可能换来 ok，白打一次请求只会让后端多一条无意义的账。
  if (!SESSION_TOKEN_RE.test(t)) return { ok: false };
  if (!IS_API_CONFIGURED) return { ok: false };
  let res;
  try {
    res = await fetchWithTimeout(
      url("/session/check"),
      {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ token: t }),
      },
      SESSION_TIMEOUT_MS
    );
  } catch {
    // 网络断了 / 超时 / 跨域被拦：**没问到答案**，令牌可能完全有效 —— 这一档不许清本地那份。
    return { ok: false, transient: true };
  }
  if (!res.ok) {
    // 只有 401/403 是「服务端看了这串令牌、并且说它不行」—— 那是确定无效，可以清本地。
    // 其余一律算 transient：5xx/429 是后端与网关此刻不行；404 是「这个端点还没上线」
    // （本文件开头的注释里就写着这一档要照常按「每次都得改签名」走，而端点没上线
    //  绝不等于手里这串令牌坏了）。混在一起判，一次部署中的 502 就会让所有人的令牌集体消失。
    return { ok: false, transient: res.status !== 401 && res.status !== 403 };
  }
  let json;
  try {
    json = await res.json();
  } catch {
    // 回的不是 JSON（网关错误页之类）＝这一格读不懂。读不懂 ≠ 令牌无效，同样算 transient。
    return { ok: false, transient: true };
  }
  if (!json || json.ok !== true) return { ok: false };
  // 后端在这一格里回了整张记录（uid / nickname / avatar / level / expiresAt）—— 它不是
  // 装饰，refreshSession 靠 `uid` 判「这张令牌是不是属于输入框里这串 UID」。只把 ok 往上
  // 传，等于让 sessionFor 永远为假：页面会一直说「每次都得改签名」，令牌等于没生效。
  return {
    ok: true,
    uid: json.uid === undefined || json.uid === null ? "" : String(json.uid),
    nickname: typeof json.nickname === "string" ? json.nickname : "",
    avatar: httpUrl(json.avatar),
    level: json.level === undefined || json.level === null ? null : json.level,
    expiresAt: Number(json.expiresAt) || 0,
  };
}

/**
 * 注销会话凭据令牌（幂等）。
 *
 * 幂等：同一个令牌注销两次，第二次照样算成功 —— 服务端认的是「这一串现在不能用了」，
 * 不是「我刚刚删掉了它」。所以这里不区分「删掉了」与「本来就没有」，只看 ok。
 * 失败照样返回 `{ ok: false }` 不抛：退不出去就退不出去，页面上一句「没退成，再试一次」
 * 比一个红错更有用，而这个函数本来就拿不到给用户看的那句话。
 */
export async function revokeSession(token) {
  const t = String(token || "").trim();
  if (!SESSION_TOKEN_RE.test(t)) return { ok: false };
  if (!IS_API_CONFIGURED) return { ok: false };
  let res;
  try {
    res = await fetchWithTimeout(
      url("/session/revoke"),
      {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ token: t }),
      },
      SESSION_TIMEOUT_MS
    );
  } catch {
    return { ok: false }; // 网络断了 / 超时 / 跨域被拦
  }
  if (!res.ok) return { ok: false };
  let json;
  try {
    json = await res.json();
  } catch {
    return { ok: false };
  }
  return { ok: json && json.ok === true };
}

/**
 * POST /session/issue —— 契约 v2 §2：**拿一枚 secret 换一张会话**（网页端的身份前置那一步）。
 *
 * 发上去的是 secret 本身（32 位小写十六进制），服务端把它哈希成 24 位承诺串、跟酷安签名里
 * 那一串对。签名里**没有** secret，所以这个字节序列只在这一条信道里走一次。
 * 请求体只有三个字段（v1 的 `nonce` / `items` 已随「用包当凭据」那套一起下线；
 * 老后端要是不认多余的字段也没关系，这边不再发它们）。
 *
 * 与 /session/check 的两条口径分得开：那一条是「我手里这串还行不行」，恒 200、只读 ok；
 * 这一条是「拿一次签名核验去换一张新的」，**失败是有原因的**，所以走 backendFailure，
 * 让 `not_owner` / `owner_unknown` / `index_unavailable` / `identity_invalid` /
 * `body_too_large` / `rate_limited` 各自的现成中文照着显示 —— 这几个码要用户做的事互不相同
 * （去改签名 / 换号 / 等我们 / 重发 / 少带东西 / 隔一会儿再来）。
 *
 * 应答 `{ ok, session: { token, expiresAt }, identity: { uid, nickname, avatar, level } }`：
 * 昵称与头像**只认后端这一格**，不许拿输入框里那串字当昵称 —— 那是用户自己填的，
 * 而这里是酷安那边回来的人。200 但没给可用令牌时按失败处理：让人以为换成了、
 * 下次进来又被打回身份页，比当场说一句「没换成」糟得多。
 */
export async function issueIdentitySession(body) {
  if (!IS_API_CONFIGURED) {
    throw new BackendError("not-configured", "后端地址还没配置：请在 config.js 填入 API_BASE 后再验证身份。");
  }
  const payload = {
    coolapkUid: String((body && body.coolapkUid) || "").trim(),
    secret: String((body && body.secret) || "").trim(),
    pledge: String((body && body.pledge) || ""),
  };
  let res;
  try {
    res = await fetchWithTimeout(
      url("/session/issue"),
      {
        method: "POST",
        headers: { "content-type": "application/json", Accept: "application/json" },
        body: JSON.stringify(payload),
      },
      SESSION_TIMEOUT_MS
    );
  } catch {
    // 断网 / 超时 abort / 跨域被拦：这一发没打出去。签名和本地那串都没被动过，重试一次即可。
    throw new BackendError(
      "network",
      "验证请求没发出去（断网、超时，或后端没给跨域许可）。你的签名和本地这串都不用动 —— 检查网络后再点一次「验证并继续」。"
    );
  }
  let text = "";
  try {
    text = await res.text();
  } catch {
    text = "";
  }
  let json = null;
  try {
    json = text ? JSON.parse(text) : null;
  } catch {
    json = null;
  }
  if (!res.ok) throw backendFailure(res.status, json, text, "identity");
  const session = json && json.session && typeof json.session.token === "string" ? json.session : null;
  if (!json || json.ok !== true || !session || !SESSION_TOKEN_RE.test(session.token)) {
    throw new BackendError(
      "rejected",
      "服务端回了 200，但应答里没有可用的会话令牌 —— 这一次没换成。你的签名和本地那串都没被动过：重试一次；反复这样就把这一屏发给站点维护者。",
      text,
      { code: "session_issue_empty", owner: "us" }
    );
  }
  const id = (json.identity && typeof json.identity === "object" && json.identity) || {};
  const uid = id.uid === undefined || id.uid === null ? payload.coolapkUid : String(id.uid);
  return {
    session: { token: session.token, expiresAt: Number(session.expiresAt) || 0 },
    identity: {
      uid,
      nickname: typeof id.nickname === "string" ? id.nickname : "",
      avatar: httpUrl(id.avatar),
      level: id.level === undefined ? null : id.level,
    },
  };
}

/* ===========================================================================
 * 仓库导入（计划 §7.3 / 契约 §4）
 *
 * 浏览器只做三类事：
 *   1. POST /repo-import/prepare|choose|submit（JSON，走本站 /api 转发，统一 BackendError）；
 *   2. 轮询 GitHub raw 上的票据状态文件 status.json（镜像前缀 + 路径 percent-encoding 变体绕开
 *      Fastly 对 query string 的忽略式缓存，404 视为尚未写出）；超时收口前再用一次 GitHub Contents
 *      API 做最终确认（仅此一次，不参与高频轮询）；
 *   3. 把 ready 的 module 形状交给 app.js 复用既有表单回填 / 查重 / 结果展示链路。
 * ZIP 字节始终不经过浏览器：Actions 从 Release 取包、校验、归档到 modules-repo。
 * =========================================================================== */

const REPO_IMPORT_TICKET_RE = /^[0-9a-f]{32}$/;
const REPO_IMPORT_PREPARE_TIMEOUT_MS = 8000;
const REPO_IMPORT_CHOOSE_TIMEOUT_MS = 8000;
const REPO_IMPORT_SUBMIT_TIMEOUT_MS = 20000;
const REPO_STATUS_FETCH_TIMEOUT_MS = 8000;
// 超时收口前的最后一次确认走 GitHub Contents API（未认证 60 次/小时，所以全程只调一次，
// 绝不放进高频轮询；也不带 If-None-Match——未认证请求的 304 同样扣额度）。
const REPO_IMPORT_STATUS_API_URL =
  "https://api.github.com/repos/SukiSU-Community/modules-repo/contents/status.json?ref=import-{ticket}";
// Fastly 对 raw 路径的缓存键不含 query string（?t= 时间戳被忽略，实测随机 cb 仍 X-Cache: HIT），
// 但路径里的 percent-encoding 会计入缓存键：同一文件的不同编码掩码首次请求均 X-Cache: MISS、
// 重复同一掩码才 HIT，且 GitHub 解码后返回完全相同的内容。编码槽位 = import(6) + ticket(32)
// + status.json(11) = 49 个 [A-Za-z0-9.] 字符，2^49 种掩码足以保证 300s（max-age=300）窗口不重复。
const REPO_STATUS_VARIANT_BITS_MAX = 49;
const REPO_STATUS_STATES = new Set([
  "queued",
  "choose",
  "resolving",
  "ready",
  "error",
  "archiving",
  "done",
  "failed",
]);

/**
 * 仓库输入归一：允许 `owner/repo` 简写（补成 https://github.com/owner/repo），
 * 其余（完整 URL、带 /tree 路径、非 github 域名等）一律交给 normalizeRepoUrl 严格判定。
 * 不合法返回空串，由调用方给中文提示，不在这里抛错（输入框里的半截内容不该炸掉事件处理）。
 */
export function normalizeRepoInput(raw) {
  const s = String(raw || "").trim();
  if (!s) return "";
  if (/^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+\/?$/.test(s)) {
    return normalizeRepoUrl(`https://github.com/${s.replace(/\/+$/, "")}`);
  }
  return normalizeRepoUrl(s);
}

function repoTicketOf(ticket) {
  const t = String(ticket || "").trim().toLowerCase();
  return REPO_IMPORT_TICKET_RE.test(t) ? t : "";
}

function repoAsStr(v) {
  return v === undefined || v === null ? "" : String(v);
}

function repoAsInt(v) {
  const n = Number(v);
  return Number.isFinite(n) && n > 0 ? Math.floor(n) : 0;
}

function normalizeRepoCandidate(c) {
  if (!c || typeof c !== "object") return null;
  const releaseId = repoAsInt(c.releaseId);
  const assetId = repoAsInt(c.assetId);
  // 两个 id 是 choose 请求的必填键，缺一个的候选按钮点了也必然被后端拒，直接丢弃。
  if (!releaseId || !assetId) return null;
  return {
    releaseId,
    assetId,
    tag: repoAsStr(c.tag),
    assetName: repoAsStr(c.assetName),
    size: repoAsInt(c.size),
    prerelease: c.prerelease === true,
    publishedAt: repoAsStr(c.publishedAt),
    digest: repoAsStr(c.digest),
  };
}

/**
 * 归一 status.json（契约 §4.6）。形状不对（非对象 / 未知 state / 缺关键字段）返回 null，
 * 调用方按「这一拍还没有可信状态」处理，绝不拿半截状态去渲染候选或卡片。
 */
export function normalizeRepoStatus(json) {
  if (!json || typeof json !== "object") return null;
  const state = repoAsStr(json.state);
  if (!state || !REPO_STATUS_STATES.has(state)) return null;
  const module =
    json.module && typeof json.module === "object"
      ? {
          id: repoAsStr(json.module.id),
          name: repoAsStr(json.module.name),
          version: repoAsStr(json.module.version),
          versionCode: repoAsStr(json.module.versionCode),
          author: repoAsStr(json.module.author),
          description: repoAsStr(json.module.description),
          updateJson: repoAsStr(json.module.updateJson),
        }
      : null;
  const chosen =
    json.chosen && typeof json.chosen === "object"
      ? {
          releaseId: repoAsInt(json.chosen.releaseId),
          assetId: repoAsInt(json.chosen.assetId),
          tag: repoAsStr(json.chosen.tag),
          assetName: repoAsStr(json.chosen.assetName),
        }
      : null;
  const result =
    json.result && typeof json.result === "object"
      ? { pr: repoAsStr(json.result.pr), prNumber: repoAsInt(json.result.prNumber) }
      : null;
  const sha256Raw = repoAsStr(json.sha256);
  return {
    v: json.v,
    ticket: repoAsStr(json.ticket),
    state,
    repo: repoAsStr(json.repo),
    at: repoAsInt(json.at),
    candidates: Array.isArray(json.candidates)
      ? json.candidates.map(normalizeRepoCandidate).filter(Boolean)
      : [],
    chosen,
    module,
    sha256: /^[0-9a-f]{64}$/i.test(sha256Raw) ? sha256Raw.toLowerCase() : "",
    size: repoAsInt(json.size),
    message: repoAsStr(json.message),
    code: repoAsStr(json.code),
    result,
  };
}

/** 仓库导入错误码文案查询：专用表优先，回退主表（bad_repo_url / rate_limited 等共用码）。 */
export function repoImportErrorText(code) {
  const c = repoAsStr(code);
  return REPO_IMPORT_ERROR_TEXT[c] || SUBMIT_ERROR_TEXT[c] || null;
}

/* ─────────────────────────────────────────────────────────────────────────────
 * 仓库导入失败层「下一步动作」决策（P3：禁止对一次性票据盲目重发 submit）
 *
 * 背景：/repo-import/submit 的票据是一次性的——Worker 在 submit 末尾把票据置为 submitted，
 * 重复 submit 一律 409 ticket_submitted；status.json 的 failed/error 也是终态；票据约 30 分钟
 * 过期（ticket_not_found / plan_expired）。失败层原来只有一个「重试」按钮，无条件重发 submit，
 * 对终态/失效票据只会反复撞同一面墙。这里把「按错误码 + HTTP 状态 + 最后已知 status.json 状态
 * 决定动作」抽成纯函数，app.js 的失败层只负责渲染与执行；tools/selftest.mjs 直接 import 本函数
 * 覆盖全部分支。
 *
 * 动作语义：
 *   poll      只恢复轮询 status.json（GET，只读），绝不重发 submit：submit 超时/网络中断但服务端
 *             可能已落 submitted/archiving、已受理后的轮询超时、ticket_submitted 且最后状态是
 *             archiving/done。
 *   resubmit  票据仍可提交的显式瞬时错误：429 限流、submit_in_progress 短锁、ticket_unreadable、
 *             ticket_not_ready、人机校验 403、其他 5xx（Worker 在票据置 submitted 前的失败），
 *             以及 dispatch_failed（新版 Worker 派发失败已回滚 plan/票据并释锁，票据可直接重提）。
 *   reprepare 一次性票据已死/失效：status.json failed/error 终态（asset_changed/bad_payload/
 *             归档失败等）、ticket_submitted（无在途证据）、ticket_not_found、plan_expired、
 *             ticket_status_invalid、ticket_mismatch、bad_asset。
 *   reauth    会话缺失/过期/UID 不符（session_required / ticket_forbidden / 401）：先重新核实身份。
 *   edit      票据在状态变更前被业务/表单/归属/处置闸拒绝（4xx 无终态码）：返回修改后可重提。
 *   dismiss   不适合重试（repo_import_disabled / too_many_tickets）：只给关闭出口。
 * ───────────────────────────────────────────────────────────────────────────── */
export const REPO_IMPORT_RETRY_ACTION = Object.freeze({
  POLL: "poll",
  RESUBMIT: "resubmit",
  REPREPARE: "reprepare",
  REAUTH: "reauth",
  EDIT: "edit",
  DISMISS: "dismiss",
});

/** status.json 的两个终态（resolve 段 error 与 archive 段 failed）。 */
const REPO_TERMINAL_STATUS_STATES = new Set(["failed", "error"]);

/**
 * @param {object|Error} err BackendError 或同形状普通对象（code/kind/status/detail/message）。
 * @param {object} [context] 额外上下文：lastState 为最后一次轮询到的 status.json state；
 *   statusState/statusCode 可直接传入；也兼容把它们放在 err 上。
 * @returns {{action:string, code:string, status:number, statusState:string, statusCode:string,
 *   lastState:string, reason:string, button:string, hint:string,
 *   secondary:{action:string, button:string}|null}}
 */
export function decideRepoImportRetry(err, context = {}) {
  // 注意：不能用 { ...err } 展开——Error 的 message 是不可枚举自有属性，展开会丢掉，
  // 而人机校验等分支要靠 message/detail 文案识别。这里直接读属性，context 覆盖 err 同名字段。
  const e = err && typeof err === "object" ? err : {};
  const ctx = context && typeof context === "object" ? context : {};
  const pick = (key) => (ctx[key] !== undefined ? ctx[key] : e[key]);
  const code = repoAsStr(pick("code")).trim();
  const kind = repoAsStr(pick("kind")).trim();
  const status = Number(pick("status")) || 0;
  const message = repoAsStr(pick("message"));
  const detail = pick("detail");
  const lastState = repoAsStr(pick("lastState")).trim().toLowerCase();
  let statusState = repoAsStr(pick("statusState") || pick("state")).trim().toLowerCase();
  let statusCode = repoAsStr(pick("statusCode")).trim();
  // repoStatusToError 把 {state, code, message} 序列化进 detail，这里统一捞出来，
  // 这样调用方只传一个 BackendError 也能判终态。
  if ((!statusState || !statusCode) && typeof detail === "string" && detail.trim().startsWith("{")) {
    try {
      const d = JSON.parse(detail);
      statusState = statusState || repoAsStr(d.state).trim().toLowerCase();
      statusCode = statusCode || repoAsStr(d.code).trim();
    } catch {
      /* detail 不是 JSON（网关 HTML 等）：忽略，走状态码/兜底分支 */
    }
  }
  const haystack = `${code} ${statusCode} ${kind} ${message} ${typeof detail === "string" ? detail : ""}`;

  const answer = (action, button, hint, reason, secondary = null) => {
    // 次动作（失败层第二个按钮）：
    // - poll 主动作时给「重新获取仓库」作为放弃轮询的出口（轮询长时间卡在 ready 时用）；
    // - ticket_submitted 死票主动作是 reprepare，但归档可能其实还在跑，补一个「继续查询进度」。
    let sec = secondary;
    if (!sec && action === REPO_IMPORT_RETRY_ACTION.POLL) {
      sec = { action: REPO_IMPORT_RETRY_ACTION.REPREPARE, button: "重新获取仓库" };
    }
    if (!sec && action === REPO_IMPORT_RETRY_ACTION.REPREPARE && reason === "ticket_submitted_dead") {
      sec = { action: REPO_IMPORT_RETRY_ACTION.POLL, button: "继续查询进度" };
    }
    // 所有 resubmit 失败（403 人机校验分支自己已写明）都走 retryBatch：若站点开启 Turnstile，
    // 上传失败时令牌已被收回，点击主按钮会 closeRun + 滚动到校验组件并 return，不会自动重发；
    // 校验通过后需用户回确认层手动再点「确认并上传」。统一补这句，避免按钮/hint 暗示自动续跑。
    const finalHint =
      action === REPO_IMPORT_RETRY_ACTION.RESUBMIT && reason !== "turnstile"
        ? `${hint}若站点已开启人机校验，点击后会先关闭本层并滚动到人机校验组件；完成校验后请重新打开确认层（点底栏「前往确认」或页面上方的「上传前确认」），再点「确认并从仓库提交」（票据仍有效，不会自动重发）。`
        : hint;
    return {
      action,
      code,
      status,
      statusState,
      statusCode,
      lastState,
      reason,
      button,
      hint: finalHint,
      secondary: sec,
    };
  };

  // 1) status.json 明确终态 failed/error：票据生命周期已结束，任何 submit 重发都无意义。
  if (REPO_TERMINAL_STATUS_STATES.has(statusState)) {
    const assetChanged = statusCode === "asset_changed";
    return answer(
      REPO_IMPORT_RETRY_ACTION.REPREPARE,
      "重新获取仓库并导入",
      assetChanged
        ? "归档时发现 Release 资产在你选择之后被重新上传或替换（asset_changed），本次已中止且不会创建 PR。请重新获取该仓库，确认选到最新资产后再提交。"
        : `后台已给出终态失败（${statusCode || statusState}）：这张一次性票据不能再提交，重试只会被拒绝。请重新获取该仓库的候选包，模块信息会在解析后自动回填；旧票据若仍有后台收尾，可在上传记录查看。`,
      "terminal_status"
    );
  }

  // 2) 已受理后的轮询超时 / submit 请求超时 / 无 HTTP 响应的网络中断：
  //    服务端可能已经把票据置为 submitted 并派发归档，先只读轮询，绝不盲目重发 submit。
  if (kind === "not-configured") {
    return answer(
      REPO_IMPORT_RETRY_ACTION.DISMISS,
      "关闭",
      "站点后端地址尚未配置（config.js 的 API_BASE 为空），仓库导入无法发起。这不是票据问题，配置好后端并刷新页面后再试。",
      "not_configured"
    );
  }
  if (
    code === "repo_import_pending" ||
    code === "repo_import_submit_timeout" ||
    (kind === "network" && status === 0)
  ) {
    if (code === "repo_import_pending" || lastState === "archiving" || lastState === "done") {
      return answer(
        REPO_IMPORT_RETRY_ACTION.POLL,
        "继续查询进度",
        "提交已被服务端受理，后台归档可能仍在进行；暂时没取到最终回执（状态文件缓存或同步延迟）不代表失败，也不代表已经合并。此操作只读取 status.json 查询进度，不会重新提交；查到 done / failed 后会自动给出结果，也可稍后在右上角头像菜单的「上传记录」查看归档与审核 PR 结果。",
        "accepted_pending"
      );
    }
    return answer(
      REPO_IMPORT_RETRY_ACTION.POLL,
      "继续查询进度",
      "提交请求超时或网络中断，但服务端可能已经受理并开始归档；暂未取到最终回执不代表失败。请先点「继续查询进度」读取后台状态，不要重复提交；若后台始终停在 ready，再重新获取，或稍后在「上传记录」查看。",
      "ambiguous_submit"
    );
  }

  // 3) Worker 票据生命周期码（repo-import.ts）。
  if (code === "ticket_submitted") {
    // 有在途证据（轮询见过 archiving/done）时先查进度，避免把正在归档的票据误判成死票。
    if (lastState === "archiving" || lastState === "done") {
      return answer(
        REPO_IMPORT_RETRY_ACTION.POLL,
        "继续查询进度",
        "这张票据已经提交，后台可能正在归档。请直接查询进度；重复提交会被服务端以 ticket_submitted 拒绝。",
        "ticket_submitted_inflight"
      );
    }
    return answer(
      REPO_IMPORT_RETRY_ACTION.REPREPARE,
      "重新获取仓库并导入",
      "这张票据已经提交过或已完结（ticket_submitted），不能重复 submit。请重新获取一张新票据；若你确认后台归档其实仍在进行，请点「继续查询进度」。",
      "ticket_submitted_dead"
    );
  }
  if (code === "dispatch_failed") {
    // 新版 Worker 在派发 archive 失败时会回滚本次提交：删 plan、票据回退到提交前快照并释放提交锁，
    // 因此票据仍可重新提交（不是 submitted 状态，不需要先轮询）。
    return answer(
      REPO_IMPORT_RETRY_ACTION.RESUBMIT,
      "重试提交",
      "归档任务调度失败（dispatch_failed）。服务端已回滚本次提交并释放票据提交锁，票据仍处于可提交状态；请点「重试提交」重新发起。若反复失败，稍后再试或重新获取仓库。",
      "dispatch_rolled_back"
    );
  }
  if (code === "ticket_not_found") {
    return answer(
      REPO_IMPORT_RETRY_ACTION.REPREPARE,
      "重新获取仓库并导入",
      "服务端找不到这张票据：它可能已过期（约 30 分钟）、被清理，或页面停留太久（ticket_not_found）。请重新从仓库获取。",
      "ticket_not_found"
    );
  }
  if (code === "plan_expired") {
    return answer(
      REPO_IMPORT_RETRY_ACTION.REPREPARE,
      "重新获取仓库并导入",
      "这张票据的导入计划已过期或已被处理（plan_expired），不能再提交。请重新从仓库获取并选择候选包。",
      "plan_expired"
    );
  }
  if (code === "ticket_status_invalid") {
    return answer(
      REPO_IMPORT_RETRY_ACTION.REPREPARE,
      "重新获取仓库并导入",
      "后台写出的状态文件内容不完整或格式不正确（ticket_status_invalid）。请重新获取仓库；若反复出现，请把票据号反馈给站点维护者。",
      "ticket_status_invalid"
    );
  }
  if (code === "ticket_mismatch") {
    return answer(
      REPO_IMPORT_RETRY_ACTION.REPREPARE,
      "重新获取仓库并导入",
      "提交的模块 ID / 版本代号 / 校验值与后台解析结果不一致（ticket_mismatch）。请不要手改只读字段，重新获取候选后再提交。",
      "ticket_mismatch"
    );
  }
  if (code === "bad_asset") {
    return answer(
      REPO_IMPORT_RETRY_ACTION.REPREPARE,
      "重新获取仓库并导入",
      "所选 Release 候选资产不合法（bad_asset，需要带 releaseId / assetId 的 .zip 资产）。请重新获取并在候选列表里选择一个模块 ZIP。",
      "bad_asset"
    );
  }
  if (code === "ticket_forbidden" || code === "session_required" || status === 401) {
    return answer(
      REPO_IMPORT_RETRY_ACTION.REAUTH,
      "重新核实身份",
      "仓库导入要求使用与当前酷安 UID 一致的 90 天会话令牌；当前令牌缺失、已过期，或酷安 UID 与发起时不一致。请先完成身份核实，再重新获取仓库。",
      "session_or_forbidden"
    );
  }
  if (code === "repo_import_disabled") {
    return answer(
      REPO_IMPORT_RETRY_ACTION.DISMISS,
      "关闭",
      "服务端暂时没有开启仓库导入（缺少归档所需配置，repo_import_disabled）。这不是票据问题，重试或重新获取都不会成功，请稍后再试或反馈站点维护者。",
      "disabled"
    );
  }
  if (code === "too_many_tickets") {
    return answer(
      REPO_IMPORT_RETRY_ACTION.DISMISS,
      "关闭",
      "同一酷安账号 30 分钟内的仓库导入票据已达上限（最多 5 张，含已完成/失败的票据）。请先完成或等待旧票据过期，再发起新的获取。",
      "ticket_cap"
    );
  }

  // 4) 显式瞬时错误：请求在票据状态变更前被拒，票据仍可提交。
  if (code === "submit_in_progress") {
    return answer(
      REPO_IMPORT_RETRY_ACTION.RESUBMIT,
      "重试提交",
      "同一模块的上一次提交还在服务端提交锁中（submit_in_progress）。正常情况下锁会一直持有到后台归档完成并由 complete 回调释放；若中途异常，最多 300 秒（5 分钟）自动过期。请稍等片刻再点「重试提交」，不要连续点击。",
      "lock_busy"
    );
  }
  if (code === "ticket_unreadable") {
    return answer(
      REPO_IMPORT_RETRY_ACTION.RESUBMIT,
      "重试提交",
      "服务端暂时读不到后台状态文件（GitHub raw 或加速镜像抖动、缓存延迟，ticket_unreadable）。票据仍然有效，稍后重试提交即可；若提交其实已被受理，也可改用「继续查询进度」只读查询，不要重复提交。",
      "status_unreadable"
    );
  }
  if (code === "ticket_not_ready") {
    return answer(
      REPO_IMPORT_RETRY_ACTION.RESUBMIT,
      "重试提交",
      "后台解析还没完成（状态尚未到 ready，ticket_not_ready），票据仍有效。可稍等几秒后重试提交；若长时间不就绪，请重新获取候选。",
      "not_ready"
    );
  }
  // Worker 的 Turnstile 失败响应只有 {ok:false,error}，没有 code；按 403 + 文案识别。
  if (status === 403 && /人机校验|turnstile/i.test(haystack)) {
    return answer(
      REPO_IMPORT_RETRY_ACTION.RESUBMIT,
      "重新完成校验",
      "人机校验未通过，或校验令牌已被一次性消费。点击后会关闭本层并滚动到人机校验组件；请重新完成校验，通过后请重新打开确认层（点底栏「前往确认」或页面上方的「上传前确认」），再点「确认并从仓库提交」（票据仍有效，不会自动重发）。",
      "turnstile"
    );
  }
  if (status === 429 || code === "rate_limited") {
    return answer(
      REPO_IMPORT_RETRY_ACTION.RESUBMIT,
      "重试提交",
      "服务端限流（HTTP 429）：请稍等一两分钟再点「重试提交」，不要连续点击；限流通常按 IP 每小时计数。",
      "rate_limited"
    );
  }
  if (status >= 500) {
    return answer(
      REPO_IMPORT_RETRY_ACTION.RESUBMIT,
      "重试提交",
      "服务端临时错误（HTTP 5xx）。除「归档调度失败」等已单独识别的情况外，这类错误发生在票据置为 submitted 之前，票据仍可提交；稍后重试即可，反复出现请把票据号反馈给站点。",
      "server_5xx"
    );
  }

  // 5) 其余 4xx：表单字段、来源/仓库、归属、处置台账等业务闸拒绝，票据在变更前被拒，
  //    返回修改后用同一张票据重新提交即可；不盲目重发原 payload。
  if (status >= 400) {
    return answer(
      REPO_IMPORT_RETRY_ACTION.EDIT,
      "返回修改",
      "服务端在票据进入归档前拒绝了本次提交（表单字段、来源/源码仓库、归属或处置校验等），票据仍然有效。请点「返回修改」按服务端说明调整后重新提交，无需重新获取仓库。",
      "client_validation"
    );
  }

  // 6) 没有任何状态码的未知错误：不替用户猜，也不盲目重发 submit，先回表单/关闭。
  return answer(
    REPO_IMPORT_RETRY_ACTION.EDIT,
    "返回修改",
    "暂无法判断该错误是否允许直接重试。为避免对一次性票据重复提交，请先返回检查表单与票据状态；若确认后台仍在处理，可关闭本层后在上传记录中查询。",
    "unknown"
  );
}

/**
 * 仓库导入三个 JSON POST 的共用通道：
 * 超时 / 断网 / 非 2xx（统一 backendFailure 映射，含仓库导入码表）/ 200 但 ok!==true。
 * timeoutOptions.code 会挂到超时错误上（submit 用它区分「POST 超时、可能已落库」，
 * 失败层据此只恢复轮询，而不是盲目重发 submit）；timeoutOptions.message 可定制超时文案。
 */
async function postRepoImport(path, payload, timeoutMs, timeoutOptions = {}) {
  if (!IS_API_CONFIGURED) {
    throw new BackendError(
      "not-configured",
      "后端地址还没配置：请在 config.js 填入 API_BASE 后再使用仓库导入。"
    );
  }
  let res;
  try {
    res = await fetchWithTimeout(
      url(path),
      {
        method: "POST",
        headers: { "content-type": "application/json", Accept: "application/json" },
        body: JSON.stringify(payload || {}),
      },
      timeoutMs
    );
  } catch (err) {
    if (err && err.name === "AbortError") {
      throw new BackendError(
        "network",
        timeoutOptions.message ||
          "请求超时：服务端暂未响应。仓库导入不会在后台重复发起，请稍后在原页面重试（已创建的票据仍可能在处理中）。",
        "",
        { code: timeoutOptions.code || "", owner: "us" }
      );
    }
    throw new BackendError("network", NETWORK_HINT);
  }
  let text = "";
  try {
    text = await res.text();
  } catch {
    text = "";
  }
  let json = null;
  try {
    json = text ? JSON.parse(text) : null;
  } catch {
    json = null;
  }
  if (!res.ok) throw backendFailure(res.status, json, text, "repoImport");
  if (!json || json.ok !== true) {
    // 200 但形状不对：不猜成功，走统一错误映射（后端通常仍会带 code 与原因）。
    throw backendFailure(res.status || 200, json, text, "repoImport");
  }
  return json;
}

/** POST /repo-import/prepare：校验仓库 + 90 天会话令牌，建票据并触发 Actions resolve。 */
export async function repoImportPrepare({ repoUrl, session, coolapkUid } = {}) {
  const json = await postRepoImport(
    "/repo-import/prepare",
    {
      repoUrl: repoAsStr(repoUrl).trim(),
      session: repoAsStr(session).trim(),
      coolapkUid: repoAsStr(coolapkUid).trim(),
    },
    REPO_IMPORT_PREPARE_TIMEOUT_MS
  );
  const ticket = repoTicketOf(json.ticket);
  if (!ticket) {
    throw new BackendError(
      "bad-response",
      "服务端已响应，但没有返回有效的导入票据（ticket）。请重试；反复出现请反馈给站点维护者。",
      JSON.stringify(json),
      { code: "bad_response", owner: "us" }
    );
  }
  return { ticket, state: repoAsStr(json.state) || "prepared" };
}

/** POST /repo-import/choose：多候选时把用户选中的 release/asset 告诉 Worker，再触发一次 resolve。 */
export async function repoImportChoose({
  ticket,
  releaseId,
  assetId,
  tag,
  assetName,
  session,
  coolapkUid,
} = {}) {
  const t = repoTicketOf(ticket);
  if (!t) {
    throw new BackendError(
      "rejected",
      "导入票据无效或已过期，请重新从仓库获取。",
      "",
      { code: "plan_expired", owner: "you" }
    );
  }
  const json = await postRepoImport(
    "/repo-import/choose",
    {
      ticket: t,
      releaseId: repoAsInt(releaseId),
      assetId: repoAsInt(assetId),
      tag: repoAsStr(tag),
      assetName: repoAsStr(assetName),
      session: repoAsStr(session).trim(),
      coolapkUid: repoAsStr(coolapkUid).trim(),
    },
    REPO_IMPORT_CHOOSE_TIMEOUT_MS
  );
  return { ticket: t, state: repoAsStr(json.state) || "resolving" };
}

/**
 * POST /repo-import/submit：提交 ready 的票据 + 表单 module（id/versionCode/sha256 以服务端
 * status.json 为准，客户端这几项仅用于一致性校验，不一致会被 ticket_mismatch 拒）。
 * 20s 超时：Worker 要复核 status.json、组装 pending 与 PR 计划并派发 archive。
 */
export async function repoImportSubmit(payload = {}) {
  const t = repoTicketOf(payload.ticket);
  if (!t) {
    throw new BackendError(
      "rejected",
      "导入票据无效或已过期，请重新从仓库获取。",
      "",
      { code: "plan_expired", owner: "you" }
    );
  }
  const json = await postRepoImport(
    "/repo-import/submit",
    { ...payload, ticket: t },
    REPO_IMPORT_SUBMIT_TIMEOUT_MS,
    {
      // submit 超时不能等同于「没提交」：Worker 可能已保存 submitted 票据并派发 archive。
      // 打专用码让失败层走「只恢复轮询」分支，绝不盲目重发 submit。
      code: "repo_import_submit_timeout",
      message:
        "提交请求超时（20 秒内未收到服务端响应）：服务端可能已经受理，后台归档也许正在进行。请先点「继续查询进度」读取 status.json，不要重复提交；若确认未受理，再重新获取。",
    }
  );
  return {
    ticket: t,
    state: repoAsStr(json.state) || "archiving",
    pr: json.result && typeof json.result === "object" ? repoAsStr(json.result.pr) : "",
  };
}

function sleepAbort(ms, signal) {
  return new Promise((resolve, reject) => {
    if (signal && signal.aborted) {
      reject(new DOMException("Aborted", "AbortError"));
      return;
    }
    const timer = setTimeout(resolve, ms);
    if (signal) {
      signal.addEventListener(
        "abort",
        () => {
          clearTimeout(timer);
          reject(new DOMException("Aborted", "AbortError"));
        },
        { once: true }
      );
    }
  });
}

/**
 * 构造带路径 percent-encoding 变体的 status.json URL（纯函数），绕开 Fastly 对 query string
 * 的忽略式缓存。
 *
 * 实测背景（2026-12，raw.githubusercontent.com 前置 Fastly，Cache-Control: max-age=300）：
 *   - `?t=<时间戳>` 被缓存键忽略：随机 cb 参数的两个请求都 X-Cache: HIT（同一个旧对象）；
 *   - 路径编码变体是不同 cache key：`status%2Ejson`、`%69mport-<ticket>/status.json`、
 *     `im%70ort-...` 首次请求均 X-Cache: MISS，重复同一编码才 HIT；GitHub 解码后返回内容与
 *     明文路径逐字节一致（200，真实票据状态文件同样验证）。
 *
 * 编码空间：把 `import-<ticket>` 目录段与 `status.json` 文件名里的每个 [A-Za-z0-9.] 字符按
 * 固定顺序当作一个 bit 槽（共 49 个），variantSeed 第 j 位为 1 就把第 j 个字符编码成 `%XX`
 * （点号编码为 `%2E`）。seed 在 [0, 2^49) 内与编码掩码一一对应，不同 seed 必产生不同 URL；
 * 调用方用 createRepoImportStatusSeedSource() 保证 300s 窗口内不重复（含跨页面刷新的时间桶）。
 *
 * @param {string} template CONFIG.REPO_IMPORT_STATUS_RAW 模板（含 {ticket} 占位）
 * @param {string} ticket 32 位 hex 票据；非法返回空串
 * @param {number} variantSeed 变体种子（非负整数）；相同 seed 必得相同 URL，便于测试与复现
 * @param {{mirrorPrefix?: string}} [options] 传镜像前缀时返回「前缀 + 完整 raw URL」
 *   （本项目镜像约定为「前缀 + 原 URL」，如 https://v4.gh-proxy.org/https://raw.githubusercontent.com/...）
 * @returns {string} 编码后的完整 URL（不含 query；`?t=` 由调用方追加）
 */
export function buildRepoImportStatusUrl(template, ticket, variantSeed, options = {}) {
  const t = repoTicketOf(ticket);
  const tpl = repoAsStr(template);
  if (!t || !tpl.includes("{ticket}")) return "";
  const raw = tpl.replace("{ticket}", t);
  // 拆出最后两级路径：<目录段 import-<ticket>>/<文件名 status.json>，其余部分（协议/主机/owner/repo）原样保留。
  const m = /^(.*\/)([^/]+)\/([^/?#]+)([?#].*)?$/.exec(raw);
  if (!m) return "";
  const dirSeg = m[2];
  const fileSeg = m[3];

  // 槽位按「先目录段、后文件名」排序，记录每个字符对应的 bit 位。
  const slotBit = new Map();
  let slotCount = 0;
  for (const segName of ["dir", "file"]) {
    const seg = segName === "dir" ? dirSeg : fileSeg;
    for (let i = 0; i < seg.length; i += 1) {
      if (/[A-Za-z0-9.]/.test(seg[i])) {
        slotBit.set(`${segName}:${i}`, slotCount);
        slotCount += 1;
      }
    }
  }
  const seed = normalizeVariantSeed(variantSeed, slotCount);
  const encodeSeg = (seg, segName) => {
    let out = "";
    for (let i = 0; i < seg.length; i += 1) {
      const ch = seg[i];
      const bit = slotBit.get(`${segName}:${i}`);
      if (bit !== undefined && seedBitSet(seed, bit)) {
        out += `%${ch.charCodeAt(0).toString(16).toUpperCase()}`;
      } else {
        out += ch;
      }
    }
    return out;
  };
  const encodedPath = `${m[1]}${encodeSeg(dirSeg, "dir")}/${encodeSeg(fileSeg, "file")}`;
  const mirror = repoAsStr(options.mirrorPrefix).trim();
  if (!mirror) return encodedPath;
  // 镜像前缀统一成「以 / 结尾再拼完整 URL」，兼容配置里漏写结尾斜杠的情况。
  return `${mirror.replace(/\/+$/, "")}/${encodedPath}`;
}

function normalizeVariantSeed(seed, slotCount) {
  const bits = Math.max(1, Math.min(slotCount, REPO_STATUS_VARIANT_BITS_MAX));
  const max = 2 ** bits;
  const n = Number(seed);
  if (!Number.isFinite(n) || n < 0) return 0;
  return Math.floor(n) % max;
}

function seedBitSet(seed, bit) {
  return Math.floor(seed / 2 ** bit) % 2 === 1;
}

/**
 * 变体种子源（有状态小工厂；buildRepoImportStatusUrl 本身保持纯函数）。
 * 布局：毫秒时间桶 × 256 + 同毫秒内 8bit 单调计数（初始随机，降低同一毫秒刷新页面撞种子的概率）。
 * 时间桶让页面刷新后也不会从 0 复用旧掩码；计数保证同一毫秒内镜像/直连/重试多个候选不撞车。
 * 当前毫秒时间戳约 1.8e12，×256 后约 4.6e14，小于 2^49，不会被掩码截断。
 */
export function createRepoImportStatusSeedSource(now = () => Date.now()) {
  let counter = Math.floor(Math.random() * 256);
  return function nextRepoStatusSeed() {
    counter = (counter + 1) & 0xff;
    return Math.floor(now()) * 256 + counter;
  };
}

let sharedRepoStatusSeedSource = null;
function getRepoStatusSeedSource() {
  if (!sharedRepoStatusSeedSource) {
    sharedRepoStatusSeedSource = createRepoImportStatusSeedSource();
  }
  return sharedRepoStatusSeedSource;
}

/** 超时兜底用的 GitHub Contents API 地址（Accept: raw 时直接返回 status.json 文件正文）。 */
export function buildRepoImportStatusApiUrl(ticket) {
  const t = repoTicketOf(ticket);
  return t ? REPO_IMPORT_STATUS_API_URL.replace("{ticket}", t) : "";
}

/** 单次状态文件 GET：自带 8s 超时，并与调用方 signal 联动；cache:'no-store' 防中间层缓存。 */
function fetchStatusOnce(target, externalSignal) {
  const ctl = new AbortController();
  const timer = setTimeout(() => ctl.abort(), REPO_STATUS_FETCH_TIMEOUT_MS);
  const onAbort = () => ctl.abort();
  if (externalSignal) {
    if (externalSignal.aborted) ctl.abort();
    else externalSignal.addEventListener("abort", onAbort, { once: true });
  }
  return fetch(target, {
    method: "GET",
    headers: { Accept: "application/json" },
    cache: "no-store",
    signal: ctl.signal,
  }).finally(() => {
    clearTimeout(timer);
    if (externalSignal) externalSignal.removeEventListener("abort", onAbort);
  });
}

/**
 * 读一次票据状态文件。
 *
 * 候选 URL 顺序：选中的镜像前缀（app.js 传入 mirrorPrefix，且 state.mirror 开启时）
 * + raw 地址，随后直连 raw；每个候选的每次尝试都用 buildRepoImportStatusUrl 生成一个新的
 * 路径 percent-encoding 变体并追加 `?t=<Date.now()>`（query 对 Fastly 缓存键无效，保留只为
 * 兼容会看 query 的镜像层；真正绕开 Fastly 300s 缓存的是路径编码变体）。镜像前缀机制与下载
 * 共用同一份 CONFIG.GH_PROXY_PREFIXES 与探测缓存，不在本文件复制第二份列表。
 *
 * 404 的语义是「状态文件还没被 Actions 写出来」（分支/文件尚未 push）：所有候选都 404
 * 时返回 null，交给轮询继续等。镜像可能对不存在的文件误回 404，所以先试镜像再试直连。
 * 5xx / 网络错误 / JSON 解析失败会换候选或在同一候选重试一次；全部失败才抛 BackendError，
 * 轮询循环会吞掉单次错误继续，直到超时。
 */
export async function fetchRepoImportStatus(ticket, options = {}) {
  const t = repoTicketOf(ticket);
  if (!t || !CONFIG.REPO_IMPORT_STATUS_RAW) return null;
  const stamp = Date.now();
  const prefix = repoAsStr(options.mirrorPrefix).trim();
  const mirrorEnabled = options.useMirror !== false && Boolean(prefix);
  // options.seedSource 仅供测试注入确定性种子；生产用模块内共享的时间桶种子源。
  const seedSource =
    typeof options.seedSource === "function" ? options.seedSource : getRepoStatusSeedSource();
  const candidates = [];
  if (mirrorEnabled) candidates.push({ mirrorPrefix: prefix });
  candidates.push({ mirrorPrefix: "" });

  let lastError = null;
  let sawNotFound = false;
  for (const candidate of candidates) {
    for (let attempt = 0; attempt < 2; attempt += 1) {
      // 每次尝试都换一个新编码掩码：重试也不重复上一次的 Fastly 缓存键（镜像错误页同理）。
      const encodedUrl = buildRepoImportStatusUrl(
        CONFIG.REPO_IMPORT_STATUS_RAW,
        t,
        seedSource(),
        candidate.mirrorPrefix ? { mirrorPrefix: candidate.mirrorPrefix } : {}
      );
      const target = `${encodedUrl}?t=${stamp}`;
      try {
        const res = await fetchStatusOnce(target, options.signal);
        if (res.status === 404) {
          sawNotFound = true;
          break; // 换下一候选（镜像 404 不代表源站 404）
        }
        if (!res.ok) {
          lastError = new BackendError(
            "network",
            `读取仓库导入状态失败（HTTP ${res.status}）。`,
            "",
            { code: "ticket_unreadable", owner: "us" }
          );
          break; // 5xx 不重试同一候选，直接换直连
        }
        const text = await res.text();
        let json = null;
        try {
          json = text ? JSON.parse(text) : null;
        } catch {
          json = null;
        }
        const status = normalizeRepoStatus(json);
        if (status) return status;
        // 200 但 JSON 形状不对：可能是镜像回了错误页，同一候选重试一次再换候选。
        lastError = new BackendError(
          "bad-response",
          "仓库导入状态文件内容无法解析（可能被镜像替换成了错误页）。",
          text.slice(0, 300),
          { code: "ticket_unreadable", owner: "us" }
        );
        if (attempt === 0) await sleepAbort(500, options.signal);
      } catch (err) {
        if (err && err.name === "AbortError") throw err;
        lastError = err;
        if (attempt === 0) await sleepAbort(500, options.signal);
      }
    }
  }
  // 每个候选都明确 404：文件尚未写出，按「排队中」返回 null。
  if (sawNotFound && !lastError) return null;
  // 镜像 404 但直连网络失败等混合情况：抛出最后一个错误，轮询下一拍继续。
  throw (
    lastError ||
    new BackendError("network", "暂时读不到仓库导入状态（网络或镜像不可达）。", "", {
      code: "ticket_unreadable",
      owner: "us",
    })
  );
}

/**
 * 超时收口前的「最后一次确认」：用 GitHub Contents API 读同一个 status.json（raw 媒体类型）。
 *
 * 与高频轮询严格分开：pollRepoImport 只在到达超时阈值时调用本函数一次，不进轮询循环。
 * 未认证 GitHub API 只有 60 次/小时额度，因此：
 *   · 只在超时兜底时调用一次（一次 poll 生命周期最多一次）；
 *   · 不发 If-None-Match 条件请求——未认证请求即使 304 也照样扣额度；
 *   · 403 限流 / 404 / 5xx / 网络失败 / 超时 / 脏 JSON 一律静默返回 null，
 *     调用方退回「返回最后状态 / null」的原行为，不因为兜底失败而制造新的报错。
 * 外部 signal 中止（用户离开页面）时抛 AbortError，与其他读取路径保持一致。
 */
async function fetchRepoImportStatusViaApi(ticket, externalSignal) {
  const url = buildRepoImportStatusApiUrl(ticket);
  if (!url) return null;
  const ctl = new AbortController();
  const timer = setTimeout(() => ctl.abort(), REPO_STATUS_FETCH_TIMEOUT_MS);
  const onAbort = () => ctl.abort();
  if (externalSignal) {
    if (externalSignal.aborted) ctl.abort();
    else externalSignal.addEventListener("abort", onAbort, { once: true });
  }
  try {
    const res = await fetch(url, {
      method: "GET",
      // 显式要 raw 正文：Contents API 默认回 JSON 信封（内容 base64），raw 媒体类型直接给文件字节。
      headers: { Accept: "application/vnd.github.raw+json" },
      cache: "no-store",
      signal: ctl.signal,
    });
    if (res.status === 404 || !res.ok) return null;
    const text = await res.text();
    let json = null;
    try {
      json = text ? JSON.parse(text) : null;
    } catch {
      json = null;
    }
    // 形状不对（脏 JSON / 错误页）同样按「没拿到可信状态」处理。
    return normalizeRepoStatus(json);
  } catch (err) {
    if (err && err.name === "AbortError") throw err;
    return null;
  } finally {
    clearTimeout(timer);
    if (externalSignal) externalSignal.removeEventListener("abort", onAbort);
  }
}

/**
 * 轮询票据状态。节奏（计划 §7.3）：开始后前 20 秒每 1.5 秒一次，之后每 3 秒一次；
 * 直到 `until(status)` 命中、外部 signal 中止，或超过 timeoutMs（默认 120s；归档段传 180s）。
 *
 * 单次读取失败（网络抖动 / 镜像不可达 / 解析失败）不中断轮询，下一拍继续；
 * 到达超时阈值时，先用 GitHub Contents API 做仅一次的最终确认（见 fetchRepoImportStatusViaApi），
 * 仍无终态才返回最后一次有效状态（一次都没读到时返回 null；调用方给中文超时提示；提交被受理后可在网页「上传记录」#/records 查看，提交前/回滚后可能暂无记录；Worker GET /progress 是会话 UID 维度的收录进度台账，不按票据查询）。
 * onState 在每次拿到有效状态时回调（界面可据此刷新进度文案）。
 */
export async function pollRepoImport(ticket, options = {}) {
  const t = repoTicketOf(ticket);
  if (!t) return null;
  const {
    until = null,
    timeoutMs = 120000,
    onState = null,
    signal = null,
    mirrorPrefix = "",
    useMirror = true,
    // 仅供测试注入确定性变体种子源；生产不传，使用模块内共享的时间桶种子源。
    seedSource = null,
  } = options;
  const started = Date.now();
  let last = null;
  for (;;) {
    if (signal && signal.aborted) throw new DOMException("Aborted", "AbortError");
    try {
      const status = await fetchRepoImportStatus(t, {
        mirrorPrefix,
        useMirror,
        signal,
        seedSource,
      });
      if (status) {
        last = status;
        if (typeof onState === "function") {
          try {
            onState(status);
          } catch {
            /* 界面回调抛错不能杀掉轮询 */
          }
        }
        if (typeof until === "function" && until(status)) return status;
      }
    } catch (err) {
      if (err && err.name === "AbortError") throw err;
      // 单次读取失败：吞掉，按节奏进入下一拍；超时由下面的 elapsed 判定收口。
    }
    const elapsed = Date.now() - started;
    if (elapsed >= timeoutMs) {
      // 超时收口前仅一次的 GitHub API 最终确认：raw 可能被 Fastly 300s 缓存卡住，
      // 而归档其实已完成。API 失败/限流/脏数据静默忽略，行为退回「返回最后状态」。
      let apiStatus = null;
      try {
        apiStatus = await fetchRepoImportStatusViaApi(t, signal);
      } catch (err) {
        if (err && err.name === "AbortError") throw err;
        apiStatus = null;
      }
      if (apiStatus) {
        last = apiStatus;
        if (typeof onState === "function") {
          try {
            onState(apiStatus);
          } catch {
            /* 界面回调抛错不能杀掉轮询 */
          }
        }
        if (typeof until === "function" && until(apiStatus)) return apiStatus;
      }
      return last;
    }
    const delay = elapsed < 20000 ? 1500 : 3000;
    await sleepAbort(delay, signal);
  }
}


/**
 * 「我的模块」：`GET /mine`（令牌走 `Authorization: Bearer`，不再放进查询串）—— 契约 §3.2。
 *
 * 三档结果，页面上的处理完全不同，所以这里不许把它们压成同一个 false：
 *   · `{ ok: true, modules, degraded }` —— 服务端认这串令牌，给了清单。
 *     `degraded: true` 的意思是**索引此刻读不到**，清单是空的或不完整的：页面照常显示，
 *     不报错、不挡首投（一次索引抖动不该把「我的模块」变成一句红错）。
 *   · `{ ok: false, transient: true }` —— 这一次问不到答案（断网 / 超时 / 5xx / 非 JSON）。
 *     **不许清本地令牌**：一次断网就把 90 天的会话销毁，比不显示这一格糟得多。
 *   · `{ ok: false }` —— 服务端明确说这串令牌不能用了（json.ok !== true）。
 *
 * 鉴权只认会话令牌，与 checkSession 同一份 `SESSION_TOKEN_RE`：形状不对就不发请求，
 * 白打一次只会让后端多一条无意义的账。
 */
/**
 * 用静态快照本地拼装「我的模块」（Task G A4）：
 *   data/pub/mine.json 提供 mine（uid→ids）与 subs（uid→最近投稿 PR 条目），
 *   再用公开索引补名称/作者/版本/仓库地址/版本清单。
 * 只在 uid 形状合法、mine.json 与索引都可用时返回；否则返回 null 由调用方回落 Worker /mine。
 * 与 Worker /mine 一样不校验令牌有效性（mine.json 是按 uid 的公开投影；真正的提交闸门仍在 Worker）。
 */
async function assembleMineFromPub(uid) {
  const [minePub, indexRaw] = await Promise.all([fetchPub("mine.json"), loadIndexRaw()]);
  if (!minePub || minePub.v !== 1 || !minePub.mine || !minePub.subs || !indexRaw) return null;
  let index;
  try {
    index = normalizeIndex(indexRaw);
  } catch {
    return null;
  }
  const byId = new Map(index.modules.map((m) => [m.id, m]));
  const ids = new Set();
  for (const id of Array.isArray(minePub.mine[uid]) ? minePub.mine[uid] : []) {
    if (id) ids.add(String(id));
  }
  // subs 里同一 id 可能有多条（不同版本/多次投稿），保留最新一条的 PR 与时间。
  const subBy = new Map();
  for (const entry of Array.isArray(minePub.subs[uid]) ? minePub.subs[uid] : []) {
    if (!entry || !entry.id) continue;
    const id = String(entry.id);
    ids.add(id);
    const prev = subBy.get(id);
    if (!prev || Number(entry.at || 0) >= Number(prev.at || 0)) subBy.set(id, entry);
  }
  const modules = [];
  for (const id of ids) {
    const m = byId.get(id);
    const sub = subBy.get(id);
    const vc =
      sub && Number.isFinite(Number(sub.versionCode)) && Number(sub.versionCode) > 0
        ? Number(sub.versionCode)
        : m && m.latest && Number(m.latest.versionCode) > 0
          ? Number(m.latest.versionCode)
          : "";
    let version = "";
    if (m) {
      const hit = (m.versions || []).find((v) => Number(v && v.versionCode) === Number(vc));
      version = hit ? String(hit.version || "") : m.latest ? String(m.latest.version || "") : "";
    }
    // subs[].pr 在公开投影里是数字（pub-export 直出 PR 号）；Worker /mine 则已经转成完整 URL。
  // 两种形状都统一成可渲染的链接；数字必须拼仓库 PR 地址，不能丢给 safeUrl(row.pr) 当相对路径。
  const prRaw = sub ? sub.pr : "";
  const prNum = typeof prRaw === "number" ? prRaw : /^\d+$/.test(String(prRaw || "")) ? Number(prRaw) : NaN;
  const pr = Number.isInteger(prNum) && prNum > 0
    ? `https://github.com/SukiSU-Community/modules-repo/pull/${prNum}`
    : typeof prRaw === "string" ? prRaw : "";
  modules.push({
    id,
    name: m ? m.name : id,
    author: m ? m.author : "",
    source: m ? m.source : "",
    version,
    versionCode: vc === "" ? "" : String(vc),
    // 静态快照不含整包 sha256（记录页/预填不依赖它；一键更新会重新选包计算）。
    sha256: "",
    pr,
    time: sub && Number.isFinite(Number(sub.at)) ? Math.floor(Number(sub.at)) : 0,
      submittedAt: "",
      repoUrl: m ? m.repoUrl || "" : "",
      versions: m && Array.isArray(m.versions)
        ? m.versions.map((v) => String((v && v.version) || "")).filter(Boolean)
        : [],
    });
  }
  // 有投稿时间的在前，其余按 id 稳定排序（Worker 侧排序不可见，这里保证每次渲染顺序一致）。
  modules.sort((a, b) => (b.time || 0) - (a.time || 0) || a.id.localeCompare(b.id));
  return { ok: true, modules, degraded: false, source: "static" };
}

export async function fetchMine(token, options = {}) {
  const t = String(token || "").trim();
  if (!SESSION_TOKEN_RE.test(t)) return { ok: false };
  // 调用方传了当前会话 uid 时优先静态拼装（零 Worker 请求）；没传 uid（旧调用/测试）直接走 Worker。
  const uid = String((options && options.uid) || "").trim();
  if (isCoolapkUid(uid)) {
    const assembled = await assembleMineFromPub(uid);
    if (assembled) return assembled;
  }
  return fetchMineRemote(t);
}

async function fetchMineRemote(t) {
  if (!IS_API_CONFIGURED) return { ok: false };
  let res;
  try {
    res = await fetchWithTimeout(
      url("/mine"),
      { method: "GET", headers: { Accept: "application/json", Authorization: `Bearer ${t}` } },
      SESSION_TIMEOUT_MS
    );
  } catch {
    return { ok: false, transient: true };
  }
  // 只有 401/403 是「服务端看了令牌并拒了」；其余非 2xx（5xx / 429 / 404 端点没上线）
  // 都是「此刻问不到」—— 与 checkSession 同一条口径，理由也同一条：一次部署中的 502
  // 不该让所有人的「我的模块」变成「你的令牌失效了」。
  if (!res.ok) return { ok: false, transient: res.status !== 401 && res.status !== 403 };
  let json;
  try {
    json = await res.json();
  } catch {
    return { ok: false, transient: true };
  }
  if (!json || json.ok !== true) return { ok: false };
  const rows = Array.isArray(json.modules) ? json.modules : [];
  const modules = [];
  for (const row of rows) {
    if (!row || typeof row !== "object") continue;
    const id = row.id === undefined || row.id === null ? "" : String(row.id).trim();
    // 没有模块 ID 的条目在页面上做不了任何事（既不能显示成「你的模块」，也没法预填）——
    // 丢掉它，而不是让一张空卡混进队列。
    if (!id) continue;
    modules.push({
      id,
      name: typeof row.name === "string" ? row.name : "",
      author: typeof row.author === "string" ? row.author : "",
      source: typeof row.source === "string" ? row.source : "",
      version: row.version === undefined || row.version === null ? "" : String(row.version),
      versionCode: row.versionCode === undefined || row.versionCode === null ? "" : String(row.versionCode),
      sha256: typeof row.sha256 === "string" ? row.sha256 : "",
      // 三样后端都可能没回（旧部署）：回来了才带上，没回就留空由页面「有就显示」——
      // 绝不在这里编一个时间或拼一条 PR 地址。
      pr: typeof row.pr === "string" ? row.pr : "",
      // 后端一直把最近提交时间放在 `time`（毫秒数字，与索引 versions[].time 同单位）；
      // 老前端只认 submittedAt 字符串，于是「最近提交」永远不显示。现在两个都认：time 优先。
      time: Number.isFinite(Number(row.time)) && Number(row.time) > 0 ? Math.floor(Number(row.time)) : 0,
      submittedAt: typeof row.submittedAt === "string" ? row.submittedAt : "",
      // 源码仓库：以前 /mine 没回、前端却去读 row.repoUrl，预填那一格永远是空的。
      repoUrl: typeof row.repoUrl === "string" ? row.repoUrl : "",
      // 投稿过的版本：只认字符串/数字组成的数组，其余一律当没给。
      versions: Array.isArray(row.versions)
        ? row.versions.filter((v) => typeof v === "string" || typeof v === "number").map((v) => String(v))
        : [],
    });
  }
  // degraded 只认后端明确说的 true：读不懂的字段按「没降级」处理，
  // 否则一次字段改名就能让整页都在说「索引读不到」。
  return { ok: true, modules, degraded: json.degraded === true };
}

/** 静态上限文件的同源地址：相对当前页面解析，本地预览与线上 Pages 都指向同一份 data/limits.json。 */
function limitsUrl() {
  const rel = "data/limits.json";
  try {
    if (typeof location !== "undefined" && location.href) return new URL(rel, location.href).href;
  } catch {
    /* 解析不了就退回相对路径 */
  }
  return rel;
}

/**
 * 读本站静态文件 `data/limits.json` 里的服务上限：
 *   `maxBytes` = **单枚**上限（键名沿用旧接口）、`maxTotalBytes` = 整套、`maxModules` = 枚数，
 *   另有 `reportLimits`（举报判定门槛）与 `commentLimits`（评论限制）。
 *
 * 为什么不每次请求 Worker `GET ${API_BASE}/`：
 *   - 以前每次进上传页 / 说明页 / 举报页都要打一次 Worker（24 小时内按浏览器缓存），
 *     而这些数字几乎不变。改为随站点部署的静态 JSON 后，静态资源请求不消耗 Worker / Functions 额度。
 *   - 修改上限：直接改 `public/data/limits.json` 再部署（记得同步 Worker 里的常量）。
 *
 * 读不到就是读不到，不许拿一个好看的数字顶上去：`fields` 逐条记着哪一条有值、哪一条没有。
 * 没有的那一条前端**不拦**（拦就是替服务端编一个上限），页面上写「未提供这一条，由服务端拒」。
 * 失败不抛错：静态文件缺失或网络失败时页面照常浏览与填表。
 * from 字段：success 用 "static"，缺文件 / 读取失败是 "unreachable"，文件里三条全空是 "no-field"。
 */
export async function fetchServiceLimits() {
  const empty = { maxBytes: null, maxTotalBytes: null, maxModules: null, fields: {}, from: "unreachable" };
  let res;
  try {
    res = await fetchWithTimeout(
      limitsUrl(),
      { method: "GET", headers: { Accept: "application/json" }, cache: "no-cache" },
      READ_TIMEOUT_MS
    );
  } catch {
    return empty;
  }
  if (!res.ok) return empty;
  let json;
  try {
    json = await res.json();
  } catch {
    return empty;
  }
  // 只收「正整数」那一种值：NaN、字符串、0、负数都算没提供，不算「上限 0」。
  const pick = (key) => {
    const n = Number(json?.[key]);
    return Number.isFinite(n) && n > 0 ? Math.floor(n) : null;
  };
  const out = {
    maxBytes: pick("maxBytes"),
    maxTotalBytes: pick("maxTotalBytes"),
    maxModules: pick("maxModules"),
    from: "static",
  };
  /* 举报那一格的限制跟着同一份静态文件走（`reportLimits`）。前端不许抄第二份：
     后端把「一次几条引用」「单条至少几字节」改一个数，页面还在教用户按旧的门槛填材料，
     而那些填法会一条条撞上「不成立」—— 这是把自家改动写成用户的错。 */
  const rl = json && typeof json.reportLimits === "object" ? json.reportLimits : null;
  const pickIn = (src, key) => {
    const n = Number(src?.[key]);
    return Number.isFinite(n) && n > 0 ? Math.floor(n) : null;
  };
  out.report = rl
    ? {
        maxEvidenceItems: pickIn(rl, "maxEvidenceItems"),
        minQuoteBytes: pickIn(rl, "minQuoteBytes"),
        maxQuoteChars: pickIn(rl, "maxQuoteChars"),
        maxReasonChars: pickIn(rl, "maxReasonChars"),
        maxBodyBytes: pickIn(rl, "maxBodyBytes"),
        perIpPerHour: pickIn(rl, "perIpPerHour"),
        perUidPerHour: pickIn(rl, "perUidPerHour"),
      }
    : null;
  /* 评论口径同样来自这份静态文件（commentLimits）：拿到后立刻写进 COMMENT_LIMITS，
     页面按最新数字渲染与校验。 */
  const cl = json && typeof json.commentLimits === "object" ? json.commentLimits : null;
  if (cl) {
    const mc = pickIn(cl, "maxChars");
    const mn = pickIn(cl, "minChars");
    const isec = pickIn(cl, "moduleIntervalSec");
    const daily = pickIn(cl, "dailyLimit");
    if (mc !== null) COMMENT_LIMITS.maxChars = mc;
    if (mn !== null) COMMENT_LIMITS.minChars = mn;
    if (isec !== null) COMMENT_LIMITS.moduleIntervalSec = isec;
    if (daily !== null) COMMENT_LIMITS.dailyLimit = daily;
    out.comment = {
      maxChars: COMMENT_LIMITS.maxChars,
      minChars: COMMENT_LIMITS.minChars,
      moduleIntervalSec: COMMENT_LIMITS.moduleIntervalSec,
      dailyLimit: COMMENT_LIMITS.dailyLimit,
    };
  } else {
    out.comment = null;
  }
  out.fields = {
    maxBytes: out.maxBytes !== null,
    maxTotalBytes: out.maxTotalBytes !== null,
    maxModules: out.maxModules !== null,
  };
  // 三条一条都没有 == 静态文件里没写上限，from 要说成 no-field 而不是 static。
  if (!Object.values(out.fields).some(Boolean)) return { ...empty, from: "no-field" };
  return out;
}

function httpUrl(value) {
  if (typeof value !== "string" || !value) return "";
  try {
    const u = new URL(value);
    return u.protocol === "https:" || u.protocol === "http:" ? u.href : "";
  } catch {
    return "";
  }
}

/**
 * 读索引与读公示都必须绕过本地缓存。
 *
 * 实测：jsDelivr 对 `@分支` 形式的地址回的是 `Cache-Control: public, max-age=604800`
 * —— 七天。也就是说源站清完缓存之后，**浏览器/管理器里那份旧索引还能留七天**，
 * 而「这个模块被下架了」恰恰是最不能拿旧数据回答的问题。`no-cache` 是「每次问服务器
 * 要不要重取」，配合对方给的弱 ETag 通常只是一个 304，代价很小。
 * 订阅端（管理器 App 自己发的那个请求）不归本站管，所以这一层只能把本站自己的页面钉住。
 */
const FRESH = { method: "GET", cache: "no-cache" };

/**
 * 同源静态数据用浏览器默认缓存策略：由服务端 `Cache-Control` 决定新鲜度
 * （_headers 对 index / dispositions 给 60s、对 readme / releases / evidence 给 300s），
 * 有效期内再次打开页面不会重复发请求；跨域地址（对方可能给 7 天长缓存）仍用 FRESH。
 */
const CACHEABLE = { method: "GET" };
function readCacheOpts(target) {
  try {
    if (typeof location !== "undefined" && new URL(target, location.href).origin === location.origin) {
      return CACHEABLE;
    }
  } catch {
    /* 不是合法 URL 就按旧策略走 */
  }
  return FRESH;
}

/** 拉公开索引（MMRL 格式）并归一化。 */
export async function fetchIndex() {
  if (!CONFIG.INDEX_URL.trim()) {
    throw new BackendError("not-configured", "公开索引地址还没配置：请在 config.js 填入 INDEX_URL。");
  }
  // 主链路是静态快照（不占 Worker 额度）；只有它取不到时才退回同源 Worker 镜像 /api/index.json，
  // 且只在失败这一下多花 1 次 Worker 请求 —— 静态链路出故障时页面不至于整页空白。
  const targets = [CONFIG.INDEX_URL.trim()];
  if (IS_API_CONFIGURED) targets.push(url("/index.json"));
  let lastErr = null;
  for (const target of targets) {
    let res;
    try {
      res = await fetchWithTimeout(target, readCacheOpts(target), READ_TIMEOUT_MS);
    } catch {
      lastErr = new BackendError(
        "network",
        "无法读取公开索引。可能是地址写错、该主机不允许浏览器跨域读取，或网络不通。"
      );
      continue;
    }
    if (!res.ok) {
      lastErr = new BackendError("bad-response", `索引返回 HTTP ${res.status}。`);
      continue;
    }
    let json;
    try {
      json = await res.json();
    } catch {
      lastErr = new BackendError("bad-response", "索引不是合法 JSON，没法解析。");
      continue;
    }
    return normalizeIndex(json);
  }
  throw lastErr || new BackendError("network", "无法读取公开索引。");
}

/**
 * 互动读数归一：缺失 / 读不成数 / 负数一律 0。
 *
 * 索引里的 likes / comments 由 Worker 回写注入，老索引里根本没有这两格；而卡片页脚会把这个数
 * 念成「当前 N 个赞」—— NaN 漏到 aria-label 里，读屏听到的就是一句假话。
 */
function engageCount(value) {
  const n = Math.floor(Number(value));
  return Number.isFinite(n) && n > 0 ? n : 0;
}

/** 毫秒时间戳归一：缺失 / 非数字 / 非正数一律 0（排序时 0 表示「没有时间」，排最后）。 */
function stampCount(value) {
  const n = Math.floor(Number(value));
  return Number.isFinite(n) && n > 0 ? n : 0;
}

/** 自动检查标签的固定顺序，与索引仓库 scripts/auto-check.mjs 的 AUTO_CHECK_FEATURES 一致。 */
export const AUTO_CHECK_FEATURES = ["network", "exec", "binary", "system", "delete", "privacy", "partial"];

/**
 * 归一索引里的 autoCheck 摘要。只认官方 schema 与 low/medium/high 三档；
 * 形状读不懂就返回 null（界面不展示），不猜、不把未知字符串当风险等级。
 */
export function normalizeAutoCheck(raw) {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) return null;
  if (raw.schema !== "sukisu-auto-check-v1") return null;
  if (!["low", "medium", "high"].includes(raw.risk)) return null;
  const checkedAt = Math.floor(Number(raw.checkedAt));
  if (!Number.isFinite(checkedAt) || checkedAt <= 0) return null;
  const input = Array.isArray(raw.features) ? raw.features : [];
  return {
    risk: raw.risk,
    features: AUTO_CHECK_FEATURES.filter((key) => input.includes(key)),
    checkedAt,
  };
}

export function normalizeIndex(json) {
  if (!json || typeof json !== "object" || !Array.isArray(json.modules)) {
    throw new BackendError("bad-response", "索引 JSON 里没有 modules 数组，不像 MMRL 格式。");
  }
  return {
    name: typeof json.name === "string" ? json.name : "",
    lastUpdate: typeof json.lastUpdate === "number" ? json.lastUpdate : null,
    modules: json.modules.map((m) => {
      const versions = Array.isArray(m.versions) ? m.versions : [];
      // 契约 §1 的 `prerelease: true`：预发布版本参与历史列表，但「最新版」默认取正式版；
      // 只有模块全是预发布时才退回预发布（卡片会带上「预发布」标记）。
      const maxVersion = versions.reduce(
        (best, v) => (best && Number(best.versionCode) >= Number(v.versionCode) ? best : v),
        null
      );
      const latestStable = versions.reduce((best, v) => {
        if (!v || v.prerelease === true) return best;
        return best && Number(best.versionCode) >= Number(v.versionCode) ? best : v;
      }, null);
      const latest = latestStable || maxVersion;
      // 仓库相关的这几项是后加的模块级字段：索引可能还没跟上（老数据 / 灰度期），
      // 所以一律「读不到就当没有」，不猜成 true —— 缺字段时列表不显示 chip、详情不显示证据。
      const repoTag = maxVersion && typeof maxVersion.repoTag === "string" ? maxVersion.repoTag.trim() : "";
      const checkedAt = Number(m.repoCheckedAt);
      return {
        id: String(m.id || ""),
        name: String(m.name || m.id || ""),
        author: String(m.author || ""),
        // 作者主页两格是后加的（契约 §2）：与仓库那几格同一条容错规则 —— 缺字段就是没填，
        // 不猜、不补。这里只 trim：归一是**渲染前**的事（app.js 按 §3 现做），
        // 读进来的串一律当成不可信的外部数据。
        authorCoolapkUrl: typeof m.authorCoolapkUrl === "string" ? m.authorCoolapkUrl.trim() : "",
        authorGithubUrl: typeof m.authorGithubUrl === "string" ? m.authorGithubUrl.trim() : "",
        // 列表那一行的「上传者」一侧：昵称与 UID 都是可选四格里的两格，老条目可能一个都没有。
        // UID 只用来现拼主页链接，索引里没有（也不该有）派生出来的 URL 字段。
        uploader: typeof m.uploader === "string" ? m.uploader.trim() : "",
        coolapkUid: typeof m.coolapkUid === "string" ? m.coolapkUid.trim() : "",
        description: String(m.description || ""),
        verified: Boolean(m.verified),
        versions,
        latest,
        // 模块级的「来源」同样容错：老索引里可能没有这一格，缺了就当空串（预填按空处理）。
        source: typeof m.source === "string" ? m.source.trim() : "",
        // README 地址与更新检查地址：索引里是可选的补充字段，缺了就当空串，
        // 详情页「自述」会退回仓库根目录 README 或收录简介，「信息」里也不画空行。
        readmeUrl: typeof m.readmeUrl === "string" ? m.readmeUrl.trim() : "",
        updateJson: typeof m.updateJson === "string" ? m.updateJson.trim() : "",
        repoUrl: typeof m.repoUrl === "string" ? m.repoUrl.trim() : "",
        repoVerified: m.repoVerified === true,
        repoCheckedAt: Number.isFinite(checkedAt) ? checkedAt : 0,
        repoLicense: typeof m.repoLicense === "string" ? m.repoLicense.trim() : "",
        // 契约 §1：repoCoversLatest 是派生字段（最新 versionCode 的那一版带 repoTag）。
        // 索引给了布尔值就用它；没给就按同一条定义现场算，免得把老数据误判成「最新版未覆盖」。
        repoCoversLatest:
          typeof m.repoCoversLatest === "boolean" ? m.repoCoversLatest : Boolean(repoTag),
        // 互动读数（契约 §1）：卡片页脚那两个数由 Worker 回写进索引 —— 缺字段就是 0，
        // 与 app.js engageOf 的容错同一档，别让 undefined 一路漏到按钮的 aria-label 上。
        likes: engageCount(m.likes),
        comments: engageCount(m.comments),
        // GitHub 星标（Worker 抓取回写，只有带仓库的模块才有）与首次提交时间：筛选排序要用，
        // 缺失 / 脏值一律 0 —— 和 likes / comments 同一条容错规则。
        stars: engageCount(m.stars),
        submittedAt: stampCount(m.submittedAt),
        // 自动检查摘要由索引仓库的可信脚本从审核报告算出；坏形状按没有处理。
        autoCheck: normalizeAutoCheck(m.autoCheck),
      };
    }),
  };
}

/* ---------------------------------------------------------- 模块商店筛选与排序 */

/** 自动检查风险等级（低 → 中 → 高），normalizeAutoCheck 只认这三档。 */
export const MODULE_RISKS = ["low", "medium", "high"];

/** 模块热度 = 站内点赞 + GitHub 星标；缺失 / 脏值按 0。 */
export function moduleHeat(m) {
  const likes = Math.floor(Number(m && m.likes));
  const stars = Math.floor(Number(m && m.stars));
  return (Number.isFinite(likes) && likes > 0 ? likes : 0) + (Number.isFinite(stars) && stars > 0 ? stars : 0);
}

/** 最近更新时间：最新版本的 publishedAt / time 与模块 submittedAt 里能拿到的最大值；都没有为 0。 */
export function moduleUpdatedAt(m) {
  const latest = m && m.latest;
  let best = 0;
  for (const raw of [m && m.submittedAt, latest && latest.publishedAt, latest && latest.time]) {
    const n = Math.floor(Number(raw));
    if (Number.isFinite(n) && n > best) best = n;
  }
  return best;
}

const MODULE_NAME_COLLATOR = new Intl.Collator("zh-Hans-CN", { numeric: true, sensitivity: "base" });

function compareModuleName(a, b) {
  return (
    MODULE_NAME_COLLATOR.compare(String((a && a.name) || ""), String((b && b.name) || "")) ||
    String((a && a.id) || "").localeCompare(String((b && b.id) || ""))
  );
}

function moduleHasOpenSource(m) {
  return Boolean(m && m.repoUrl && m.repoVerified === true && m.repoCoversLatest === true);
}

/**
 * 单枚模块是否通过筛选（搜索口径与原来浏览页一致）：
 *   · 不同维度之间「同时满足」（AND）；
 *   · 风险等级多选是「满足任意一个」（OR）；
 *   · 能力特征是「排除」语义 —— 模块带有勾选的任一特征就不通过；
 *   · 风险或特征筛选启用时，没有 autoCheck 的模块不通过（不能确认符合条件就不算过）；
 *   · repoOnly 认「开源」那一种状态：有仓库 + 校验通过 + 覆盖最新版；
 *   · query 对 id / name / author / description 做大小写不敏感包含匹配。
 */
export function modulePassesFilters(m, f = {}) {
  const risk = Array.isArray(f.risk) ? f.risk : [];
  const feat = Array.isArray(f.feat) ? f.feat : [];
  const ac = m && m.autoCheck ? m.autoCheck : null;
  if (risk.length && !(ac && risk.includes(ac.risk))) return false;
  if (feat.length) {
    if (!ac || !Array.isArray(ac.features)) return false;
    if (ac.features.some((key) => feat.includes(key))) return false;
  }
  if (f.repoOnly && !moduleHasOpenSource(m)) return false;
  if (f.author && String((m && m.author) || "").trim() !== String(f.author).trim()) return false;
  if (f.uploader && String((m && m.uploader) || "").trim() !== String(f.uploader).trim()) return false;
  const low = String(f.query || "").trim().toLowerCase();
  if (low) {
    const hay = [m && m.id, m && m.name, m && m.author, m && m.description];
    if (!hay.some((v) => String(v || "").toLowerCase().includes(low))) return false;
  }
  return true;
}

/**
 * 按筛选条件与排序键返回新数组（不改原数组）。
 * sort: ""（保持索引原顺序）| "heat"（热度降序：同分先比点赞，再按名称）
 *     | "recent"（最近更新降序：没有时间的排最后）| "name"（名称 A→Z）
 */
export function selectModules(modules, opts = {}) {
  const list = (Array.isArray(modules) ? modules : []).filter((m) => modulePassesFilters(m, opts));
  const sort = opts.sort || "";
  if (sort === "heat") {
    list.sort((a, b) => {
      const d = moduleHeat(b) - moduleHeat(a);
      if (d) return d;
      const l = (Number(b && b.likes) || 0) - (Number(a && a.likes) || 0);
      if (l) return l;
      return compareModuleName(a, b);
    });
  } else if (sort === "recent") {
    list.sort((a, b) => {
      const ta = moduleUpdatedAt(a);
      const tb = moduleUpdatedAt(b);
      if (ta === tb) return 0; // 稳定排序：时间相同的保持索引原顺序
      if (!ta) return 1;
      if (!tb) return -1;
      return tb - ta;
    });
  } else if (sort === "name") {
    list.sort(compareModuleName);
  }
  return list;
}

/**
 * 作者 / 上传者筛选项：从当前索引动态去重，按模块数从多到少排，同数按名称排。
 * 空串不进选项（没有署名就不占一个「(空)」选项）。
 */
export function moduleFacets(modules) {
  const tally = (pick) => {
    const counts = new Map();
    for (const m of Array.isArray(modules) ? modules : []) {
      const v = String(pick(m) || "").trim();
      if (!v) continue;
      counts.set(v, (counts.get(v) || 0) + 1);
    }
    return [...counts.entries()]
      .sort((a, b) => b[1] - a[1] || MODULE_NAME_COLLATOR.compare(a[0], b[0]))
      .map(([value, count]) => ({ value, count }));
  };
  return { authors: tally((m) => m.author), uploaders: tally((m) => m.uploader) };
}

/* ---------------------------------------------------------- 处置公示（下架 / 拉黑） */

/** 公示的 schema 标识（写入侧那一档）。与 contrib/repo/scripts/dispositions.mjs 的 DISPOSITIONS_SCHEMA 同值。 */
export const LEDGER_SCHEMA = "sukisu-dispositions-v2";
/**
 * 认得的 schema 全集 —— v1 的条目是 v2 的子集（少了两个可选字段），历史数据不改。
 * 这一份集合必须与索引仓库、Worker 两处同值；`tools/selftest.mjs --require-backend`
 * 拿仓库那份逐字比一次，漂了就红（这里漂了不会红，只会让公示页把已经认识的公示
 * 标成「不认识的 schema」，而那句提示正是给人看「这份数据不该被信任」的）。
 */
export const KNOWN_LEDGER_SCHEMAS = ["sukisu-dispositions-v2", "sukisu-dispositions-v1"];

/**
 * 公示的读取地址：显式填的优先，没填就从 INDEX_URL 换掉文件名。
 *
 * 为什么可以换文件名：索引和公示在索引仓库里就是同目录下的两个 json，只有 CDN 前缀
 * 会不同。把这个约定写成第二份完整 URL，就等于再造一个会和第一份漂移的定义处 ——
 * 后端 Worker 的 dispositionsRawUrl 是同一个理由、同一个做法。
 * 索引地址上挂的 query 原样保留：有些 CDN 靠它鉴权，去掉就变成无法读取。
 */
export function dispositionsUrl() {
  const direct = CONFIG.DISPOSITIONS_URL.trim();
  if (direct) return direct;
  const index = CONFIG.INDEX_URL.trim();
  if (!index) return "";
  let u;
  try {
    u = new URL(index);
  } catch {
    return "";
  }
  const segs = u.pathname.split("/");
  segs[segs.length - 1] = "dispositions.json";
  u.pathname = segs.join("/");
  u.hash = "";
  return u.href;
}

/** 公示条目上可能出现的命中条件。与仓库侧选择器同名同集合。 */
export const SELECTOR_KEYS = ["id", "versionCode", "sha256", "coolapkUid"];

/**
 * 三张说人话的表。集合本身（有哪些 kind / reason / 选择器）是索引仓库定义的，
 * 这里只负责中文措辞与分组顺序，所以 tools/selftest.mjs 会拿仓库那份把键对一遍 ——
 * 仓库新增一个 reason 而这里没有，公示页就会把它归到「不认识的分类」，那不该发生。
 */
export const SELECTOR_LABELS = {
  id: "模块 ID",
  versionCode: "versionCode",
  sha256: "包 sha256",
  coolapkUid: "酷安 UID",
};

export const KIND_LABELS = { revoke: "下架", deny: "拒收" };

/** 键的顺序就是分组顺序。 */
export const REASON_LABELS = {
  "test-probe": "流水线验证留下的探针包",
  malware: "恶意行为",
  policy: "违反本站收录规则",
  copyright: "版权 / 授权争议",
  impersonation: "冒充他人或既有模块",
  security: "会损坏设备或系统",
  abandoned: "作者要求下架或长期无人维护且有害",
  other: "其他（理由写在每条的说明里）",
};

/**
 * 归一化一份处置公示用于渲染。
 *
 * 这里的失效方向和 CI 那份**相反**，而且是故意的：仓库侧读不懂就抛错、整次推导停住，
 * 因为那里「跳过一条坏条目」等于让被下架的模块复活。这里只是给浏览器读的一份展示，
 * 停住整页没有意义，所以未知 schema / 未知 kind / 缺字段都保留原样标出来，一条都不丢。
 * 「这条我看不懂」必须显示出来 —— 悄悄丢掉就等于公示漏了一项处置。
 */
export function normalizeDispositions(json) {
  if (!json || typeof json !== "object") {
    throw new BackendError("bad-response", "处置公示不是 JSON 对象。");
  }
  if (!Array.isArray(json.dispositions)) {
    throw new BackendError("bad-response", "处置公示里没有 dispositions 数组，格式不对。");
  }
  const items = json.dispositions.map((d) => {
    const raw = d && typeof d === "object" ? d : {};
    const at = typeof raw.at === "string" ? Date.parse(raw.at) : NaN;
    return {
      kind: String(raw.kind || ""),
      reason: String(raw.reason || ""),
      by: String(raw.by || ""),
      at: String(raw.at || ""),
      note: String(raw.note || ""),
      // 复核命令：任何人可以照着跑一遍来自己确认这条处置成立。公示页把它显示出来，
      // 否则「可复验」只写在 by 那个指针里，普通人手上没有仓库就复验不了。
      verify: String(raw.verify || ""),
      atMs: Number.isFinite(at) ? at : null,
      // v2 的两个字段：这一层不校验、不重排，原样带过去给公示页用（校验是索引仓库与 Worker 那两份判据的活）。
      // 缺就是 null / 空数组 —— 历史条目一个都没有，页面必须照旧渲染（spec §10），不许空白不许报错。
      subject: raw.subject && typeof raw.subject === "object" && !Array.isArray(raw.subject) ? raw.subject : null,
      evidence: Array.isArray(raw.evidence) ? raw.evidence : [],
      // 选择器按固定顺序取，缺的不显示；一个都没有的条目也照样列出来（它是公示的一条）
      selectors: SELECTOR_KEYS.filter((k) => raw[k] !== undefined && raw[k] !== null && raw[k] !== "")
        .map((k) => [k, String(raw[k])]),
    };
  });
  return {
    schema: typeof json.schema === "string" ? json.schema : "",
    schemaKnown: KNOWN_LEDGER_SCHEMAS.includes(
      typeof json.schema === "string" ? json.schema : ""
    ),
    lastUpdate: typeof json.lastUpdate === "number" ? json.lastUpdate : null,
    items,
  };
}

/**
 * 处置指针 → 能点的链接。
 *
 * 只有「GitHub 上某条 issue 评论的永久链接」这一种形状才给链接。其它一律原样显示成文本：
 * 猜出来的链接比不链接更坏 —— 点进去是 404 或别人的讨论，等于公示页在替一条它并不知道的
 * 证据背书。
 *
 * 这一条今天只服务**旧记录**：main 上还有 5 条 `by` 是评论 URL 的记录（2026-10-21 之前下的），
 * 新版写入端改的是机器章（见下面的 bySeal），读的一侧因此必须同时认两种形状 ——
 * 只认新的那一种，公示页就会把已经发生过的处置念成「没有证据」。
 */
export function byLink(value) {
  const s = String(value || "").trim();
  return /^https:\/\/github\.com\/[^/\s]+\/[^/\s]+\/issues\/\d+#issuecomment-\d+$/.test(s) ? s : "";
}

/**
 * 处置指针 → 机器章。返回那一枚 commit 的 sha，不是章就返回空串。
 *
 * 形状的定义只有**写入端那一处**（索引仓库 `scripts/revoke.mjs` 的 `MACHINE_SEAL_RE`）；
 * 这里抄一份是因为跨仓库拿不到它（fork 里没有 contrib），漂移由 modules-web 的 selftest
 * 在两条仓库都在的机器上对一次。
 *
 * 章不是链接：`ci:audit@<sha>` 里不带 owner/repo，公示页拼不出一个能点的地址。
 * 所以这一格显示的是「哪一次运行钉的」这串文字，点开要看的是同一条记录里的 `verify` 命令 —— 把
 * 它做成一个看起来像链接的东西，比不给链接更坏。
 */
export function bySeal(value) {
  const m = /^ci:audit@([0-9a-f]{40})$/.exec(String(value || "").trim());
  return m ? m[1] : "";
}

/**
 * 证据文件名 → 能取的地址。
 *
 * 公示里的 `evidence[].file` 是仓库根相对路径（`evidence/<64 hex>.json`），而这一页拿到的是
 * **公示**的地址，两种部署各差一层目录：
 *   - 镜像端点 `https://host/dispositions.json` → 证据在 `https://host/evidence/<sha>.json`；
 *   - 直给仓库 `…/<owner>/<repo>/<ref>/json/dispositions.json` → 证据在 `…/<ref>/evidence/<sha>.json`。
 * 所以规则是「换掉文件名，并越过 `json` 这一层到仓库根」，而不是原地换名 —— 后者在直给仓库那一档
 * 会拼出一个不存在的 `json/evidence/…`，而它看起来完全像对的。
 *
 * ⚠️ 先验形状再拼 URL：公示是**签名之前由人写进 PR 的**数据，`file` 这一格如果被写成
 * `https://别处/x.json` 或 `../../`，原地拼接就等于让公示页替上传者发一次跨站请求。
 * 不匹配的那个正则的形状一律不取。
 */
export const LEDGER_EVIDENCE_FILE_RE = /^evidence\/[0-9a-f]{64}\.json$/;

export function evidenceUrlFor(file) {
  const f = String(file || "").trim();
  if (!LEDGER_EVIDENCE_FILE_RE.test(f)) return "";
  const base = dispositionsUrl();
  if (!base) return "";
  let u;
  try {
    u = new URL(base);
  } catch {
    return "";
  }
  const segs = u.pathname.split("/");
  segs.pop(); // 去掉文件名本身
  if (segs.length && segs[segs.length - 1] === "json") segs.pop(); // 再越过 json/ 这一层
  u.pathname = `${segs.join("/")}/${f}`.replace(/\/{2,}/g, "/");
  u.hash = "";
  return u.href;
}

const evidenceCache = new Map();
// 同一份证据被两处同时点开时只发一次请求（并发去重）。
const evidenceInflight = new Map();
// 证据缓存上限：一份几十 KB，遍历大量处置卡片后不能只增不减。超限时淘汰最早插入的一条。
const EVIDENCE_CACHE_MAX = 50;
// 失败结果（网络抖 / 5xx）只缓存 30 秒：以前一次失败会在这个标签页里记一辈子，点「重试」也没用。
const EVIDENCE_FAIL_TTL_MS = 30 * 1000;

function evidenceCacheSet(key, value) {
  evidenceCache.delete(key); // 命中后重写以刷新位置（Map 按插入序遍历）
  evidenceCache.set(key, { value, at: Date.now() });
  if (evidenceCache.size > EVIDENCE_CACHE_MAX) {
    evidenceCache.delete(evidenceCache.keys().next().value);
  }
}

/**
 * 取一份固化证据。**只在真的要看的时候取**（点开某个人卡的那一层），
 * 一份动辄几十 KB，第一屏不该为它发 N 个请求。
 * 失败分两类报：形状不对（公示里那格被写坏了）与取不到（还没合进 main、镜像端点没这条路、网络）。
 */
export async function fetchEvidence(file) {
  const f = String(file || "").trim();
  if (!LEDGER_EVIDENCE_FILE_RE.test(f)) {
    return { ok: false, reason: "公示里这一格的文件名不是 `evidence/<64 位十六进制>.json` 的形状，本页不去取它。" };
  }
  const hit = evidenceCache.get(f);
  if (hit && (hit.value.ok === true || Date.now() - hit.at < EVIDENCE_FAIL_TTL_MS)) return hit.value;
  const pending = evidenceInflight.get(f);
  if (pending) return pending;
  const task = (async () => {
    const url = evidenceUrlFor(f);
    if (!url) {
      const r = { ok: false, reason: "处置公示的地址还没确定，证据文件也就没有可推的目录。" };
      evidenceCacheSet(f, r);
      return r;
    }
    let out;
    try {
      // 同源 /data/evidence/* 由 _headers 给 max-age=300，交给浏览器缓存；跨域仍走 no-cache。
      const res = await fetchWithTimeout(url, readCacheOpts(url), READ_TIMEOUT_MS);
      if (!res.ok) {
        out = { ok: false, reason: `取不到 ${f}（HTTP ${res.status}）。可能是那条处置的证据还没合进默认分支，或镜像端点还没有这一条路。`, url };
      } else {
        out = { ok: true, data: await res.json(), url };
      }
    } catch {
      out = { ok: false, reason: `取 ${f} 时请求没成功（网络或跨域）。`, url };
    }
    evidenceCacheSet(f, out);
    return out;
  })().finally(() => {
    evidenceInflight.delete(f);
  });
  evidenceInflight.set(f, task);
  return task;
}

export async function fetchDispositions() {
  const target = dispositionsUrl();
  if (!target) {
    throw new BackendError(
      "not-configured",
      "处置公示地址还没确定：请在 config.js 填入 INDEX_URL（公示按同目录推导）或 DISPOSITIONS_URL。"
    );
  }
  // 同 fetchIndex：静态快照优先，取不到时才退回同源 Worker 镜像 /api/dispositions.json（只失败时多 1 次请求）。
  const targets = [target];
  if (IS_API_CONFIGURED) targets.push(url("/dispositions.json"));
  let lastErr = null;
  for (const t of targets) {
    let res;
    try {
      res = await fetchWithTimeout(t, readCacheOpts(t), READ_TIMEOUT_MS);
    } catch {
      lastErr = new BackendError(
        "network",
        "无法读取处置公示。可能是地址写错、该主机不允许浏览器跨域读取，或网络不通。"
      );
      continue;
    }
    if (!res.ok) {
      lastErr = new BackendError("bad-response", `处置公示返回 HTTP ${res.status}。`);
      continue;
    }
    let json;
    try {
      json = await res.json();
    } catch {
      lastErr = new BackendError("bad-response", "处置公示不是合法 JSON，没法解析。");
      continue;
    }
    return normalizeDispositions(json);
  }
  throw lastErr || new BackendError("network", "无法读取处置公示。");
}

/* ------------------------------------------------------ 模块评论与点赞 */

/**
 * 评论口径（默认值只是「静态上限文件还没读到」时的占位，不是唯一口径）：
 * fetchServiceLimits 拿到 data/limits.json 的 commentLimits 后原地覆盖下面这四个数，
 * 页面的计数、占位文案、校验与 429 兜底句都从这一个对象现读 —— 改上限后这里自动跟上。
 * 真正的裁决仍在服务端（它回 429/403 就照它说的显示）。
 */
export const COMMENT_LIMITS = {
  minChars: 1,
  maxChars: 500,
  moduleIntervalSec: 60,
  dailyLimit: 50,
};

// 互动请求的闸。与 SESSION_TIMEOUT_MS 分开：那两条是启动时的后台自检，可以等 8 秒；
// 这一条背后是用户按了「发布」之后在等结果，等太久不如早点回一句「稍后再试」。
const ENGAGE_TIMEOUT_MS = 10000;

/**
 * 服务端回的时间 → 毫秒数。
 *
 * 契约写的是 `created_at`，但没说单位：秒、毫秒、ISO 串三种写法在这一格都见过。
 * 只认一种就会让另一种整列变成 1970 年或「刚刚」。读不懂的一律 0 —— 界面上宁可这一行
 * 不显示时间，也不显示一个编出来的时间。
 */
function commentStampMs(value) {
  if (typeof value === "number" && Number.isFinite(value) && value > 0) {
    return Math.round(value < 1e12 ? value * 1000 : value);
  }
  if (typeof value === "string") {
    const s = value.trim();
    if (!s) return 0;
    if (/^\d+$/.test(s)) return commentStampMs(Number(s));
    const ms = Date.parse(s);
    return Number.isFinite(ms) && ms > 0 ? ms : 0;
  }
  return 0;
}

/**
 * 一条评论（含楼内回复）归一化。
 *
 * 这里只做三件事：钉住类型、递归回复、把头像地址过一道 http/https 闸。**正文一个字都不改** ——
 * 它不是 HTML 也不是 Markdown，只是一段要原样显示的文本；在数据层「顺手转义」只会让页面上
 * 多出一堆 `&lt;`。真正的防线在写入端：app.js 只用 textContent 写它。
 *
 * 没有 id 的条目直接丢掉：它既不能去重也不能定位，「加载更多」会翻来覆去追加同一批。
 */
export function normalizeComment(raw) {
  if (!raw || typeof raw !== "object") return null;
  const id = raw.id === undefined || raw.id === null ? "" : String(raw.id).trim();
  if (!id) return null;
  return {
    id,
    uid: raw.uid === undefined || raw.uid === null ? "" : String(raw.uid),
    nickname: typeof raw.nickname === "string" ? raw.nickname : "",
    // 头像可能来自任何人都能填的一格。httpUrl 只放行 http/https：`javascript:`、`data:`、
    // 相对路径在这里就变成空串，界面退回首字占位图。
    avatar: httpUrl(raw.avatar),
    content: typeof raw.content === "string" ? raw.content : "",
    // 已删评论服务端只回 { deleted: true, content: "" }（契约 §4）：正文没了，位置还在。
    // 保留这个布尔，界面才知道该画「该评论已删除」而不是一个空盒子。
    deleted: raw.deleted === true,
    createdAt: commentStampMs(raw.created_at),
    // 楼中楼：回复对象是谁、挂在谁下面（后端有就带，没有就是空串/空）。
    parentId: raw.parent_id === undefined || raw.parent_id === null ? "" : String(raw.parent_id),
    replyToUid: raw.reply_to_uid === undefined || raw.reply_to_uid === null ? "" : String(raw.reply_to_uid),
    replyToNickname: typeof raw.reply_to_nickname === "string" ? raw.reply_to_nickname : "",
    replies: Array.isArray(raw.replies) ? raw.replies.filter(Boolean).map(normalizeComment).filter(Boolean) : [],
  };
}

/**
 * 一页评论归一化。
 *
 * `next_cursor` 是 keyset 游标，页面只负责原样回传。空串与 null 都归成 null：契约里 null
 * 表示「没有更多」，而一个空串游标要是被当成有下一页，页面上会长出一个点不动的「加载更多」。
 */
export function normalizeCommentPage(json) {
  const rows = json && Array.isArray(json.comments) ? json.comments : [];
  const cursor =
    json && json.next_cursor !== undefined && json.next_cursor !== null ? String(json.next_cursor) : "";
  // total 是 deleted=0 的总数（契约 §1），只用来画面板头部那句「共 N 条」。缺失就回 null，
  // 让调用方回落到本页条数 —— 宁可少说一句，也不要替服务端猜一个自己算不对的总数。
  const rawTotal = json ? json.total : undefined;
  const total =
    rawTotal === undefined || rawTotal === null || rawTotal === "" || !Number.isFinite(Number(rawTotal))
      ? null
      : Math.max(0, Math.floor(Number(rawTotal)));
  return { comments: rows.map(normalizeComment).filter(Boolean), nextCursor: cursor || null, total };
}

/** 读应答正文。错误文案在 JSON 里最好，读不懂时退回纯文本（网关错误页不算文案，见 stripHtml）。 */
async function readEngageBody(res) {
  let text = "";
  try {
    text = await res.text();
  } catch {
    return { json: null, text: "" };
  }
  if (!text) return { json: null, text: "" };
  try {
    return { json: JSON.parse(text), text };
  } catch {
    return { json: null, text };
  }
}

/**
 * 从应答里取一句能给用户看的话：后端明确写的 error/message 优先（契约说 429 的 body 里
 * 可能带文案），其次纯文本正文，最后才是调用方给的兜底句。
 */
function engageMessage(json, text, fallback) {
  const reason = readReason(json);
  if (reason) return reason;
  return stripHtml(text).trim() || fallback;
}

/**
 * `GET /comments?module_id=&limit=&cursor=` —— 只读，不带令牌。
 *
 * 失败分档，因为界面要分档：
 *   · `unsupported` —— 404，端点还没部署。面板显示一句「还没上线」，不当作可重试的错误。
 *   · `network` / `server` —— 这一次问不到，给「重试」。
 *   · `bad` —— 应答读不懂。
 * 不抛错：评论面板是展开之后才加载的，一次抛错会把整张卡片拖红，而卡片本身是好的。
 */
export async function fetchComments(moduleId, options = {}) {
  const id = String(moduleId || "").trim();
  if (!id) return { ok: false, code: "bad", message: "缺少模块 ID，读不了评论。" };
  const cursor = options.cursor === undefined || options.cursor === null ? "" : String(options.cursor);

  // Task G A6：首屏（无 cursor）优先读静态评论快照 data/pub/comments/<id>.json。
  // 快照只保证给全「未截断」的首页：truncated:true 或仍带 next_cursor 时说明静态不全，
  // 直接回落 Worker 翻页/取全；翻页请求（带 cursor）也一律走 Worker（静态文件只有首页）。
  if (!cursor) {
    const pub = await fetchPub(`comments/${encodeURIComponent(id)}.json`);
    if (
      pub &&
      pub.ok === true &&
      Array.isArray(pub.comments) &&
      pub.truncated !== true &&
      !pub.next_cursor
    ) {
      return { ok: true, ...normalizeCommentPage(pub), source: "static" };
    }
  }
  return fetchCommentsRemote(id, options, cursor);
}

async function fetchCommentsRemote(id, options = {}, cursor = "") {
  if (!IS_API_CONFIGURED) return { ok: false, code: "off", message: "评论功能还没接上后端。" };
  const limit = Math.min(Math.max(Math.floor(Number(options.limit) || 20), 1), 50);
  const params = new URLSearchParams({ module_id: id, limit: String(limit) });
  if (cursor) params.set("cursor", cursor);
  let res;
  try {
    res = await fetchWithTimeout(
      `${url("/comments")}?${params.toString()}`,
      { ...FRESH, headers: { Accept: "application/json" } },
      ENGAGE_TIMEOUT_MS
    );
  } catch {
    return { ok: false, code: "network", message: "网络没有回应，评论没读出来。" };
  }
  if (res.status === 404) return { ok: false, code: "unsupported", message: "评论功能还没上线。" };
  const { json, text } = await readEngageBody(res);
  if (!res.ok) {
    return {
      ok: false,
      code: res.status === 429 ? "rate" : res.status >= 500 ? "server" : "bad",
      status: res.status,
      message: engageMessage(json, text, res.status === 429 ? "评论读得太频繁了，稍等一会儿再试。" : "评论没读出来，稍后再试。"),
    };
  }
  if (!json || json.ok !== true) {
    return { ok: false, code: "bad", message: engageMessage(json, text, "评论接口的应答读不懂。") };
  }
  return { ok: true, ...normalizeCommentPage(json), source: "remote" };
}

/**
 * `POST /comments` body { module_id, content } + Bearer 会话。
 *
 * 成功时把服务端回的那一条归一化后返回，页面直接插到列表顶上 —— 不本地拼一条假评论：
 * 拼出来的 id 是假的，下一次「加载更多」就会把同一条再显示一遍。
 *
 * 失败按状态码分档，因为每一档要在界面上说不同的话：401 要人重新验证，403 是内容被拒，
 * 429 是发太快，400 是参数，404 是「这个模块在服务端索引里不存在」。压成一句「发布失败」，
 * 用户就永远不知道该改内容还是该重新验证身份。
 */
export async function postComment(moduleId, content, token) {
  const id = String(moduleId || "").trim();
  const body = String(content || "").trim();
  if (!id) return { ok: false, code: "bad", message: "缺少模块 ID，发不了评论。" };
  if (!body) return { ok: false, code: "bad", message: "评论内容不能为空。" };
  // 按码点计长度（emoji 算 1 个字），与后端 [...str].length 同口径。
  const bodyLen = Array.from(body).length;
  if (bodyLen > COMMENT_LIMITS.maxChars) {
    return { ok: false, code: "bad", message: `评论最多 ${COMMENT_LIMITS.maxChars} 字，现在 ${bodyLen} 字。` };
  }
  const t = String(token || "").trim();
  if (!SESSION_TOKEN_RE.test(t)) return { ok: false, code: "auth", message: "验证酷安身份后可评论。" };
  if (!IS_API_CONFIGURED) return { ok: false, code: "off", message: "评论功能还没接上后端。" };
  let res;
  try {
    res = await fetchWithTimeout(
      url("/comments"),
      {
        method: "POST",
        headers: {
          "content-type": "application/json",
          Accept: "application/json",
          Authorization: `Bearer ${t}`,
        },
        body: JSON.stringify({ module_id: id, content: body }),
      },
      ENGAGE_TIMEOUT_MS
    );
  } catch {
    return { ok: false, code: "network", message: "评论没发出去（断网或超时），稍后再试。" };
  }
  const { json, text } = await readEngageBody(res);
  if (res.ok) {
    // 有的实现把新评论放在 comment 里，有的直接平铺 —— 两种都认，认不出就让人刷新看一眼。
    const comment = normalizeComment(json && json.comment && typeof json.comment === "object" ? json.comment : json);
    if (!comment) {
      return {
        ok: false,
        code: "bad",
        message: "服务端说发布成功了，但没回评论内容；刷新一下看看是否已经发出去。",
      };
    }
    return { ok: true, comment };
  }
  if (res.status === 401) {
    return { ok: false, code: "auth", message: engageMessage(json, text, "身份已失效，重新验证酷安身份后再发。") };
  }
  if (res.status === 403) {
    return { ok: false, code: "sensitive", message: engageMessage(json, text, "评论里有不适合发布的内容，换个说法再试。") };
  }
  if (res.status === 429) {
    const fallback = `发得太频繁了：同一模块 ${COMMENT_LIMITS.moduleIntervalSec} 秒一条，每天最多 ${COMMENT_LIMITS.dailyLimit} 条。`;
    return { ok: false, code: (json && typeof json.code === "string" && json.code) || "rate", message: engageMessage(json, text, fallback) };
  }
  if (res.status === 404) {
    // 两种 404 长得一样：端点没上线，或模块在服务端索引里不存在。前者是「功能没有」，
    // 后者是「这一条不支持」—— 对用户是两句话，所以按应答正文分一次。
    const reason = engageMessage(json, text, "");
    if (reason.includes("接口不存在")) return { ok: false, code: "off", message: "评论功能还没上线。" };
    return { ok: false, code: "unsupported", message: "该模块暂不支持评论。" };
  }
  if (res.status === 400) {
    return { ok: false, code: "bad", message: engageMessage(json, text, "评论内容不合法，请修改后再发。") };
  }
  return { ok: false, code: "server", status: res.status, message: engageMessage(json, text, "评论没发出去，稍后再试。") };
}

/**
 * `GET /likes?module_id=` —— 冷启动时回填真实的点赞态。
 *
 * 带令牌则 `liked` 是「我有没有赞过」，不带就是 false（契约明说）。所以未登录也值得打这一趟：
 * 它能给出**真实计数**，把索引里那个可能已经过期的数字盖掉。
 *
 * 404 要分两档（契约 §2 / §3），因为页面对它们的态度不同：
 *   · `off`      —— 网关兜底那句「接口不存在」：端点还没部署，整页不必再问（见 likeBackfillDown）。
 *   · `notfound` —— 其余 404：这一条模块在服务端没收录，跳过这张卡继续问别的，别把整页打死。
 */
/**
 * `GET /my-likes` —— 当前登录用户赞过的全部模块 ID（批量查「我赞过没有」）。
 *
 * 网页端每进一个详情页都要知道「我赞过没有」，逐个模块问 `GET /likes?module_id=` 会在一次
 * 会话里烧掉 N 次 Worker 请求；这里一次拿回集合，由页面在会话期内复用（5 分钟）。
 * 需要 Bearer；没令牌 / 令牌失效回 auth（调用方回落旧的逐模块查询）。
 */
export async function fetchMyLikes(token) {
  const t = String(token || "").trim();
  if (!SESSION_TOKEN_RE.test(t)) return { ok: false, code: "auth" };
  if (!IS_API_CONFIGURED) return { ok: false, code: "off" };
  let res;
  try {
    res = await fetchWithTimeout(
      url("/my-likes"),
      {
        method: "GET",
        headers: { Accept: "application/json", Authorization: `Bearer ${t}` },
        cache: "no-store",
      },
      ENGAGE_TIMEOUT_MS
    );
  } catch {
    return { ok: false, code: "network" };
  }
  if (res.status === 401) return { ok: false, code: "auth" };
  // 403 是「令牌有效但没权限」（例如被限流/封禁），既不是服务器故障也不等于令牌失效：单独一档。
  if (res.status === 403) return { ok: false, code: "denied", status: 403 };
  if (res.status === 404 || res.status === 405) return { ok: false, code: "off", status: res.status };
  if (!res.ok) return { ok: false, code: "server", status: res.status };
  const { json } = await readEngageBody(res);
  if (!json || json.ok !== true || !Array.isArray(json.ids)) return { ok: false, code: "bad" };
  const ids = [];
  const seen = new Set();
  for (const raw of json.ids) {
    const id = typeof raw === "string" ? raw.trim() : "";
    if (!id || seen.has(id)) continue;
    seen.add(id);
    ids.push(id);
  }
  return { ok: true, ids };
}

export async function fetchLikes(moduleId, token) {
  const id = String(moduleId || "").trim();
  if (!id) return { ok: false, code: "bad" };
  if (!IS_API_CONFIGURED) return { ok: false, code: "off" };
  const headers = { Accept: "application/json" };
  const t = String(token || "").trim();
  // 形状不对的令牌不发出去：它换不来 liked:true，只会让后端多一条无效账。
  if (SESSION_TOKEN_RE.test(t)) headers.Authorization = `Bearer ${t}`;
  let res;
  try {
    res = await fetchWithTimeout(
      `${url("/likes")}?module_id=${encodeURIComponent(id)}`,
      { method: "GET", headers, cache: "no-store" },
      ENGAGE_TIMEOUT_MS
    );
  } catch {
    return { ok: false, code: "network" };
  }
  if (res.status === 404) {
    // 两种 404 长得一样，只能读正文分：网关兜底是 {"ok":false,"error":"接口不存在"}。
    const { json, text } = await readEngageBody(res);
    if (engageMessage(json, text, "").includes("接口不存在")) return { ok: false, code: "off" };
    return { ok: false, code: "notfound", status: 404 };
  }
  if (!res.ok) return { ok: false, code: "server", status: res.status };
  const { json } = await readEngageBody(res);
  if (!json || json.ok !== true) return { ok: false, code: "bad" };
  return {
    ok: true,
    liked: json.liked === true,
    likeCount: Math.max(0, Math.floor(Number(json.like_count) || 0)),
  };
}

/**
 * `POST /likes` / `DELETE /likes`（body 都是 `{ module_id }`），都要 Bearer。
 *
 * 成功返回**服务端算出来的** liked 与 like_count：页面上的乐观更新只是过渡，真实值（以及
 * 同时点赞的别人带来的变化）以这一次为准，否则两台设备各点一下，页面上就各是各的数。
 */
export async function setLike(moduleId, liked, token) {
  const id = String(moduleId || "").trim();
  if (!id) return { ok: false, code: "bad" };
  const t = String(token || "").trim();
  if (!SESSION_TOKEN_RE.test(t)) return { ok: false, code: "auth" };
  if (!IS_API_CONFIGURED) return { ok: false, code: "off" };
  let res;
  try {
    res = await fetchWithTimeout(
      url("/likes"),
      {
        method: liked ? "POST" : "DELETE",
        headers: {
          "content-type": "application/json",
          Accept: "application/json",
          Authorization: `Bearer ${t}`,
        },
        body: JSON.stringify({ module_id: id }),
      },
      ENGAGE_TIMEOUT_MS
    );
  } catch {
    return { ok: false, code: "network" };
  }
  if (res.status === 404) {
    // 同 fetchLikes：网关兜底 = 端点没部署（整页收手），其余 = 这一条模块未收录（只这一下失败）。
    const { json, text } = await readEngageBody(res);
    if (engageMessage(json, text, "").includes("接口不存在")) return { ok: false, code: "off" };
    return { ok: false, code: "notfound", status: 404 };
  }
  const { json, text } = await readEngageBody(res);
  if (!res.ok) {
    if (res.status === 401) return { ok: false, code: "auth" };
    if (res.status === 403) return { ok: false, code: "denied", message: engageMessage(json, text, "这个身份现在不能点赞。") };
    return { ok: false, code: "server", status: res.status, message: engageMessage(json, text, "点赞没成功，稍后再试。") };
  }
  if (!json || json.ok !== true) {
    return { ok: false, code: "server", message: engageMessage(json, text, "点赞没成功，稍后再试。") };
  }
  return {
    ok: true,
    liked: json.liked === true,
    likeCount: Math.max(0, Math.floor(Number(json.like_count) || 0)),
  };
}

/* ------------------------------------------------------------ 模块资料共建 */

/**
 * `GET /edits?module_id=` —— 某模块的资料修订记录与当前生效字段（只读；带令牌时多返回
 * can_review，告诉页面当前用户是不是归属人）。不抛错，返回 { ok, data } 或 { ok:false, code, message }。
 *
 * Task G A9：匿名访问优先读公共静态快照 data/pub/edits/<id>.json（白名单字段，无本人投票）；
 * 登录访问必须走 `viewer=1`（Task F 后不带该参数即使带令牌也只回公共字段、不读会话），
 * 拿到本人视角（viewer_ok / my_vote / can_vote / vote_block 等）。
 * viewer=1 明确回 401（session_missing / session_invalid）时不拿公共 200 掩盖，原样返回错误，
 * 由 app.js 走现有会话失效流程；其余失败（旧 Worker 不认识 viewer、网络抖动）依次回落
 * 旧形态（带令牌不带 viewer）与公共静态。
 */
export async function fetchModuleEdits(moduleId, token) {
  const id = String(moduleId || "").trim();
  if (!id) return { ok: false, code: "bad", message: "缺少模块 ID。" };
  const t = String(token || "").trim();
  const hasToken = SESSION_TOKEN_RE.test(t);

  if (hasToken) {
    const viewer = await fetchEditsRemote(id, t, true);
    if (viewer.ok) return viewer;
    if (viewer.status === 401 || viewer.code === "session_missing" || viewer.code === "session_invalid") {
      return viewer;
    }
    // 旧 Worker（viewer=1 404/405）或网络抖动：退回旧形态（带令牌、不带 viewer）。
    const legacy = await fetchEditsRemote(id, t, false);
    if (legacy.ok) return legacy;
    // 再不行读公共静态，避免共建 tab 整页报错。
    const staticView = staticEditsResult(await fetchPub(`edits/${encodeURIComponent(id)}.json`));
    if (staticView) return staticView;
    return legacy;
  }

  // 匿名：公共静态优先，失败回落 Worker 原端点（不带令牌、不带 viewer）。
  const staticView = staticEditsResult(await fetchPub(`edits/${encodeURIComponent(id)}.json`));
  if (staticView) return staticView;
  if (!IS_API_CONFIGURED) return { ok: false, code: "off", message: "后端地址尚未配置。" };
  return fetchEditsRemote(id, "", false);
}

function staticEditsResult(pub) {
  if (!pub || pub.ok !== true) return null;
  const data = normalizeEditsView(pub);
  if (!data) return null;
  return { ok: true, data, source: "static" };
}

async function fetchEditsRemote(id, token, viewer) {
  const headers = { Accept: "application/json" };
  if (token) headers.Authorization = `Bearer ${token}`;
  const params = new URLSearchParams({ module_id: id });
  if (viewer) params.set("viewer", "1");
  let res;
  try {
    res = await fetchWithTimeout(
      `${url("/edits")}?${params.toString()}`,
      { method: "GET", cache: "no-cache", headers },
      READ_TIMEOUT_MS
    );
  } catch {
    return { ok: false, code: "network", message: NETWORK_HINT };
  }
  const { json, text } = await readEngageBody(res);
  if (!res.ok || !json || json.ok !== true) {
    return { ok: false, code: (json && json.code) || "server", status: res.status, message: engageMessage(json, text, "资料记录读取失败，请稍后重试。") };
  }
  const data = normalizeEditsView(json);
  if (!data) return { ok: false, code: "bad", status: res.status, message: "资料记录格式无法识别，请稍后重试。" };
  return { ok: true, data, source: viewer ? "viewer" : "remote" };
}

/** `POST /edits`：提交一组单字段变更（changes: { field: { from, to } }）与修改理由。 */
export async function submitModuleEdit({ token, moduleId, changes, reason }) {
  const t = String(token || "").trim();
  if (!SESSION_TOKEN_RE.test(t)) return { ok: false, code: "auth", message: "需要先核实酷安身份。" };
  if (!IS_API_CONFIGURED) return { ok: false, code: "off", message: "后端地址尚未配置。" };
  // 入参归一与形状校验（前端先挡一道明显不对的请求，裁决仍在服务端）：
  // module_id / reason / 各字段 from,to 一律 trim；changes 必须是普通对象，键只能落在七个可编辑字段里，
  // 每个值必须是 { from: string, to: string }。以前原样 JSON.stringify 出去，空字段名 / 非字符串要到后端才 400。
  const modId = String(moduleId || "").trim();
  if (!modId) return { ok: false, code: "bad", message: "缺少模块 ID。" };
  const why = String(reason == null ? "" : reason).trim();
  if (why.length < 2) return { ok: false, code: "bad", message: "请填写修改理由（至少 2 个字）。" };
  if (!changes || typeof changes !== "object" || Array.isArray(changes)) return { ok: false, code: "bad", message: "提交的修改内容格式不对。" };
  const clean = {};
  const EDITABLE = ["description", "author", "authorCoolapkUrl", "authorGithubUrl", "name", "source", "repoUrl"];
  for (const [key, val] of Object.entries(changes)) {
    if (!EDITABLE.includes(key)) return { ok: false, code: "bad", message: `不支持修改的字段：${key}` };
    if (!val || typeof val !== "object" || Array.isArray(val) || typeof val.from !== "string" || typeof val.to !== "string") {
      return { ok: false, code: "bad", message: `字段 ${key} 的修改格式不对（应为 { from, to } 字符串）。` };
    }
    clean[key] = { from: val.from.trim(), to: val.to.trim() };
  }
  if (!Object.keys(clean).length) return { ok: false, code: "bad", message: "还没有任何修改内容。" };
  let res;
  try {
    res = await fetchWithTimeout(
      url("/edits"),
      {
        method: "POST",
        headers: { "content-type": "application/json", Accept: "application/json", Authorization: `Bearer ${t}` },
        body: JSON.stringify({ module_id: modId, changes: clean, reason: why }),
      },
      READ_TIMEOUT_MS
    );
  } catch {
    return { ok: false, code: "network", message: NETWORK_HINT };
  }
  const { json, text } = await readEngageBody(res);
  if (res.status === 401) return { ok: false, code: "auth", message: "身份凭据已失效，请重新核实。" };
  if (!res.ok || !json || json.ok !== true) {
    return {
      ok: false,
      code: (json && json.code) || "server",
      status: res.status,
      field: json && typeof json.field === "string" ? json.field : "",
      current: json && typeof json.current === "string" ? json.current : "",
      message: engageMessage(json, text, "提交失败，请稍后重试。"),
    };
  }
  return { ok: true, data: json };
}

/** `POST /edits/decide`：归属人（或维护者）采纳 / 拒绝 / 撤销一条修改。 */
export async function decideModuleEdit({ token, id, action }) {
  const t = String(token || "").trim();
  if (!SESSION_TOKEN_RE.test(t)) return { ok: false, code: "auth", message: "需要先核实酷安身份。" };
  if (!IS_API_CONFIGURED) return { ok: false, code: "off", message: "后端地址尚未配置。" };
  let res;
  try {
    res = await fetchWithTimeout(
      url("/edits/decide"),
      {
        method: "POST",
        headers: { "content-type": "application/json", Accept: "application/json", Authorization: `Bearer ${t}` },
        body: JSON.stringify({ id, action }),
      },
      READ_TIMEOUT_MS
    );
  } catch {
    return { ok: false, code: "network", message: NETWORK_HINT };
  }
  const { json, text } = await readEngageBody(res);
  if (res.status === 401) return { ok: false, code: "auth", message: "身份凭据已失效，请重新核实。" };
  if (!res.ok || !json || json.ok !== true) {
    return { ok: false, code: (json && json.code) || "server", status: res.status, message: engageMessage(json, text, "处理失败，请稍后重试。") };
  }
  return { ok: true, data: json };
}

/** `POST /edits/vote`：对一条待评议修改投「认可 / 反对」（可改票、可发 `clear` 撤票，一人一票）。 */
export async function voteModuleEdit({ token, id, vote }) {
  const t = String(token || "").trim();
  if (!SESSION_TOKEN_RE.test(t)) return { ok: false, code: "auth", message: "需要先核实酷安身份。" };
  if (!IS_API_CONFIGURED) return { ok: false, code: "off", message: "后端地址尚未配置。" };
  // 入参归一 + 枚举校验：id trim 后非空；vote 只认 yes / no / clear 三种（其它拼写直接挡在本地）。
  const editId = String(id || "").trim();
  if (!editId) return { ok: false, code: "bad", message: "缺少要投票的修改编号。" };
  const v = String(vote == null ? "" : vote).trim();
  if (v !== "yes" && v !== "no" && v !== "clear") return { ok: false, code: "bad", message: "投票选项只能是认可（yes）、反对（no）或取消（clear）。" };
  let res;
  try {
    res = await fetchWithTimeout(
      url("/edits/vote"),
      {
        method: "POST",
        headers: { "content-type": "application/json", Accept: "application/json", Authorization: `Bearer ${t}` },
        body: JSON.stringify({ id: editId, vote: v }),
      },
      READ_TIMEOUT_MS
    );
  } catch {
    return { ok: false, code: "network", message: NETWORK_HINT };
  }
  const { json, text } = await readEngageBody(res);
  if (res.status === 401) return { ok: false, code: "auth", message: "身份凭据已失效，请重新核实。" };
  if (!res.ok || !json || json.ok !== true) {
    return { ok: false, code: (json && json.code) || "server", status: res.status, message: engageMessage(json, text, "投票失败，请稍后重试。") };
  }
  return { ok: true, data: json };
}
