import {
  CONFIG,
  IS_API_CONFIGURED,
  IS_INDEX_CONFIGURED,
  IS_TURNSTILE_CONFIGURED,
  IS_UID_VERIFY_ON,
} from "./config.js";
import {
  CHECK_STATUS,
  USER_STATUS,
  BackendError,
  SHA256_HEX_RE,
  SUBMIT_ERROR_TEXT,
  VERSION_CODE_RE,
  checkModule,
  checkModulesBatch,
  submitContribution,
  fetchIndex,
  fetchServiceLimits,
  fetchDispositions,
  fetchEvidence,
  evidenceUrlFor,
  dispositionsUrl,
  AUTO_CHECK_FEATURES,
  MODULE_RISKS,
  selectModules,
  moduleFacets,
  byLink,
  bySeal,
  KIND_LABELS,
  REASON_LABELS,
  SELECTOR_LABELS,
  lookupCoolapkUser,
  isCoolapkUid,
  normalizeCoolapkUrl,
  normalizeCoolapkUserUrl,
  normalizeGithubUserUrl,
  normalizeRepoUrl,
  repoUrlFromUpdateJson,
  uploaderCoolapkUrl,
  reportModule,
  fetchReportQueue,
  fetchMine,
  fetchComments,
  postComment,
  fetchLikes,
  fetchMyLikes,
  setLike,
  COMMENT_LIMITS,
  issueIdentitySession,
  checkSession,
  revokeSession,
  fetchModuleEdits,
  submitModuleEdit,
  decideModuleEdit,
  voteModuleEdit,
  fetchCoolapkFeed,
  planResetUpdateRepo,
  planInheritRepoFromUpdate,
  clearRepoAutoMark,
  REPO_IMPORT_ERROR_TEXT,
  repoImportErrorText,
  normalizeRepoInput,
  repoImportPrepare,
  repoImportChoose,
  repoImportSubmit,
  pollRepoImport,
  decideRepoImportRetry,
  REPO_IMPORT_RETRY_ACTION,
} from "./api.js";
import { coolapkEmojiAsset } from "./coolapk-emoji.js";
import {
  decidedNote,
  editStatusLabel,
  normalizeVoteRule,
  planRepoOverlay,
  planTextOverlay,
  voteBlockReason,
  voteBlockText,
  voteRuleSentence,
  codePointLength,
} from "./coedit-model.js";

// 酷安图床的 Service Worker：浏览器直连 image.coolapk.com 时在本地改 Accept 头绕开 567，
// 图片仍然由浏览器直接向酷安 CDN 请求，不经过 Worker，也不消耗 Worker 请求额度。
// （不支持的浏览器会 resolve(false)，图片仍尝试直连，只是没有改请求头的兜底。）
const coolapkImageSwReady = (() => {
  if (!("serviceWorker" in navigator)) return Promise.resolve(false);
  return navigator.serviceWorker
    .register(new URL("coolapk-image-worker.js", document.baseURI).href)
    .then(() => {
      if (navigator.serviceWorker.controller) return true;
      return new Promise((resolve) => {
        let timer = 0;
        const done = (ok) => {
          clearTimeout(timer);
          navigator.serviceWorker.removeEventListener("controllerchange", onChange);
          resolve(ok);
        };
        const onChange = () => {
          if (navigator.serviceWorker.controller) done(true);
        };
        navigator.serviceWorker.addEventListener("controllerchange", onChange);
        timer = setTimeout(() => done(Boolean(navigator.serviceWorker.controller)), 1500);
      });
    })
    .catch(() => false);
})();
import {
  buildProofString,
  buildProofStringV2,
  canonicalProofSet,
  identityCommitment,
  identitySecret,
  makeNonce,
  sha256HexBytes,
} from "./proof.js";

// ZIP 解析与 module.prop 解析只在真的选了包之后才用得上：按需 import，首屏不下载、不解析。
// 这两个 Promise 缓存住，重复选包不会重复加载；加载失败不缓存（下次还能重试）。
let zipreadPromise = null;
function loadZipread() {
  if (!zipreadPromise) {
    zipreadPromise = import("./zipread.js").catch((err) => {
      zipreadPromise = null;
      throw err;
    });
  }
  return zipreadPromise;
}
let modulepropPromise = null;
function loadModuleprop() {
  if (!modulepropPromise) {
    modulepropPromise = import("./moduleprop.js").catch((err) => {
      modulepropPromise = null;
      throw err;
    });
  }
  return modulepropPromise;
}

const $ = (sel) => document.querySelector(sel);
const $$ = (sel) => Array.from(document.querySelectorAll(sel));
const MB = 1024 * 1024;

const PREFILL_KEYS = ["id", "name", "version", "versionCode", "author", "description"];
/**
 * 字段按「属不属于那一枚」分成两张表 —— 批量上传把这条界线变成了契约的一部分：
 *   CARD_KEYS  = 每枚一份，进 manifest 的 `modules[]`（§17.3），在卡与视图之间来回搬；
 *   SHARED_KEYS = 一次上传一份，留在顶层 text fields（`pledge` / `nonce` / `coolapkUid` /
 *                `uploader` / turnstile），**不进卡、不进签名集合**。
 * 把 UID 与署名当 per-card 存是旧语义的残留（那时一枚一个请求、各自带 UID）；现在一次动作
 * 只有一个人，队列里 A 枚的 UID 和 B 枚的 UID 必须同时消失，所以它们根本没有「哪一枚的」这件事。
 * 判据仍然只有一份：这些字段的 DOM 入口都在同一张表单里。
 */
const CARD_KEYS = [...PREFILL_KEYS, "source", "repoUrl", "authorCoolapkUrl", "authorGithubUrl"];
const SHARED_KEYS = ["uploader", "coolapkUid"];
/** 表单里全部可编辑字段（fieldEls 就按这张表建）。 */
const FORM_KEYS = [...CARD_KEYS, ...SHARED_KEYS];
/**
 * 每一枚自己必须齐的那些（ uploader / UID 是共享的，由 gateItems 单独一格判）。
 * 「来源」与「源码仓库」不在这一张表里：它们是**二选一**（至少填一项），
 * 单看某一格为空就报错会把另一边填了的人拦下来 —— 那条判据在 cardGaps 里单独写。
 */
const CARD_REQUIRED_KEYS = ["id", "name", "version", "versionCode"];
const REQUIRED_KEYS = [...CARD_REQUIRED_KEYS, ...SHARED_KEYS];

/**
 * 索引键：id 与 versionCode。服务端会拿包内 module.prop 逐字比对（`prop.id !== id` 直接退回），
 * 所以这两格**一旦是从包里读出来的就锁上** —— 让用户改只会换一个抄完签名才出现的 400。
 *
 * 唯一的例外是「包读不出来」：浏览器解不开、或解析失败时，这两格必须留一条手填的出路，
 * 否则一个本来能提交的包会变成死路。锁与不锁都由 [syncIdentityLock] 一处决定。
 */
const IDENTITY_KEYS = ["id", "versionCode"];

/**
 * 预填时先归一的两格（作者主页）。来源与源码仓库沿用旧行为：原样抄进输入框 ——
 * 那两格本来就是用户自己粘的，抄原文更好对照；作者主页那两格抄的是**别人登记的值**，
 * 脏数据原样落进输入框会变成用户从没写过的一条红字，所以只抄能归一的形状。
 */
const INHERIT_NORMALIZED = {
  authorCoolapkUrl: normalizeCoolapkUserUrl,
  authorGithubUrl: normalizeGithubUserUrl,
};

const state = {
  /* 队列：一次上传动作 = 一整套模块。每枚一张卡，卡上放着**它自己的**那份来源（包、整包哈希）
     与它自己的那份结论（查重状态、后端逐枚回执）。
     下面那几个同名单值字段（file / zip / zipSha）是「当前卡」的镜像：视图与派生渲染读的是镜像，
     切卡时先 commitView() 把镜像写回旧卡，再 applyView() 装新卡。
     一份值只在一个地方是真的（卡），镜像只是投影 —— 反过来做就会出「上一枚的哈希挂到下一枚上」。

     nonce 与签名不在这里：v2 的签名一串覆盖整套（设计文档 §15），所以随机段是**一次上传一份**，
     不住在卡上。把它放回每枚一份就退回旧语义了 —— 那时 N 枚要 N 串、N 次签名、N 次提交。 */
  cards: [],
  active: "",
  file: null,
  zip: null, // { arrayBuffer, entries, inspect, prop }
  checkStatus: null,
  uidStatus: "idle", // idle | checking | need_session | off | verified | not_found | unavailable | self_reported | invalid
  uidInfo: null, // { uid, nickname, avatar }
  // 这一次上传那一枚一次性随机段：整套共用一句签名，所以它只有一份。
  nonce: "",
  /* 会话凭据（90 天免改签名）：{ token, uid, nickname, avatar, level, expiresAt } | null。
     它只是「这个人已经证明过自己是这个 UID」的一张凭据 —— 有它就不用每次重抄签名，
     所以它不是签名的替代品，而是「这一次还要不要让用户改签名」这一个问题的答案。 */
  session: null,
  // 整包 sha256 = 当前卡那个文件的全部字节的 SHA-256（与 Worker ⑤-c 的 computedSha 同口径）。
  // 签名的两个来源是「这一整套的 (id, 整包 sha256) 集合」与 state.nonce 这**一个值**；
  // 那串文本永远由 buildProofStringV2(items, nonce) 现算，缓存它就等于让展示串和来源脱钩。
  zipSha: "",
  /* 服务上限来自本站静态文件 data/limits.json（不请求 Worker，不耗额度）：
     maxBytes = 单枚、maxTotalBytes = 整套、maxModules = 枚数。
     config.js 与页面脚本里不写死任何上限数字（这个站漂过一次「前端 8MB、后端 2MB」）。
     静态文件里缺哪条或读失败，那一条就是 null、前端不拦，页面如实说明由服务端判定。 */
  limits: { maxBytes: null, maxTotalBytes: null, maxModules: null, fields: {}, from: "pending" },
  // 解析链最近一次失败的原因（空串 = 没有失败）。它只服务于一件事：让「拖进去没反应」变成一句看得见的真话。
  intakeError: "",
  index: null,
  indexError: null,
  // 处置公示。ledgerTried 只用于「浏览页搜不到时顺手查一次公示」这条懒路径，
  // 避免每次搜不到都去发一次请求。
  ledger: null,
  ledgerError: null,
  ledgerLoading: false,
  ledgerTried: false,
  incQuery: "",
  incOpenUid: "",
  // 人墙渲染代际：异步补头像回来后只允许「最新一代」重画，旧回调不能把新搜索结果盖回去。
  incWallGen: 0,
  // 人卡头像缓存：uid → 真头像 URL（""=拉过但没有）。证据文件是外部资源，
  // 同一份不重复拉；重绘、搜索、切 tab 都先读这里。
  incAvatar: {},
  // 同一份证据里的完整身份快照：uid → identity|null（null=拉过但没有）。人墙卡按它画全部字段，
  // 与头像共用一次请求，拿到后整墙重画一次。
  incIdentity: {},
  attempted: false,
  uploading: false,
  // 上一次发出去的那一整套载荷：重试要重发**同一套**，不是当前视图里的那几枚
  //（用户在失败弹窗打开期间又改了队列的话，改完的那套和被判失败的那套就不是同一套了）。
  lastBatch: null,
  // 整套一次提交的那一份结果：{ ok:true, pr, modules } | { ok:false, reason, code, owner }。
  // 它是「一次动作一个结论」那一格；卡上那份（card.ack）只装后端逐枚回执。
  batchResult: null,
  query: "",
  /* 模块商店的筛选与排序：地址栏参数（q / sort / risk / feat / repo / author / uploader）是唯一来源，
     控件变化时写回地址栏再重画（见 syncIndexHash / readIndexParams）。 */
  sort: "", // ""（索引原顺序）| heat | recent | name
  risk: [], // MODULE_RISKS 的子集；同一维度多选 = 满足任意一个
  feat: [], // AUTO_CHECK_FEATURES 的子集；排除语义 —— 模块含其中任一特征就不显示
  repoOnly: false,
  author: "",
  uploader: "",
  // 模块商店的「国内镜像」开关：只管下载按钮的地址。这里只是「默认开」这一个默认值，
  // 真实取值在 bindMirror() 里从 localStorage 读回（状态对象在 MIRROR_KEY 之前初始化，
  // 在字面量里直接读会踩 const 的 TDZ，读不到就成了永远默认开）。
  mirror: true,
  // 当前选中的镜像前缀（带尾斜杠）；空串表示还没选过，mirrorPrefix() 会退回缓存或列表第一条。
  mirrorPrefix: "",
  // 当前内存里这条测速结果的写入时间（毫秒时间戳），用来判断它是否也过了 1 小时有效期。
  mirrorPrefixAt: 0,
  turnstileToken: "",
  // 解析期间的视图租约：一批包是一张一张解析的（applyProp 只有一份，它写的是表单），
  // 所以解析中点别的卡先记下来，等这次解析交出租约再兑现。
  parsing: false,
  pendingSwitch: "",
  skippedFiles: [], // 不合格的包不建卡，但它们被跳过这件事得说一句（见 renderQueueNote）
  // 批量查重那一条路本轮到底走没走过（措辞要能指得出是哪一种查的法子），以及走不通的原因。
  checkVia: "",
  checkWhy: "",
  /* 仓库导入（计划 §7.4）的界面状态机。它只描述「从 GitHub 仓库获取」这一条辅助链路；
     真正入队的远程卡片仍放在 state.cards 里（card.remote 标记），复用同一面队列墙与门禁。
     phase: idle | preparing | choose | resolving | ready | error
     gen 是「流程代际」：清空队列 / 移除卡片会 +1，旧的异步轮询回来后发现代际变了就静默丢弃，
     避免用户清空后一张过期远程卡又被写回队列。 */
  repoImport: {
    busy: false,
    ticket: "",
    status: "",
    repoUrl: "",
    phase: "idle",
    candidates: [],
    chosen: null,
    error: "",
    gen: 0,
  },
  /* 「我的模块」：`GET /mine` 的读数。
     rows 只放后端认下来的条目；asked 记的是**问过哪一串令牌** —— 会话换了、UID 换了都要重问，
     只按「有没有问过」判会拿上一张令牌的清单给下一个人看。
     degraded 单独留着：索引读不到时清单是空的，界面上那句「没读过索引」与「你确实还没有模块」
     必须说得不一样，否则一次索引抖动就变成一句关于用户的假话。 */
  mine: { asked: "", rows: [], degraded: false, loading: false },
  /* 身份闸的三档。初值由 index.html 那段首屏内联脚本按 localStorage 里有没有令牌先钉住
     （有 → pending，没有 → out），这里再兜一次底。它的意思是：
       pending —— 正在问后端「本地这串令牌还认不认」，**什么都还不能说**（表单先藏起来）；
       out     —— 没有有效会话：上传页/记录页一律送去身份页；
       in      —— 后端认下来了：身份页直接跳上传页，顶栏露出那个人。 */
  auth: document.documentElement.dataset.auth === "out" ? "out" : "pending",
  // 身份验证那一发在飞（按钮禁用 + 文案改口），以及上一次失败的原话（空串 = 没有错误）。
  idBusy: false,
  idError: "",
  /* 这一屏算出来的那串承诺（sha256(前缀 + 本机 secret) 的前 24 位）。缓存它只为一件事：
     「冷却 / 解锁」的指纹是 (uid, commit) 这一对，而 renderIdentityGate 是同步的、现算不了 sha256。
     它不是凭据 —— 每次验证照样从 secret 重算，这一格只是界面上那一份的投影。 */
  idCommit: "",
  /* 02 列表的互动：展开的那一枚评论区只记一个 ID（同一时刻只开一块面板），
     已读到的评论按模块 ID 缓存在这里，收起再展开不必重下一遍。 */
  commentOpen: "",
  commentCache: Object.create(null),
};

/* ------------------------------------------------------------------ 小工具 */

function fmtBytes(n) {
  if (!Number.isFinite(n)) return "—";
  if (n < 1024) return `${n} B`;
  if (n < MB) return `${(n / 1024).toFixed(1)} KB`;
  return `${(n / MB).toFixed(2)} MB`;
}

function fmtDate(ms) {
  if (!Number.isFinite(ms)) return "";
  const d = new Date(ms);
  const p = (x) => String(x).padStart(2, "0");
  return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())} ${p(d.getHours())}:${p(
    d.getMinutes()
  )}`;
}

function safeUrl(href) {
  // 空串绝不能交给 new URL("", origin)：那会解析成站点根地址，
  // 调用方随后就会拿它当「有效链接」渲染（作者行曾因此显示站点域名 + 未核实）。
  const raw = String(href ?? "").trim();
  if (!raw) return "";
  try {
    const u = new URL(raw, location.origin);
    return u.protocol === "http:" || u.protocol === "https:" ? u.href : "";
  } catch {
    return "";
  }
}

/**
 * 头像地址抬到 https。
 *
 * 酷安给的是 `http://avatar.coolapk.com/...`；本站是 https 页面，http 图片会被当
 * mixed content 拦掉，头像于是永远不显示。同一路径的 https 可用，所以这里换协议。
 * 老会话（localStorage 里存着 http 地址）也靠这一步救回来。
 */
const SECURE_AVATAR_HOSTS = ["coolapk.com", "sinaimg.cn", "weibo.com"];
function secureAvatarUrl(raw) {
  const href = safeUrl(raw);
  if (!href || href.startsWith("https://")) return href;
  try {
    const u = new URL(href);
    const host = u.hostname.toLowerCase();
    const upgradable = SECURE_AVATAR_HOSTS.some((h) => host === h || host.endsWith("." + h));
    if (!upgradable) return href;
    u.protocol = "https:";
    return u.href;
  } catch {
    return href;
  }
}

function node(tag, cls, text) {
  const el = document.createElement(tag);
  if (cls) el.className = cls;
  if (text !== undefined && text !== null) el.textContent = String(text);
  return el;
}

// 用节点拼装而不是 innerHTML：索引内容、文件名、服务端错误文案全是外部数据。
function highlight(container, text, q) {
  const needle = q.trim().toLowerCase();
  if (!needle) {
    container.textContent = text;
    return;
  }
  const lower = text.toLowerCase();
  let from = 0;
  let at = lower.indexOf(needle);
  while (at !== -1) {
    if (at > from) container.append(text.slice(from, at));
    container.append(node("mark", null, text.slice(at, at + needle.length)));
    from = at + needle.length;
    at = lower.indexOf(needle, from);
  }
  if (from < text.length) container.append(text.slice(from));
}

function debounce(fn, ms) {
  let t;
  return (...args) => {
    clearTimeout(t);
    t = setTimeout(() => fn(...args), ms);
  };
}

const fieldEls = {};
for (const key of FORM_KEYS) {
  fieldEls[key] = $(`[data-k="${key}"]`);
}
const fieldValue = (key) => (fieldEls[key] ? fieldEls[key].value.trim() : "");
const fieldRaw = (key) => (fieldEls[key] ? fieldEls[key].value : "");

/* ------------------------------------------------------- 01-a 队列：一张卡一枚模块
   为什么要卡这个中间层：一整套中每一枚都有它自己要填的元数据、它自己的包体字节、它自己的整包哈希，
   而这些必须各自存住 —— 表单仍只有一个（一套校验、一套派生，不许写第二份），但它的内容属于
   「当前卡」，切卡时来回搬快照。
   反过来，**跨枚共享的那几样一份都不能变成 N 份**：签名 v2 是一串覆盖整套（§15），
   随机段因此一次上传一枚；承诺只勾一次；提交只发一次 POST。这三样住在 state 与表单顶层，
   不住在卡上。 */

let cardSeq = 0;

function emptyValues() {
  const v = {};
  for (const key of CARD_KEYS) v[key] = "";
  return v;
}

function makeCard(file) {
  return {
    key: `m${++cardSeq}`,
    file,
    zip: null,
    zipSha: "",
    checkStatus: null, // /check 给的那一档；来源一换就当作没有（见 checkOf）
    checkKey: "", // 这份结论属于哪个 (id, versionCode) 组合
    checkUid: "", // 以及它是在哪个酷安 UID 下问到的（换了号，归属那两格会变）
    checkRun: "", // 正在查的是哪个组合（用来区分「还没查」与「正在查」）
    checkWhy: "", // 查不成时的原话（服务端/网络给的原因）
    // 归属：后端 /check 带 uid 时回的 update_eligible / reason。null = 还没问 / 后端没这一格，
    // 一律当作「不知道」，绝不当成 true —— 猜 true 会放人去烧签名，猜 false 会诬告一次。
    updateEligible: null,
    updateReason: "",
    // 这张卡是从「我的模块」点「上传更新版」来的：它带着已收录那一版的读数，
    // 用来卡住「版本号必须大于当前值」这条，也用来在卡上写出「当前是第几版」。
    fromMine: null,
    values: emptyValues(),
    auto: {}, // 这一枚里哪些字段是被 module.prop 预填的（下一次预填可以覆盖它）
    repoFromUpdate: "", // 源码仓库这一格是不是按更新地址推出来的；换了包要据此判断要不要撤掉
    term: [],
    ack: null, // 后端逐枚回执里属于它的那一条（§17.5 应答的 modules[]）
  };
}

const activeCard = () => state.cards.find((c) => c.key === state.active) || null;

/** 这一枚现在的答案：视图里正在敲的就是当前卡的值，所以当前卡一律读表单，别读它上次提交的快照。 */
function cardValues(card) {
  const v = emptyValues();
  if (!card) return v;
  if (card === activeCard()) {
    for (const key of CARD_KEYS) v[key] = fieldRaw(key).trim();
    return v;
  }
  return { ...v, ...card.values };
}

const checkKeyOf = (id, code) => `${id}\u0000${code}`;
const viewCheckKey = () => checkKeyOf(fieldValue("id"), fieldValue("versionCode"));

/**
 * 这一枚的查重结论还算不算数：只认「结论是那一对 (id, versionCode) 查回来的」。
 * id 或版本号一动，这个比较就当场上真 —— 不需要等下一次网络回来，也不许留着旧结论。
 * （这条站里有历史教训：派生值和来源脱钩在屏幕上完全看不出来。）
 */
function checkOf(card) {
  if (!card || !card.checkStatus) return null;
  const v = cardValues(card);
  return card.checkKey === checkKeyOf(v.id, v.versionCode) ? card.checkStatus : null;
}

/** 已经收录的那一枚 = 从签名、闸门清单、逐枚提交里全部摘出去的那一枚。 */
const isRecorded = (card) => checkOf(card) === "recorded";

/**
 * 「本次要投」的那几枚 = 签名里那一套 = manifest 里那几条 = 这一次 POST 带的 N 个 file part。
 * 闸门读数、签名那一串、提交那一层共用这**一个**判据 —— 各写一份 filter 迟早会漂成
 * 「清单说 3 枚、manifest 写 2 条、屏幕上那一串算的是另外 3 条」，而那三种数在批量这一头
 * 是同一个东西：签名绑的就是这套的全集（§15），少一枚都是另一串签名。
 * 两类枚不在这里：
 *   ① 被 /check 判为 recorded 的 —— 它不进集合、不进签名、不进 manifest；
 *   ② 已经拿到后端回执的（card.ack）—— 那几枚的字节已经在一个 PR 里了，跟着下一次再发一遍
 *      就是拿同一个 (id, versionCode) 撞第二次（§17.4 之外那一格：pending/CI 的重复）。
 *      它们留在队列里当这一屏的公示，想投新的就清空或移除，新选的那枚自成下一套。
 */
function submitTargets() {
  return state.cards.filter((c) => c.file && !isRecorded(c) && !c.ack);
}

/* ------------------------------------------------------- 仓库导入远程卡（计划 §7.4）
   远程卡 = card.remote 存在、card.file 为 null、card.zip 为 null：ZIP 字节在 GitHub Actions
   与 modules-repo 之间流转，浏览器只持有票据与 status.json 里的模块元数据/sha256。
   首版规则（计划 §7.4）：仓库导入卡片必须**单独提交**，队列里不允许与本地 ZIP 混批。 */

const remoteCard = () => state.cards.find((c) => c.remote) || null;
const hasLocalCards = () => state.cards.some((c) => c.file);

/** 仓库导入流程正在等待后台（prepare/choose 后的轮询阶段）：此时也禁止再塞本地包，避免竞态混批。 */
function repoImportPending() {
  const s = state.repoImport;
  return Boolean(s.busy && s.ticket && s.phase !== "ready" && s.phase !== "error");
}

/** 本地包入队的互斥拦截；返回 true 表示已拦截（调用方应直接 return）。 */
function blockLocalIntakeForRemote() {
  const remote = remoteCard();
  if (remote) {
    showRepoStatus(
      "error",
      "队列里已有一张「从仓库获取」的卡片：仓库导入必须单独提交，不能与本地 ZIP 混批。请先点队列的「清空列表」（或移除该仓库卡片），再添加本地安装包。"
    );
    refreshGate();
    return true;
  }
  if (repoImportPending()) {
    showRepoStatus(
      "busy",
      "仓库导入正在后台解析中，请等这一张完成（或清空队列后取消），再添加本地安装包；仓库卡片需要单独提交。"
    );
    refreshGate();
    return true;
  }
  return false;
}

/** 视图里那几行解析日志的内容；跟着当前卡走，切卡时来回搬（见 commitView / applyView）。 */
let termSnapshot = [];

/** 把视图（表单里属于这一枚的那几行 + 那三个单值字段）写回它当前所属的那张卡。 */
function commitView() {
  const card = activeCard();
  if (!card) return null;
  for (const key of CARD_KEYS) {
    const el = fieldEls[key];
    if (!el) continue;
    card.values[key] = el.value;
    if (el.dataset.auto === "1") card.auto[key] = true;
    else delete card.auto[key];
  }
  card.term = termSnapshot;
  return card;
}

/** 把一张卡装进视图。card 为 null 就是清空（没有卡时的样子和今天没选包一致）。 */
function applyView(card) {
  state.file = card ? card.file : null;
  state.zip = card ? card.zip : null;
  state.zipSha = card ? card.zipSha : "";
  state.checkStatus = card ? checkOf(card) : null;
  // 随机段不在这里搬：一次上传一份、整套共用（v2 的签名覆盖全集），它不属于任何一张卡。
  // 同样不搬的还有 uploader / coolapkUid —— 一次上传只有一个人，那两行是顶层共享字段。
  for (const key of CARD_KEYS) {
    const el = fieldEls[key];
    if (!el) continue;
    el.value = card ? card.values[key] || "" : "";
    if (card && card.auto[key]) {
      el.dataset.auto = "1";
      el.closest(".field").classList.add("is-pre");
    } else {
      delete el.dataset.auto;
      el.closest(".field").classList.remove("is-pre");
    }
  }
  $("#meta-src").textContent =
    card && card.remote
      ? "仓库自动填入"
      : card && card.zip && card.zip.prop
        ? "已自动填入"
        : "手动填写";
  termSnapshot = card && card.term ? card.term : [];
  // 切卡时这两句提示跟着这一枚的 ID 走：上一枚的仓库绑定 / 作者主页不能挂到下一枚头上
  paintRepoHint(card);
  paintAuthorHint(card);
  // id / versionCode 的锁跟着这一枚的解析状态走：从包里读出来的锁上，读不出来的放开。
  syncIdentityLock(card);
  paintCompleteness();
}

/**
 * id / versionCode 的只读状态 + 那句解释。
 *
 * 判据只有「这一枚的包里到底有没有解析出 module.prop」一件事：有就锁（服务端会逐字核对，
 * 改了必然被退回），没有就放开（那是唯一真的需要手填的场合）。
 * 顺带把版本代号下面那句换掉：锁着的时候再说「每次更新加 1」等于教人去做一件做不到的事。
 */
function syncIdentityLock(card) {
  // 两种「权威来源」都要锁 id / versionCode：本地 ZIP 解出的 module.prop，
  // 或仓库导入时 Actions 从 Release 包内解出、经 status.json 带回的 module 元数据。
  const locked = Boolean(card && ((card.zip && card.zip.prop) || card.remote));
  for (const key of IDENTITY_KEYS) {
    const el = fieldEls[key];
    if (!el) continue;
    el.readOnly = locked;
    const field = el.closest(".field");
    if (field) field.classList.toggle("is-locked", locked);
  }
  const help = $("#vc-help");
  if (help) {
    help.textContent = locked
      ? card.remote
        ? "取自仓库 Release 内 module.prop，提交时服务端会与后台解析结果逐字核对，因此不可修改。"
        : "取自包内 module.prop，服务端会与包内逐字核对，因此不可修改。"
      : "整数，用于比较版本新旧；每次更新加 1。";
  }
}

function renderTerm() {
  const lines = termSnapshot || [];
  const box = $("#term");
  if (!lines.length) {
    box.hidden = true;
    box.textContent = "";
    return;
  }
  termLines(lines);
}

/** paint = 要不要动屏幕。后台那几枚的解析结果只落卡，不许占住用户正在看的那一格。 */
function paintTerm(card, lines) {
  card.term = lines.slice();
  if (card === activeCard()) {
    termSnapshot = card.term;
    termLines(card.term);
  }
}

function selectCardNow(key) {
  commitView();
  const card = state.cards.find((c) => c.key === key) || null;
  state.active = card ? card.key : "";
  applyView(card);
  renderTerm();
  renderCheck();
  syncUploaderField();
  if (card) {
    runUidCheck();
    scheduleCheck(card);
  }
  renderProof();
  refreshGate();
  renderQueue();
}

/** 用户点队列里的一行。解析期间不立刻换手（视图租约在正在解析的那枚手上）。 */
function selectCard(key) {
  if (!state.cards.some((c) => c.key === key)) return;
  if (key === state.active) return;
  if (state.parsing) {
    state.pendingSwitch = key;
    return;
  }
  selectCardNow(key);
}

function dropCard(card) {
  const at = state.cards.indexOf(card);
  if (at === -1) return;
  state.cards.splice(at, 1);
  // 移除的是唯一一张远程卡、且没有正在进行的提交时，把仓库导入块的票据/候选/状态行复位
  // （保留输入框里的仓库地址，方便用户改完再试）；gen 代际同时让任何迟到的轮询失效。
  if (card.remote && !remoteCard() && !state.uploading) {
    resetRepoImportState({ clearUrl: false });
  }
  if (state.active !== card.key) {
    renderQueue();
    return;
  }
  // 这里绝不允许先把视图写回当前卡：视图正戴在这张被删的卡上，写一次就是把它的包塞给下一枚。
  const next = state.cards[Math.min(at, state.cards.length - 1)] || null;
  state.active = next ? next.key : "";
  applyView(next);
  renderTerm();
  renderCheck();
  syncUploaderField();
  renderProof();
  refreshGate();
  renderQueue();
}

/**
 * 随机段：一次上传**一份**，整套共用。
 * v1 时代它住在卡上（一枚一串、一枚一次提交），v2 把它收回到这里 ——
 * 一串签名覆盖一整套（§15），所以「一枚一份」现在是错形状：那会需要 N 次签名、N 次提交，
 * 而服务端第一次就把这串烧掉，后 N-1 次全被判「签名已用过」。
 */
function setNonce(value) {
  state.nonce = value;
}

/** 核实通过后补上那一份随机段；已经有了就一动不动（可能已经抄进签名里了）。 */
function ensureNonce() {
  if (!state.nonce) setNonce(makeNonce());
}

function setCheck(card, status, key, why) {
  if (!card) return;
  card.checkStatus = status || null;
  card.checkKey = key || "";
  card.checkWhy = why || "";
  if (card.checkRun === key) card.checkRun = "";
  if (card === activeCard()) state.checkStatus = status || null;
  // 后台那一枚被 /check 判成 recorded 时，它也必须当场从「这一套」里掉出去 ——
  // 而签名那一串是绑整套算的，集合一变串就变，所以这一句不加分支：谁的结论变了就重算一次串。
  renderProof();
  if (card === activeCard()) refreshGate();
  renderQueue();
}


/* ------------------------------------------------------- 路由：hash 三视图 */

// 七屏：上传、身份验证、上传记录、已收录、举报与处置、完善资料、说明。
// 身份验证与上传记录不进导航 —— 它们是「验证」这条线的两站，入口在顶栏那个人身上。
// 完善资料也不进导航：入口在每张模块卡的「更多」菜单里，带着 ?id= 只认那一枚模块。
const VIEWS = {
  submit: { el: "#view-submit", label: "上传" },
  identity: { el: "#view-identity", label: "身份核实" },
  records: { el: "#view-records", label: "上传记录" },
  index: { el: "#view-index", label: "模块商店" },
  module: { el: "#view-module", label: "模块详情" },
  moderation: { el: "#view-moderation", label: "举报与处置" },
  edit: { el: "#view-edit", label: "完善资料" },
  about: { el: "#view-about", label: "说明" },
};

// 这两屏必须「已经验证过」才给看：上传要带签名与承诺，记录读的是本人的清单。
// 判据只认 state.auth（由 refreshSession 问过后端才定），**不认** localStorage 里有没有串 ——
// 有串不等于后端还认它，而「让一张过期令牌把表单铺出来」正是这次要修掉的那件事。
// 上传页不再预检身份：先让人把表单看见、填起来，点「上传前确认」时才提示验证（openAuthPrompt）。
// 只有「上传记录」这一屏必须认人 —— 它整页都是某个 UID 的私有数据。
const GATED_VIEWS = ["records"];

// 举报与处置是同一屏的两半：tab 写在查询串里，永远显式（连默认的那一半也写），
// 这样刷新、收藏、贴给别人，落点都唯一。旧的两条地址只是入口，进来后会被 replaceState 收敛。
// 模块详情页的五个分段：自述 / 信息 / 版本 / 评论 / 共建（资料共建）。
// tab 与公示页一样显式写进地址栏，刷新、收藏、分享都能落到同一屏。
const MOD_TABS = ["ledger", "report"];
const DETAIL_TABS = ["readme", "info", "versions", "comments", "coedit"];
const DETAIL_TAB_LABELS = {
  readme: "自述",
  info: "信息",
  versions: "版本",
  comments: "评论",
  coedit: "共建",
};
const LEGACY_VIEWS = {
  incidents: { tab: "ledger" },
  report: { tab: "report" },
};

function parseHash() {
  const raw = location.hash.replace(/^#\/?/, "");
  const [path, search] = raw.split("?");
  const params = new URLSearchParams(search || "");
  const name = VIEWS[path] ? path : LEGACY_VIEWS[path] ? "moderation" : "submit";
  if (name === "moderation") {
    // 旧地址把 tab 编在路径里；新地址用 ?tab= 指定，缺省与非法值一律落在公示。
    const asked = LEGACY_VIEWS[path] ? LEGACY_VIEWS[path].tab : params.get("tab");
    const tab = MOD_TABS.includes(asked) ? asked : "ledger";
    params.set("tab", tab);
    return { name, params, tab, legacy: Boolean(LEGACY_VIEWS[path]) };
  }
  if (name === "module") {
    // 缺省 / 非法 tab 一律落在「自述」；地址栏随后由 canonicalHash 收敛成唯一写法。
    const asked = params.get("tab");
    const tab = DETAIL_TABS.includes(asked) ? asked : "readme";
    params.set("tab", tab);
    return { name, params, tab };
  }
  return { name, params };
}

// 把地址栏收敛成规范写法；别名只做一次性入口，不留在后退链上。
// tab 一律排在最前：同一屏的两个地址，只有这一格不同，排头才能一眼看出差异所在。
function canonicalHash(name, params) {
  const rest = new URLSearchParams();
  let tab = "";
  for (const [k, v] of params) {
    if (k === "tab") tab = v;
    else rest.append(k, v);
  }
  const parts = [];
  if (tab) parts.push(`tab=${encodeURIComponent(tab)}`);
  const q = rest.toString();
  if (q) parts.push(q);
  return `#/${name}${parts.length ? `?${parts.join("&")}` : ""}`;
}

// 不在 moderation 那一屏时返回空串：各处「晚到的数据该重画哪一半」都问这一句，
// 免得每个回调都自己拼 name + tab 两层判断。
function currentModTab() {
  const { name, tab } = parseHash();
  return name === "moderation" ? tab : "";
}

function renderRoute() {
  const parsed = parseHash();
  let { name, params, tab, legacy } = parsed;
  if (legacy || (name === "moderation" && location.hash !== canonicalHash(name, params))) {
    history.replaceState(null, "", canonicalHash(name, params));
  }
  // 详情页同样把 tab 与 id 收敛成规范顺序（tab 在前、id 在后），缺省 tab 补成 readme。
  if (name === "module" && location.hash !== canonicalHash(name, params)) {
    history.replaceState(null, "", canonicalHash(name, params));
  }
  // 身份闸只在这一处：进来的每一屏都先过它，别处不许再各判一次。
  //
  // 「pending」这一档什么地址都不改：正在问后端的时候，说「没验证」会闪一下身份页、
  // 说「验证过」会闪一下表单，两边都是错话。加载态由 paintAuth 藏表单、亮那一行字。
  if (state.auth === "pending") {
    if (name === "identity") {
      name = "submit";
      history.replaceState(null, "", "#/submit");
    }
  } else if (state.auth === "in") {
    // 已经验证过的人不需要身份页：那一屏要填的 UID 与签名，后端早就认过了。
    if (name === "identity") {
      name = "submit";
      history.replaceState(null, "", "#/submit");
    }
  } else if (GATED_VIEWS.includes(name)) {
    // 没有有效会话：这一屏先送去身份页，地址也一起改掉（replace，不留后退链）。
    name = "identity";
    history.replaceState(null, "", "#/identity");
  }
  // 版心按视图分档：数据密集的几屏在宽屏上放宽（见 panel.css「宽屏版心」），
  // 因此根元素上要挂一个「现在是哪一屏」，CSS 才有得选。文字为主的说明页不参与。
  document.documentElement.dataset.view = name;
  // 身份闸的档位也挂到根上：CSS 与调试都读得到，不必再去问模块里的 state。
  document.documentElement.dataset.auth = state.auth;
  for (const [key, view] of Object.entries(VIEWS)) {
    $(view.el).classList.toggle("is-active", key === name);
  }
  // 顶栏导航项与「⋯」浮层菜单里的镜像项一起标：折叠后当前页仍要看得见高亮。
  $$(".nav > a, #nav-menu a").forEach((a) => {
    // 导航上那条写的是 `#/moderation?tab=ledger`，比对时只看路径那一半。
    const href = a.getAttribute("href") || "";
    // 详情页是从「模块商店」点进去的，高亮也留在商店那一项上。
    const isNow = href.split("?")[0] === `#/${name}` || (name === "module" && href.split("?")[0] === "#/index");
    if (isNow) a.setAttribute("aria-current", "page");
    else a.removeAttribute("aria-current");
  });
  // 底栏只在「能填表」的那一屏出现：未验证也显示 —— 表单已经摆在眼前，底栏是它的提交入口；
  // 只有还在问会话的加载态不显示（那时表单本身是藏着的）。
  $("#dock").hidden = name !== "submit" || state.auth === "pending";
  paintAuth();
  paintWho();
  // 离开 02 列表就收起展开的评论区：下一次回列表是「再看一遍列表」，
  // 不该由上一次的路由替用户把一个面板打开（也避免详情页评论 tab 查到隐藏的旧面板）。
  if (name !== "index") closeComments();
  // 上限只在真正用得到它的几屏（上传页 / 说明页 / 举报）读一次本站静态 data/limits.json
// （不请求 Worker、不耗额度）；不再让每个只是打开模块商店或详情页的访客替这一读买单。
  if (name === "submit" || name === "about" || (name === "moderation" && tab === "report")) syncLimits();
  // 状态表里有「实测状态」这种会随时间变的内容，进 about 时重画一次，别让人看到过期值
  if (name === "about") renderAbout();
  // 模块商店的搜索 / 筛选 / 排序都以地址栏为准：进这一屏就按参数还原控件状态（缺省即全部重置）。
  if (name === "index") readIndexParams(params);
  if (params.has("q")) {
    state.query = params.get("q") || "";
    $("#q").value = state.query;
    // 从上传页/浏览页跳到公示页时带的是同一个词，两个过滤框都按它起头
    state.incQuery = state.query;
    $("#q-inc").value = state.query;
  }
  if (name === "index") renderIndex();
  if (name === "module") openModuleDetail(params);
  if (name === "edit") openEditView(params.get("id"));
  if (name === "records") {
    // 进来就问一次（同一串令牌只问一次，见 loadMine），标出加载态再画。
    paintMine();
    loadMine();
  }
  if (name === "moderation") {
    renderModerationTabs(tab);
    if (tab === "ledger") {
      renderIncidents();
    } else {
      // 从 02 那一屏「举报这一枚」进来时带着 id 与 versionCode：那是用户不必重打的两格，
      // 也是签名的两个来源 —— 预填错了就等于签名绑错，所以只认索引里真有的那一枚（reportTarget 判）。
      if (params.has("id")) $("#rp-id").value = params.get("id") || "";
      if (params.has("vc")) $("#rp-vc").value = params.get("vc") || "";
      if (!state.index) loadIndex();
      renderReport();
    }
  }
  window.scrollTo({ top: 0, behavior: "auto" });
}

/* ---------------------------------------- 举报与处置：两半的切换器（tabs） */

// 焦点在哪一半就跟着切哪一半：这是 tablist 的默认键盘约定（方向键即切换，不用先 Enter），
// 而 Tab 键仍然只是「从切换器走进这一半的内容」，不参与左右横跳。
function renderModerationTabs(tab) {
  const keepFocus = $("#mod-tabs")?.contains(document.activeElement);
  $$("#mod-tabs .dtabs__btn").forEach((btn) => {
    const isNow = btn.dataset.tab === tab;
    btn.setAttribute("aria-selected", isNow ? "true" : "false");
    btn.tabIndex = isNow ? 0 : -1;
    btn.classList.toggle("is-on", isNow);
    if (isNow && keepFocus) btn.focus();
  });
  const panelLedger = $("#panel-ledger");
  const panelReport = $("#panel-report");
  if (panelLedger) panelLedger.hidden = tab !== "ledger";
  if (panelReport) panelReport.hidden = tab !== "report";
  const meta = $("#mod-meta");
  if (meta) meta.hidden = tab !== "ledger";
}

function switchModerationTab(tab) {
  if (!MOD_TABS.includes(tab)) return;
  const { name, params } = parseHash();
  if (name !== "moderation") return;
  // 每一半只留自己看得懂的参数：举报认 id / vc，公示认 q。
  // 不剪的话会得到 `?tab=ledger&id=…` 这种「公示按某条记录过滤」的假象 —— 而公示根本不认 id。
  // 剪掉不影响填过的东西：表单值在 DOM 里，切回来还在。
  const keep = tab === "report" ? ["id", "vc"] : ["q"];
  for (const k of [...params.keys()]) {
    if (k !== "tab" && !keep.includes(k)) params.delete(k);
  }
  params.set("tab", tab);
  const next = canonicalHash(name, params);
  // 切 tab 写一条历史：浏览器后退能退回到另一半，这是「来回看一眼」的常规预期。
  // 但同一个 tab 不重复写，免得连点两下多出一条死记录。
  if (location.hash === next) return;
  location.hash = next.slice(1);
}

function wireModerationTabs() {
  const tabs = $$("#mod-tabs .dtabs__btn");
  if (!tabs.length) return;
  tabs.forEach((btn, i) => {
    btn.addEventListener("click", () => switchModerationTab(btn.dataset.tab));
    btn.addEventListener("keydown", (e) => {
      // Home / End 直接跳到两头：这两枚只是两半，但键盘约定照 APG 走，少一条就是一处「按了没反应」。
      if (e.key === "Home" || e.key === "End") {
        e.preventDefault();
        const next = tabs[e.key === "Home" ? 0 : tabs.length - 1];
        next.focus();
        switchModerationTab(next.dataset.tab);
        return;
      }
      const step =
        e.key === "ArrowRight" || e.key === "ArrowDown"
          ? 1
          : e.key === "ArrowLeft" || e.key === "ArrowUp"
            ? -1
            : 0;
      if (!step) return;
      e.preventDefault();
      const next = tabs[(i + step + tabs.length) % tabs.length];
      next.focus();
      switchModerationTab(next.dataset.tab);
    });
  });
}

window.addEventListener("hashchange", () => {
  // 换一屏就重新给点赞回填一次机会：上一屏那个 404 不代表这一屏的模块也问不到。
  armLikeBackfill();
  renderRoute();
});

/* ------------------------------------------------------------- 日/夜主题 */

const THEME_KEY = "panel-theme";
const readStoredTheme = () => {
  try {
    return localStorage.getItem(THEME_KEY);
  } catch {
    return null; // 隐私模式下 localStorage 会抛，跟着系统走就行
  }
};

function applyTheme(mode, animate) {
  const root = document.documentElement;
  if (animate && !matchMedia("(prefers-reduced-motion: reduce)").matches) {
    root.classList.add("theming");
    setTimeout(() => root.classList.remove("theming"), 280);
  }
  root.setAttribute("data-theme", mode);
  $("#theme-txt").textContent = mode === "light" ? "日间" : "夜间";
  $("#theme").setAttribute("aria-label", `当前为${mode === "light" ? "日间" : "夜间"}主题，点击切换`);
  $("#theme-color").setAttribute("content", mode === "light" ? "#F5F3EE" : "#0F1218");
}

function bindTheme() {
  let mode = document.documentElement.getAttribute("data-theme") || "dark";
  applyTheme(mode, false);

  $("#theme").addEventListener("click", () => {
    mode = mode === "light" ? "dark" : "light";
    try {
      localStorage.setItem(THEME_KEY, mode);
    } catch {
      /* 存不下就只在本次会话里生效 */
    }
    applyTheme(mode, true);
  });

  const mq = matchMedia("(prefers-color-scheme: light)");
  const follow = (event) => {
    if (readStoredTheme()) return; // 用户手动选过就不再跟系统
    mode = event.matches ? "light" : "dark";
    applyTheme(mode, true);
  };
  if (typeof mq.addEventListener === "function") mq.addEventListener("change", follow);
}

/* ------------------------------------------------------------ 01 文件与解包 */

function termLines(lines) {
  const term = $("#term");
  term.textContent = "";
  term.hidden = false;
  for (const [cls, text] of lines) term.append(node("div", cls, text));
}

/** 队列清空 = 视图清空。包没了，签名的那一套来源就一起归零，签名行跟着收起 ——
    屏幕上不许留着一串属于「已经不存在的那几枚包」的签名。 */
function clearQueue() {
  state.cards = [];
  state.active = "";
  state.pendingSwitch = "";
  state.skippedFiles = [];
  // 整套的结果跟着队列一起走：清空之后再投的是另一套，不许留上一次那个 PR 链接冒充这次的。
  state.batchResult = null;
  state.lastBatch = null;
  // 仓库导入的票据/候选/状态行一并复位，并让仍在飞的轮询因 gen 代际失效而静默丢弃。
  resetRepoImportState({ clearUrl: true });
  termSnapshot = [];
  applyView(null);
  $("#file").value = "";
  $("#term").hidden = true;
  $("#check").hidden = true;
  $("#meta-src").textContent = "手动填写";
  for (const key of PREFILL_KEYS) {
    const el = fieldEls[key];
    if (el.dataset.auto === "1") {
      el.value = "";
      delete el.dataset.auto;
      el.closest(".field").classList.remove("is-pre");
    }
  }
  renderQueue();
  refreshGate();
}

/**
 * 这个包不合格：不建卡（它连模块都不是，不该占队列里的一格），只把原因说清楚。
 * 队列里还有别的枚时，那几行前面带上文件名 —— 否则「这句说的是哪个包」就没人知道了。
 */
function rejectCard(card, lines) {
  const wasActive = card === activeCard();
  const named = state.cards.length > 1 ? [[null, `${card.file.name} ——`], ...lines] : lines;
  state.skippedFiles.push(card.file.name);
  dropCard(card);
  if (wasActive || !state.cards.length) {
    termSnapshot = named;
    termLines(named);
  }
  renderQueue();
}

/* ------------------------------------------------ 01-b 多选的排队与解析的租约
   一次选 N 个包：先各建一张卡（队列立刻看得见有几枚），再一张一张解析。
   解析期间视图的租约归正在解析的那一枚 —— applyProp() 全站只有一份，它写的是表单，
   一边解析后台那枚一边让用户编辑另一枚，两份数据会抢同一批输入框。
   用户在这期间点了别的卡，就记进 state.pendingSwitch，等这一次解析交出租约再兑现。 */
let parseChain = Promise.resolve();

/**
 * 队列与换包共用这一条串行链。**每一个链接都必须自带 catch**：
 * `p = p.then(f)` 一旦有一次 reject（包里读不出 module.prop、`POST /check` 那一次网络抖动），
 * 这条链就永久是 rejected，之后每一次 `.then()` 都被跳过 —— 用户看到的是「拖进去没反应」，
 * 而刷新页面之前没有任何出路。这一格不是假想：链式写法本身让失败变成静默。
 */
function scheduleIntake(files) {
  if (!files || !files.length) return;
  // 互斥（计划 §7.4 首版）：队列里已有仓库卡片、或仓库导入正在解析时，不允许本地 ZIP 入队。
  if (blockLocalIntakeForRemote()) {
    $("#file").value = "";
    return;
  }
  state.intakeError = "";
  parseChain = parseChain.then(() => intakeBatch(files)).catch(intakeFailed);
}

function intakeFailed(e) {
  state.intakeError = String((e && (e.message || e)) || '处理失败，原因未知').slice(0, 180);
  refreshGate();
}

async function intakeBatch(files) {
  // 选了包就说明这个人多半要提交了 —— 这是加载人机校验最早又不浪费的时刻。
  ensureTurnstile();
  const prev = activeCard(); // 选这批包之前用户正在看的那一枚（没有就是空队列）
  const fresh = files.map((file) => {
    const card = makeCard(file);
    state.cards.push(card);
    return card;
  });
  // 核实早就通过了（先填 UID 再选包的人）：这次上传那份随机段该在这儿补上。
  if (state.uidStatus === "verified") ensureNonce();
  renderQueue();
  let pickedDuring = ""; // 用户在解析中途点过的那一枚 —— 批处理完了要还给他
  for (const card of fresh) {
    // 解析期间队列可能已被清空或这一枚被移除：不在列表里的旧卡不再抢视图/查重。
    if (!state.cards.includes(card)) continue;
    selectCardNow(card.key); // 解析要动视图与表单，所以一张一张来（租约见 selectCard）
    state.parsing = true;
    try {
      await intake(card.file);
    } finally {
      state.parsing = false;
    }
    renderQueue();
    if (state.pendingSwitch) {
      pickedDuring = state.pendingSwitch;
      state.pendingSwitch = "";
      if (state.cards.some((c) => c.key === pickedDuring)) selectCardNow(pickedDuring);
    }
  }
  // 一批解析完，视图回到用户本来在看的那一枚；中途他点过别的就回到点过的那一枚，
  // 原来队列是空的就回到这批的第一枚 —— 别把用户扔到最后一枚那儿去。
  const firstSurvivor = fresh.find((c) => state.cards.includes(c)) || null;
  const back =
    state.cards.find((c) => c.key === pickedDuring) ||
    (prev && state.cards.includes(prev) ? prev : firstSurvivor);
  if (!back) return; // 整批在解析期间被清空：不再查重，也不把旧卡画回来
  if (activeCard() !== back) selectCardNow(back.key);
  renderQueue();
  // 早期重复拦截就排在这一句：一批包一次问完，命中「已被上传过」的那一枚当场摘出去，
  // 不让它跟着走完填表、抄签名、提交这三步（那三步的代价由上传者付：一次签名修改 + 一次限流格）。
  await runBatchCheck(fresh.filter((c) => state.cards.includes(c)));
}

async function intake(file) {
  if (!file) return;
  const card = activeCard(); // 解析前 intakeBatch 已经把视图的租约交给这一枚
  if (!card) return;
  const out = [];
  state.file = file;
  state.zip = null;
  state.checkStatus = null;
  // 派生值在来源换掉的那一刻就得死：这里如果等到下面解析完才归零，读 B 的整段期间
  // 屏幕上挂的还是 A 的签名、门禁写着「已生成」，此时点提交就是 zip:B + sha256:A。
  // 同步清完立刻重画，B 的哈希到货前界面上说的是「还没选包」这句实话。
  state.zipSha = "";
  card.zip = null;
  card.zipSha = "";
  card.checkStatus = null;
  card.checkKey = "";
  card.checkWhy = "";
  renderProof();
  refreshGate();

  const limit = state.limits.maxBytes; // 单枚上限，来自静态 data/limits.json（读不到就是 null）
  out.push([null, `正在读取 ${file.name}（${fmtBytes(file.size)}）`]);

  if (!/\.zip$/i.test(file.name)) {
    rejectCard(card, [
      out[0],
      ["miss", "这不是 ZIP 文件。模块管理器只接受 ZIP，请确认文件是否下载完整。"],
    ]);
    return;
  }
  // 「拿到了才拦」：上限没拿到时这里不拦，交给服务端（它会回 zip_too_large）。
  // 拿一个猜出来的数字当闸，就是这条站里被钉子盯过的那种假动作。
  if (limit !== null && file.size > limit) {
    rejectCard(card, [
      out[0],
      ["miss", `超过单个上限：${fmtBytes(file.size)}，最多 ${fmtBytes(limit)}`],
      ["warn", "超过上限的文件会被直接退回。正常模块很少达到这个体积，请检查是否混入了无关文件。"],
    ]);
    return;
  }

  let arrayBuffer;
  try {
    arrayBuffer = await file.arrayBuffer();
  } catch {
    rejectCard(card, [
      out[0],
      ["miss", "无法读取该文件，它可能已被移动或删除。请重新选择。"],
    ]);
    return;
  }

  // 解析回来的这一刻可能已经晚了：视图的租约中途没了（这一枚被移除、或整批被清空）。
  // 比的是**这一次开始时选中的那个 file 对象**（intake 顶部刚把它记进 state.file），
  // 不是名字也不是大小：中途换过包、清过、或重开过上传，就把这一次整条丢掉。
  // 不丢的话 state.zip 会指回旧包而 state.file 已是新包，旧包的摘要随后还能通过下面那道对象
  // 标识守卫贴到新包上 —— 屏幕上那一串就成了「新包的签名、旧包的字节」。
  if (state.file !== file) return;

  // zip 解析与 module.prop 解析只在真的选了包之后才用得上：按需加载这两个模块，
  // 首屏（上传 / 浏览 / 详情）就不必下载与解析它们。加载失败照实说，不假装这不是 zip。
  let zipmod;
  let propmod;
  try {
    [zipmod, propmod] = await Promise.all([loadZipread(), loadModuleprop()]);
  } catch {
    // 加载失败也可能发生在清空/换包/删卡之后：旧租约已失效就别把错误写回新画面。
    if (state.file !== file || !state.cards.includes(card)) return;
    rejectCard(card, [out[0], ["miss", "解析组件加载失败，请刷新页面后重试。"]]);
    return;
  }
  // 等模块加载也是一段时间：再验一次租约，别把旧包的结果贴到新包上。
  if (state.file !== file) return;
  let entries;
  try {
    entries = zipmod.listEntries(arrayBuffer);
  } catch (err) {
    rejectCard(card, [out[0], ["miss", err.message]]);
    return;
  }
  const inspect = zipmod.inspectEntries(entries);
  out.push([null, `包内共 ${entries.length} 个文件`]);

  if (!inspect.ok) {
    const lines = [out[0], ["miss", "根目录缺少 module.prop，此类包会被直接退回"]];
    if (inspect.nestedPaths.length) {
      lines.push(["warn", `仅在子文件夹中找到：${inspect.nestedPaths.slice(0, 3).join("、")}`]);
      lines.push(["warn", "请重新打包：进入该子文件夹，选中其中的文件后压缩，请勿连同外层文件夹一起压缩。"]);
    } else {
      lines.push(["warn", "包内没有 module.prop，这通常不是模块包。"]);
    }
    rejectCard(card, lines);
    return;
  }

  // 视图与这一枚指向同一个解析结果对象：签名的来源因此只有一份，不会漂成两份。
  state.zip = { arrayBuffer, entries, inspect, prop: null };
  card.zip = state.zip;

  // 整包 sha256 是签名的第二个来源，每次换包都在这儿重算 —— 上一包的哈希对新包毫无意义。
  // 异步：几百毫秒内签名行按「还没算出来」显示（门禁说当时的实话），算完自己出现。
  // 算失败就留空：那一串根本不会显示，于是没人会抄一串对不上任何包的签名去填签名。
  const zipForThisFile = card.zip;
  state.zipSha = "";
  card.zipSha = "";
  sha256HexBytes(arrayBuffer).then(
    (hex) => {
      // 认对象不认值：这一枚已经换过包（或已清掉）就别把上一个文件的哈希贴到当前这个包上。
      if (card.zip !== zipForThisFile) return;
      card.zipSha = hex;
      // 视图的租约还在这一枚上才动视图那一格；切走了就只落卡 —— 切回来时读到的是卡上这份真值，
      // 而不是中途属于别人那枚的哈希。
      if (state.zip === zipForThisFile) state.zipSha = hex;
      renderProof();
      refreshGate();
      renderQueue();
    },
    () => {
      if (card.zip !== zipForThisFile) return;
      card.zipSha = "";
      if (state.zip === zipForThisFile) state.zipSha = "";
      renderProof();
      refreshGate();
      renderQueue();
    }
  );

  out.push(["found", "根目录的 module.prop 有效"]);

  if (!zipmod.canInflateRaw()) {
    out.push(["warn", "当前浏览器不支持解压，请手动填写信息；表单仍可正常使用。"]);
    paintTerm(card, out);
    refreshGate();
    invalidateCheck(card);
    // 查重交给这一批末尾的 runBatchCheck（一批一次问完，一枚一次问是 N 次请求）。
    return;
  }

  try {
    const bytes = await zipmod.readEntry(arrayBuffer, inspect.rootEntry);
    // 第二个 await，就得再认一次身份：上面那次比较通过之后到这里又是另一段时间，中途换过包的话
    // state.zip 已经是新包的对象，而 prop 还是旧包解出来的 —— applyProp 会把旧包的 id 盖进表单
    // （预填过的字段带 data-auto，本来就该被下一次预填覆盖），于是函数末尾那次 renderProof 会把
    // 「旧包的 id + 新包的整包哈希」这一串真算出来、画上屏幕、装进载荷。id 是签名的三个来源之一，
    // 来源换掉的那一刻这一串就得死，不能等下一回重画。
    if (state.file !== file) return;
    const prop = propmod.parseModuleProp(zipmod.decodeEntryText(inspect.rootEntry, bytes));
    state.zip.prop = prop;
    const { filled, kept, updateRepo } = applyParsedCard(card, prop);
    out.push([
      "found",
      `已从包内读取 ${Object.keys(prop).length} 个字段，填入 ${filled} 项` +
        (kept ? `，保留你手动填写的 ${kept} 项` : ""),
    ]);
    for (const key of ["id", "name", "version", "versionCode"]) {
      if (prop[key]) out.push([null, `${key} = ${prop[key]}`]);
    }
    if (updateRepo) out.push([null, `已从更新地址推断源码仓库：${updateRepo}`]);
    $("#meta-src").textContent = "已自动填入";
  } catch (err) {
    out.push(["warn", (err && err.message) || "无法解析 module.prop，请手动填写信息"]);
  }

  paintTerm(card, out);
  refreshGate();
  // 包内 id 与用户原来填的那个 id 不一定是同一对：这一枚的查重结论当场作废。
  // 作废之后**不**在这里补一次单枚查询 —— 一批 N 枚由 runBatchCheck 一次问完（§17.6 的 POST /check），
  // 那条路走不通时它自己会退回逐枚 GET。在这儿顺手查一次就是两套判据各打各的请求。
  invalidateCheck(card);
  renderProof(); // module.prop 把 id 预填进来的这一下不触发 input 事件，签名得自己重算一次
  renderQueue();
}

function applyProp(prop) {
  let filled = 0;
  let kept = 0;
  for (const key of PREFILL_KEYS) {
    const el = fieldEls[key];
    const value = prop[key];
    if (!value || !el) continue;
    const wasAuto = el.dataset.auto === "1";
    // 索引键（id / versionCode）不受「用户已经填过」保护：这两格现在是只读的，
    // 值一旦与包不一致，服务端逐字比对必然退回 —— 让旧值留在屏幕上等于留一次必然失败的提交。
    // 其余四项（名称 / 版本名 / 作者 / 描述）仍然尊重用户已写下的字。
    const forced = IDENTITY_KEYS.includes(key);
    if (!forced && el.value.trim() && !wasAuto) {
      kept++;
      continue;
    }
    el.value = value;
    el.dataset.auto = "1";
    el.closest(".field").classList.add("is-pre");
    filled++;
  }
  return { filled, kept };
}

/**
 * 把一份「module.prop 形状」的解析结果写进当前活动卡的表单，并跑完同一条继承/提示链路。
 * 本地 ZIP 解析（intake）与仓库导入（GitHub Actions 解好后经 status.json 的 module 字段带回，
 * 计划 §7.4）共用这一段，保证两条来源的预填、只读锁、仓库推断、索引继承与字段提示行为一致，
 * 也避免以后改继承规则时只改了其中一条路。
 *
 * 调用前约定：调用方已把视图切到这张卡（selectCardNow）；本地路径还需先挂好 state.zip.prop，
 * 远程路径则 card.remote 已就绪（syncIdentityLock 靠它判断只读）。
 * 返回 { filled, kept, updateRepo }，供调用方写解析日志。
 */
function applyParsedCard(card, prop) {
  const { filled, kept } = applyProp(prop);
  commitView(); // 预填的结果写进了视图，而这一刻视图就是这一枚的：立刻归它，别等下一次切换
  // 包里读出了 module.prop：id / versionCode 从这一刻起就是只读的（与包内逐字一致）。
  syncIdentityLock(card);
  // 换包了：上一枚包按更新地址推出来的仓库先撤掉（用户改过的不动），
  // 再让索引登记值、新包的更新地址依次往空格里补
  resetUpdateRepo(card, prop.updateJson);
  // module.prop 给出了 id：顺手把索引里登记过的来源 / 源码仓库 / 作者主页补进还空着的那几格
  inheritOrigin(card);
  const updateRepo = inheritRepoFromUpdate(card, prop.updateJson);
  paintRepoHint(card);
  paintAuthorHint(card);
  return { filled, kept, updateRepo };
}

/** 已加载的公开索引里那个模块（索引还没到 / 没有这一枚就是 null）。 */
function indexModuleFor(id) {
  if (!state.index || !id) return null;
  return state.index.modules.find((m) => m.id === id) || null;
}

/**
 * 来源 / 源码仓库 / 作者主页的继承（契约 §4 第 3 条、§6 第 2 条）。
 *
 * 模块 ID 一确定，就从已加载的索引里找同一枚模块，把它登记过的 source / repoUrl /
 * authorCoolapkUrl / authorGithubUrl 填进**空着**的那一格 —— 用户已经写下的一个字都不动。
 * 这不是偷偷改表单：这几样本来就是作者（或上传者）自己在索引里登记过的那一份，
 * 每投一次新版都让他重抄一遍，只会抄出个新错。
 *
 * 返回值 = 有没有往里写过东西（调用方据此决定要不要重算签名/门禁）。
 */
function inheritOrigin(card) {
  if (!card) return false;
  const active = card === activeCard();
  const values = active ? cardValues(card) : card.values;
  const m = indexModuleFor(values.id);
  if (!m) return false;
  let changed = false;
  for (const key of ["source", "repoUrl", "authorCoolapkUrl", "authorGithubUrl"]) {
    // 作者主页两格只沿用**归一之后**的值：索引里那一串是外部数据，历史条目可能是脏的，
    // 原样塞进输入框等于让用户替别人擦一个他从来没写过的红字。归一不出来就当没有这一格 ——
    // 留空的行为与「索引里没登记」完全一样（服务端那边也确实是沿用旧值）。
    // 索引里没登记源码仓库时，再退一步看它登记的更新检查地址：地址指向 GitHub 仓库就推得出来。
    const rawFromIndex =
      key === "repoUrl" && !m.repoUrl ? repoUrlFromUpdateJson(m.updateJson) : m[key];
    const fromIndex = INHERIT_NORMALIZED[key] ? INHERIT_NORMALIZED[key](rawFromIndex) : rawFromIndex;
    if (!fromIndex || values[key]) continue;
    card.values[key] = fromIndex;
    // 与 module.prop 预填同一档：带 data-auto 的格子，下一次预填可以覆盖；用户一动就不再算预填
    card.auto[key] = true;
    // 这一格是从索引登记的更新地址推出来的：记一笔，等当前包的 updateJson 到了可以按更新的那份改
    if (key === "repoUrl" && !m.repoUrl) card.repoFromUpdate = fromIndex;
    if (active) {
      const el = fieldEls[key];
      if (el) {
        el.value = fromIndex;
        el.dataset.auto = "1";
        el.closest(".field").classList.add("is-pre");
      }
    }
    changed = true;
  }
  return changed;
}

/**
 * 更新地址推断源码仓库的共用判据：先看当前包里的 module.prop（刚上传的那一枚），
 * 包里没带能认出 GitHub 仓库的 updateJson 时，再退回索引登记的那一个。
 */
function updateRepoForCard(card, m) {
  const prop = card && card.zip && card.zip.prop ? card.zip.prop : null;
  return repoUrlFromUpdateJson(prop && prop.updateJson) || repoUrlFromUpdateJson(m && m.updateJson) || "";
}

/**
 * 包换了以后撤掉「上一枚包按更新地址推出来」的那格仓库：
 * 只有这格还是我们自动填的那个值（用户没改过）才动；用户自己写的或索引给的都不碰。
 * 撤掉之后交给 inheritOrigin / inheritRepoFromUpdate 按新包重新决定。
 */
function resetUpdateRepo(card, rawUpdateJson) {
  if (!card) return false;
  const active = card === activeCard();
  const values = active ? cardValues(card) : card.values;
  const prior = card.repoFromUpdate || "";
  const next = repoUrlFromUpdateJson(rawUpdateJson);
  const m = indexModuleFor(values.id);
  const indexRepo = m ? normalizeRepoUrl(m.repoUrl) : "";
  const plan = planResetUpdateRepo({
    prior,
    autoRepoUrl: Boolean(card.auto && card.auto.repoUrl),
    valuesRepoUrl: values.repoUrl,
    next,
    indexRepo,
  });
  // none / keep：自动值仍成立，一格都不动；clear-mark：用户改过或不是自动值，只撤来源标记
  if (plan === "none" || plan === "keep") return false;
  if (plan === "clear-mark") {
    // 与手改路径（repoUrl input 监听）共用 clearRepoAutoMark，repoFromUpdate 与 auto.repoUrl 一起清
    clearRepoAutoMark(card);
    return false;
  }
  // reset：自动值已失效，连格内值一起撤掉，交给 inheritOrigin / inheritRepoFromUpdate 重新决定
  card.repoFromUpdate = "";
  delete card.auto.repoUrl;
  delete card.values.repoUrl;
  if (active) {
    const el = fieldEls.repoUrl;
    if (el) {
      el.value = "";
      delete el.dataset.auto;
      el.closest(".field").classList.remove("is-pre");
    }
  }
  return true;
}

/**
 * 源码仓库的「更新地址」预填：module.prop 里 updateJson 指向 GitHub 仓库时
 * （raw.githubusercontent.com/<owner>/<repo>/main/update.json 之类的地址能直接看出 owner/repo），
 * 把仓库根地址填进空着的源码仓库格。
 * 只填空格：索引登记过的仓库（inheritOrigin 先跑）与用户自己写下的字都不动。
 * 返回值 = 这一格最终是否停在「由更新地址推出来」的那个值上（调用方据此写解析日志）。
 */
function inheritRepoFromUpdate(card, rawUpdateJson) {
  if (!card) return "";
  const active = card === activeCard();
  const values = active ? cardValues(card) : card.values;
  const m = indexModuleFor(values.id);
  const hasIndexRepo = Boolean(m && normalizeRepoUrl(m.repoUrl));
  const derived = repoUrlFromUpdateJson(rawUpdateJson);
  const prior = card.repoFromUpdate || "";
  const plan = planInheritRepoFromUpdate({
    hasIndexRepo,
    derived,
    prior,
    valuesRepoUrl: values.repoUrl,
  });
  if (plan === "keep") return "";
  card.repoFromUpdate = derived;
  if (values.repoUrl === derived) return derived;
  card.values.repoUrl = derived;
  card.auto.repoUrl = true;
  if (active) {
    const el = fieldEls.repoUrl;
    if (el) {
      el.value = derived;
      el.dataset.auto = "1";
      el.closest(".field").classList.add("is-pre");
    }
  }
  return derived;
}

/**
 * 「该模块已绑定源码仓库，留空将沿用」—— 只在这一枚真有仓库时出现。
 * 说的是这一格的行为（清空不等于这次没有仓库），所以填上之后也不消失。
 */
function paintRepoHint(card) {
  // 注意：这里是 03 面板「源码仓库」字段下方的帮助行 #repo-field-hint；
  // 上传页顶部仓库导入块的引导段占用了 #repo-hint（计划 §7.1 保留 id），两者不能混用。
  const hint = $("#repo-field-hint");
  if (!hint) return;
  if (card && card !== activeCard()) return;
  // 仓库导入卡片：仓库地址来自用户填写的 GitHub 仓库（Actions 从该仓库 Release 取包），
  // 不是更新地址推断值，单独给一句来源说明，避免被下面的「自动填入」文案误导。
  if (card && card.remote) {
    hint.hidden = false;
    hint.textContent = "已从你选择的 GitHub 仓库自动填入；如与实际来源不符可直接修改，修改后不会被自动推断覆盖。";
    return;
  }
  const values = card ? cardValues(card) : emptyValues();
  const m = card ? indexModuleFor(values.id) : null;
  const bound = Boolean(m && m.repoUrl);
  if (bound) {
    hint.hidden = false;
    hint.textContent = "该模块已登记源码仓库，留空将沿用原值";
    return;
  }
  // 索引没登记仓库：更新地址（包里的 module.prop / 索引里的 updateJson）指向 GitHub 仓库时，
  // 这一格已经被自动填上；把它的来由说清楚，用户才知道不是凭空冒出来的。
  const derived = updateRepoForCard(card, m);
  const shown = Boolean(derived) && values.repoUrl === derived;
  hint.hidden = !shown;
  hint.textContent = shown ? "已根据模块的更新地址自动填入源码仓库，请核对；如不正确可直接修改" : "";
}

/**
 * 「该模块已登记作者主页，留空将沿用」—— 只在索引里那一枚真有作者主页时出现。
 * 与仓库那句同一个道理：说的是这一格的行为（留空不等于这次要清掉），所以填上之后也不消失。
 * 两格合成一句：它们说的是同一件事「作者的链接已经有登记」，逐格各来一句只会把面板撑长。
 */
function paintAuthorHint(card) {
  const hint = $("#author-hint");
  if (!hint) return;
  if (card && card !== activeCard()) return;
  const m = card ? indexModuleFor(cardValues(card).id) : null;
  // 判据与 inheritOrigin 同一份归一函数：提示说「留空将沿用」，就得真有东西可沿用 ——
  // 索引里那串归一不出来时，留空其实什么也不会发生，这时候再说这句就是假话。
  const bound = Boolean(
    m && (normalizeCoolapkUserUrl(m.authorCoolapkUrl) || normalizeGithubUserUrl(m.authorGithubUrl))
  );
  hint.hidden = !bound;
  hint.textContent = bound ? "该模块已登记作者主页，留空将沿用原值" : "";
}

function bindFile() {
  const drop = $("#drop");
  const input = $("#file");
  // 点上传区先认人：未验证身份时先弹验证层，不让浏览器的文件选择框抢走这一步。
  // 捕获阶段拦，label 的默认激活（打开选择框）才不会先发生。
  const gateFilePick = (e) => {
    if (state.auth !== "in") {
      e.preventDefault();
      e.stopPropagation();
      openAuthPrompt();
      return;
    }
    // 仓库导入卡必须单独提交：已有远程卡（或远程解析进行中）时连文件选择器都不打开。
    if (blockLocalIntakeForRemote()) {
      e.preventDefault();
      e.stopPropagation();
    }
  };
  drop.addEventListener("click", gateFilePick, true);
  input.addEventListener("click", gateFilePick, true);
  // 触屏上没有拖放这回事：文案照实说，别让人在手机上找一个做不到的手势。
  const dropT = drop.querySelector(".drop__t");
  if (dropT && window.matchMedia("(hover: none)").matches) dropT.textContent = "点击选择 ZIP 文件";
  // 多选：change 给的是整个 FileList。这里当场把 input 的值清掉 —— 不清的话同一个包
  // 第二次选不中（files 没变化就不触发 change），而拖拽那条路本来就没有值可清。
  input.addEventListener("change", () => {
    const files = Array.from(input.files || []);
    input.value = "";
    scheduleIntake(files);
  });
  paintLimit();

  ["dragenter", "dragover"].forEach((type) =>
    drop.addEventListener(type, (e) => {
      e.preventDefault();
      drop.classList.add("is-over");
    })
  );
  ["dragleave", "drop"].forEach((type) =>
    drop.addEventListener(type, (e) => {
      e.preventDefault();
      drop.classList.remove("is-over");
    })
  );
  drop.addEventListener("drop", (e) => {
    // 拖拽选包与点击选包走同一道门禁（gateFilePick）：没核实身份就先把人送去身份提示，
    // 否则拖一下就能绕过点击那条路的拦截，解析完再在闸门前被挡下。
    if (state.auth !== "in") {
      openAuthPrompt();
      return;
    }
    // 与点击选择同一道互斥：远程卡存在时拖入本地包直接拦截并提示。
    if (blockLocalIntakeForRemote()) return;
    // 拖到 input 本体上时浏览器会自己填 files 并触发 change，这里再调一次就是重复解析。
    if (e.target === input) return;
    const files = e.dataTransfer && e.dataTransfer.files ? Array.from(e.dataTransfer.files) : [];
    if (files.length) scheduleIntake(files);
  });
  // 没落在拖放区上的文件不能让整个页面被浏览器接管
  window.addEventListener("dragover", (e) => e.preventDefault());
  window.addEventListener("drop", (e) => e.preventDefault());
}

/* ----------------------------------------------------- 01-c 队列条（读与操作） */

/**
 * 这一枚现在的那一句状态。
 * 读数与「这一套里有几枚」用的是同一份判据（checkOf / submitTargets）—— 界面上说了 N 枚，
 * manifest 里就得是 N 条、签名得是这 N 条算出来的那一串。
 */
function statusOf(card) {
  if (state.uploading && card.remote) return { tone: "idle", text: "仓库导入中" };
  if (state.uploading && submitTargets().includes(card)) return { tone: "idle", text: "本次将上传" };
  if (card.ack) return { tone: "ok", text: "已接收" };
  const status = checkOf(card);
  if (status === "recorded") return { tone: "muted", text: "已被上传 · 已移除" };
  // 版本更新与首投走同一套机器判据，过了就自动进索引 —— 所以它是「可上传」，不是「等审核」。
  // 但归属发不了的那一枚（update_eligible === false）不能跟着变绿：那一枚整单会被 403 拒掉，
  // 标成 ok 就是在教用户白抄一次签名。
  if (status === "version_update") {
    // 这一句同时是 SHORT_STATUS 的键：写错一个字，chip 会静默回落到整句 —— 两处必须逐字一致。
    if (ownershipOf(card) === "other") return { tone: "warn", text: "更新 · 非首发账号" };
    return { tone: "ok", text: "更新 · 可上传" };
  }
  if (status === "new") return { tone: "ok", text: "未收录 · 可上传" };
  if (status === "unknown") return { tone: "warn", text: "待确认" };
  if (card.checkRun) return { tone: "idle", text: "正在查询" };
  if (card.checkWhy) return { tone: "warn", text: "查询失败" };
  return { tone: "muted", text: "尚未查询" };
}

/**
 * 这一枚离「能进这一套」还差什么：它自己的必填元数据 + 它的包体哈希 + 它有没有超单枚上限。
 * 整套一次提交 ⇒ 任何一枚没齐，整套就发不出去（服务端也是全有全无，§15 第 3 条）。
 * 这里点名到枚，是因为「还差一步」不说差在哪一枚就等于没说。
 */
function cardGaps(card) {
  const v = cardValues(card);
  const gaps = [];
  for (const key of CARD_REQUIRED_KEYS) if (!v[key]) gaps.push(FIELD_NAMES[key]);
  if (v.versionCode && !VERSION_CODE_RE.test(v.versionCode)) gaps.push("版本代号必须为非负整数（无前导零，最多 12 位）");
  // 「来源」与「源码仓库」至少一项（契约 §1）。两者都空才报一次，别写成两行「来源没填」「仓库没填」——
  // 二选一的规则里，单格为空本身不是错。
  if (!v.source && !v.repoUrl) gaps.push("来源或源码仓库");
  if (v.source && !normalizeCoolapkUrl(v.source)) gaps.push("来源必须是酷安链接");
  if (v.repoUrl && !normalizeRepoUrl(v.repoUrl)) gaps.push("源码地址格式不正确");
  // 作者主页两格都选填（契约 §6 第 1 条）：空着合法，填了就必须是个人主页的形状。
  // 与来源/仓库同一档 —— 形状不对在闸门清单里点名到枚，别等到服务端 400 才发现。
  if (v.authorCoolapkUrl && !normalizeCoolapkUserUrl(v.authorCoolapkUrl)) gaps.push("酷安主页必须是个人主页");
  if (v.authorGithubUrl && !normalizeGithubUserUrl(v.authorGithubUrl)) gaps.push("GitHub 主页必须是个人主页");
  // 版本更新这一档的版本号必须**大于**已收录那一版：后端按同一套判据拦，前端先拦一道，
  // 理由是签名一次性 —— 抄完再被拒，那一串就白烧了。等号也算不行（同版重发没有意义）。
  const base = card.fromMine ? Number(card.fromMine.versionCode) || 0 : 0;
  if (base && VERSION_CODE_RE.test(v.versionCode) && Number(v.versionCode) <= base) {
    gaps.push(`版本代号必须大于线上版本（${base}）`);
  }
  // 包体这一格分三种说法：没选包（预填卡就是这样）、选了但没解析成、解析成了但哈希还没算完。
  // 混成一句「包体没解析成功」会让从「我的模块」来的卡看起来像坏包，而它只是还没选包。
  if (!card.zipSha) {
    if (!card.file && !card.zip) gaps.push("尚未选择安装包");
    else gaps.push(card.zip ? "校验值计算中" : "安装包尚未解析");
  }
  const limit = state.limits.maxBytes;
  if (limit !== null && card.file && card.file.size > limit) gaps.push(`超过单包上限（${fmtBytes(card.file.size)}）`);
  return gaps;
}

const FIELD_NAMES = {
  id: "模块 ID",
  name: "模块名称",
  version: "版本名",
  versionCode: "版本代号",
  source: "来源",
  repoUrl: "源码仓库",
};

/** 图标墙上那一枚 zip 的图形：24×24 的压缩包轮廓，全部由内联 SVG 画（不引图标库）。 */
function zipIconSvg() {
  const NS = "http://www.w3.org/2000/svg";
  const svg = document.createElementNS(NS, "svg");
  svg.setAttribute("viewBox", "0 0 24 24");
  svg.setAttribute("fill", "none");
  svg.setAttribute("stroke", "currentColor");
  svg.setAttribute("stroke-width", "1.5");
  svg.setAttribute("aria-hidden", "true");
  const shapes = [
    ["rect", { x: "3.5", y: "2.5", width: "17", height: "19", rx: "2.5" }],
    ["path", { d: "M10.5 2.5v19" }],
    ["path", { d: "M13 7h3M13 11h3M13 15h3" }],
  ];
  for (const [tag, attrs] of shapes) {
    const el = document.createElementNS(NS, tag);
    for (const [k, val] of Object.entries(attrs)) el.setAttribute(k, val);
    svg.append(el);
  }
  return svg;
}

/** 状态角标：外观复用 .chip，tone 与旧队列行那套映射一致（ok / warn / bad / idle）。 */
function chipToneClass(tone) {
  return tone === "ok" ? "chip--ok" : tone === "warn" ? "chip--warn" : tone === "bad" ? "chip--bad" : tone === "idle" ? "chip--idle" : "";
}

/**
 * 墙上的状态字：一格只有 148px 宽，整句「没收录 · 可上传」放不下 —— 这里只留最短的那个词，
 * 整句仍然挂在 title 上（悬停可看、读屏也能读到）。判据还是 statusOf 那一份，不另立一套。
 */
const SHORT_STATUS = {
  "本次将上传": "将上传",
  "已接收": "已接收",
  "已被上传 · 已移除": "已移除",
  "更新 · 非首发账号": "非首发",
  "更新 · 可上传": "可更新",
  "未收录 · 可上传": "可上传",
  "正在查询": "查询中",
  "查询失败": "查询失败",
  "尚未查询": "未查询",
};

function shortStatus(text) {
  return SHORT_STATUS[text] || text;
}

/**
 * 图标墙里的一枚：一格 zip。
 * 它替掉了原来那一行文本（id / 名称 / code / 状态挤在一行里），所以每一格里只剩三样：
 * 图标、模块 ID（主标题）、版本与状态（次行）。点整块 = 把表单装成这一枚。
 */
function zipCard(card) {
  const v = cardValues(card);
  const box = node("div", "zipcard");
  box.dataset.key = card.key;
  if (card === activeCard()) box.classList.add("is-current");
  if (isRecorded(card)) box.classList.add("is-recorded");

  const pick = node("button", "zipcard__pick");
  pick.type = "button";
  pick.setAttribute("aria-label", `当前编辑：${v.id || "此模块"}`);
  const ico = node("span", "zipcard__ico");
  ico.append(zipIconSvg());
  pick.append(ico);
  pick.append(node("span", "zipcard__id", v.id || "（尚未读取模块 ID）"));
  // 仓库导入卡：在 ID 旁挂一枚「仓库」角标，并把来源仓库（owner/repo）写成一行，
  // 让用户在队列墙一眼分清这张卡的字节来自 GitHub Release 而不是本地 ZIP。
  if (card.remote) {
    const repoShort = String(card.remote.repoUrl || "").replace(/^https:\/\/github\.com\//, "");
    pick.append(node("span", "zipcard__repo-badge", "仓库"));
    pick.append(node("span", "zipcard__repo-name", repoShort || "GitHub 仓库"));
  }
  const meta = [v.version ? `v${String(v.version).replace(/^v/i, "")}` : "", v.versionCode ? `版本代号 ${v.versionCode}` : ""].filter(Boolean).join(" · ");
  pick.append(node("span", "zipcard__meta", meta || "—"));
  // 从「我的模块」来的那一枚要写出「它是从哪一版往上走」：只写新填的 code 101 而不说当前是 100，
  // 用户没法判断自己是不是跳错了版本 —— 这一行是那一格唯一的上下文。
  if (card.fromMine) {
    const was = [card.fromMine.version ? `v${card.fromMine.version}` : "", card.fromMine.versionCode ? `版本代号 ${card.fromMine.versionCode}` : ""]
      .filter(Boolean)
      .join(" / ");
    pick.append(node("span", "zipcard__was", `线上版本：${was || "（未读取）"}`));
  }
  // 状态标签排在格子里（跟在版本行下面）：墙角放不下「没收录 · 可上传」这么长的字，
  // 贴角会压住图标 —— 所以走正常流，短文案上台面，整句留给 title 与读屏。
  const st = statusOf(card);
  const stEl = node("span", `chip zipcard__st${chipToneClass(st.tone) ? " " + chipToneClass(st.tone) : ""}`, shortStatus(st.text));
  stEl.title = st.text;
  pick.append(stEl);
  pick.addEventListener("click", () => selectCard(card.key));
  box.append(pick);

  // 还差什么：只在「没齐、而且它本来该进这一套」时才说 —— 已收录的那一枚不在这里重复解释。
  const gaps = cardGaps(card);
  if (gaps.length && !isRecorded(card)) {
    box.append(node("span", "zipcard__why", `待补：${gaps.join("、")}`));
  }

  const rm = node("button", "zipcard__x", "×");
  rm.type = "button";
  rm.setAttribute("aria-label", "移除");
  rm.addEventListener("click", () => {
    commitView();
    dropCard(card);
  });
  box.append(rm);

  // 重选这个包：换掉这一枚的字节。它跟 × 一起藏在墙角（同一套 hover 显隐），
  // 但放在右边 —— 左边那枚是「移除」，误点代价是丢一枚；换包只是重解析，放远一点更稳。
  // 换包 = 换一整套：这一枚的整包哈希是集合签名的输入之一，旧串当场作废重算（见 swapRun）。
  // 仓库导入卡没有本地文件可「重选」：要换包请移除后重新从仓库获取（候选在获取时选择）。
  if (!card.remote) {
    const sw = node("button", "zipcard__swap", "↻");
    sw.type = "button";
    sw.title = "更换 ZIP 文件";
    sw.setAttribute("aria-label", "更换 ZIP 文件");
    sw.addEventListener("click", () => requestSwap(card));
    box.append(sw);
  }
  return box;
}

/**
 * 单独给一枚换包：借一个隐藏的 file input，换完只重解析那一枚。
 * 换包必须让签名那一串当场死掉 —— 那一枚的整包哈希是集合签名的输入之一，
 * 换一枚就是换一整套（§15），旧串对不上新字节，服务端会回 sha_mismatch / 签名对不上。
 */
let swapKey = "";
function requestSwap(card) {
  if (!card) return;
  commitView();
  swapKey = card.key;
  const input = $("#file-swap");
  if (!input) return;
  input.value = "";
  input.click();
}

function bindSwap() {
  const input = $("#file-swap");
  if (!input) return;
  input.addEventListener("change", () => {
    const file = input.files && input.files[0];
    const card = state.cards.find((c) => c.key === swapKey);
    swapKey = "";
    if (!file || !card || !state.cards.includes(card)) return;
    swapInto(card, file);
  });
}

/** 排在同一条解析链上：换包与选新包不能并发（applyProp 只有一份，它写的是表单）。 */
function swapInto(card, file) {
  // 同一个 catch 的理由：这条链一旦带着 rejection，之后选包与换包全部静默失效（见 scheduleIntake）。
  parseChain = parseChain.then(() => swapRun(card, file)).catch(intakeFailed);
}

async function swapRun(card, file) {
  // 先动卡上的那个 file 对象，再把视图的租约交给它：intake() 认的是 activeCard() 那一张卡，
  // 它归零的是这一枚自己的 zip / zipSha / 查重结论。名字一样但字节不同也照样重算 ——
  // 「整包哈希绑字节」这件事不允许因为文件名没变就被跳过。
  card.file = file;
  selectCardNow(card.key);
  state.parsing = true;
  try {
    await intake(file);
  } finally {
    state.parsing = false;
  }
  // 换包解析期间用户点过别的卡：和批量解析同一语义，交出租约后兑现那次点击，不让它遗留到下一批。
  const pending = state.pendingSwitch;
  state.pendingSwitch = "";
  if (pending && pending !== state.active && state.cards.some((c) => c.key === pending)) {
    selectCardNow(pending);
  }
  if (!state.cards.includes(card)) return; // 解析中被判不合格已经移除了，没什么可重查的
  renderQueue();
  await runBatchCheck([card]);
}

function renderQueue() {
  const bar = $("#queue");
  if (!bar) return;
  const wall = $("#zip-wall");
  const drop = $("#drop");
  if (!state.cards.length) {
    bar.hidden = true;
    if (wall) wall.textContent = "";
    $("#queue-count").textContent = "";
    $("#queue-note").textContent = "";
    // 空队列时上传框恢复成原来那个大方块：墙上没有卡了，就没必要给它让位。
    if (drop) drop.classList.remove("is-full");
    renderEditing();
    renderStage();
    return;
  }
  bar.hidden = false;
  // 有卡时上传框收窄成一条，把纵向空间全让给图标墙（CSS 的 .drop.is-full 那一档）。
  if (drop) drop.classList.add("is-full");
  if (wall) {
    wall.textContent = "";
    for (const card of state.cards) wall.append(zipCard(card));
  }
  paintQueueReadout();
  renderEditing();
  renderStage();
}

/**
 * 02 那一屏顶部的小字：表单现在装的是第几枚、共几枚。
 * 只有多于一枚时它才是信息 —— 单枚路径不加这种噪音（和队列条那一档 quiet 退化同一个理由）。
 * 它读的判据就是队列用的那一个（activeCard / state.cards），不是第二份状态。
 */
function renderEditing() {
  const box = $("#editing");
  if (!box) return;
  const cur = activeCard();
  const at = cur ? state.cards.indexOf(cur) : -1;
  if (!cur || state.cards.length < 2) {
    box.hidden = true;
    box.textContent = "";
    return;
  }
  const v = cardValues(cur);
  // 保留「有 file 用文件名，否则尚未选择安装包」的原表达式（预填卡/远程卡没有 file，不能裸取 .name）；
  // 仓库导入卡额外给一个可读的兜底名。
  const fileName = cur.file ? cur.file.name : "尚未选择安装包";
  const displayName = v.id || (cur.remote ? "仓库导入包" : fileName);
  box.hidden = false;
  box.textContent = "";
  box.append(
    node("span", null, `第 ${at + 1}/${state.cards.length} 个：${displayName}`),
    " "
  );
  const nav = node("span", "editing__nav");
  for (const [label, delta] of [["上一个", -1], ["下一个", 1]]) {
    const b = node("button", "btn btn--ghost btn--sm", label);
    b.type = "button";
    const target = state.cards[at + delta];
    b.disabled = !target; // 到头了就点不动（这不是闸，是没有下一枚）
    if (target) b.addEventListener("click", () => selectCard(target.key));
    nav.append(b);
  }
  box.append(nav);
}

/** 队列底栏那两颗：继续加包 / 清空整条队列。 */
function bindQueueBar() {
  const add = $("#queue-add");
  if (add) add.addEventListener("click", () => {
    // 互斥前置：已有仓库卡片时连文件选择器都不必打开（选了也会被 scheduleIntake 拦下）。
    if (blockLocalIntakeForRemote()) return;
    const input = $("#file");
    if (input) {
      input.value = "";
      input.click();
    }
  });
  const clear = $("#queue-clear");
  if (clear) clear.addEventListener("click", () => clearQueue());
}

/** 队列顶部那一句「这一套是几枚」；被摘出去的枚不进这里（说了 N 枚就得真发 N 个 file part）。 */
function paintQueueReadout() {
  const remote = remoteCard();
  const targets = submitTargets();
  const recorded = state.cards.filter((c) => isRecorded(c));
  const bar = $("#queue");
  const count = $("#queue-count");
  if (remote) {
    // 仓库导入首版单独提交：submitTargets 不含远程卡（file=null），这里必须显式给读数，
    // 否则队列头会误显示「没有待提交的模块」。
    count.textContent = "仓库导入 · 单独提交 1 个模块";
  } else {
    count.textContent = targets.length
      ? `本次上传 ${targets.length} 个模块 · 一次提交`
      : "本次上传没有待提交的模块";
  }
  if (recorded.length) count.textContent += ` · ${recorded.length} 个已有上传记录，已移除`;
  // 只有一枚、而且这一枚没被摘出去时，整条队列退化成一行：不写这套那两句边界话 ——
  // 那两句对只投一枚的人一个字都没多说。有摘出去的枚、或有被跳过的包时它才是信息。
  // 仓库卡即使只有一张也保留说明（单独提交/后台归档的语义需要讲清），不做 quiet 退化。
  const quiet = state.cards.length <= 1 && !recorded.length && !state.skippedFiles.length;
  bar.dataset.quiet = quiet ? "1" : "0";
  // 仓库卡即使只有一张也保留说明（单独提交/后台归档的语义需要讲清），强制非安静档。
  if (remote) bar.dataset.quiet = "0";
  const note = $("#queue-note");
  if (quiet && !remote) {
    note.textContent = "";
    return;
  }
  if (remote) {
    note.textContent =
      "仓库导入必须单独提交：不会与本地 ZIP 混批，也不使用本机签名。提交后由 GitHub Actions 从 Release 取包、校验并归档到 modules-repo，同时创建审核 PR；可在「上传记录 / 进度」中查看结果。";
    return;
  }
  const bits = [
    "一次上传提交整组文件：签名只需修改一次，承诺只需勾选一次，提交也只有一次。增删模块、修改 ID 或更换安装包都会改变签名，修改后需要重新填写。",
    "查重仅依据模块商店中的 ID，而 ID 不含酷安账号，因此只能判断「该 ID 已有上传记录」，无法确认上传者。仍在审核、尚未收录的模块也无法查到。",
  ];
  if (state.skippedFiles.length) {
    bits.unshift(
      `已跳过 ${state.skippedFiles.length} 个不合格的安装包：${state.skippedFiles.slice(0, 3).join("、")}${
        state.skippedFiles.length > 3 ? " 等" : ""
      }。原因见上方记录。`
    );
  }
  note.textContent = bits.join(" ");
  const ids = state.cards.map((c) => cardValues(c).id).filter(Boolean);
  const dupId = ids.find((id, i) => ids.indexOf(id) !== i);
  if (dupId) {
    note.append(
      node(
        "span",
        "queue__dup",
        ` 队列中有两个模块使用同一 ID ${dupId}：同一次上传内 ID 重复会导致整组被退回，而非只跳过一个。请移除其中一个，或改用其他 ID。`
      )
    );
  }
}

/* ============================================================ 仓库导入（计划 §7.4）
   上传页顶部「从 GitHub 仓库获取」块的界面状态机：
   idle → preparing(prepare) → 轮询 choose/ready/error
        → choose（渲染候选按钮，等用户点）→ resolving(choose + 轮询 ready/error)
        → ready（构造远程卡入队，复用 applyParsedCard 回填 / runBatchCheck 查重 /
          门禁 / 确认 / uploadRemoteBatch 提交）；error 只在 #repo-status 显示中文原因。
   提交段（submit → archiving → done/failed）在 uploadRemoteBatch 里。 */

function showRepoStatus(tone, text) {
  const el = $("#repo-status");
  if (!el) return;
  el.hidden = false;
  el.className = `repo-import__status is-${tone}`;
  el.textContent = text;
}

function hideRepoStatus() {
  const el = $("#repo-status");
  if (!el) return;
  el.hidden = true;
  el.textContent = "";
  el.className = "repo-import__status";
}

function setRepoImportBusy(busy) {
  const s = state.repoImport;
  s.busy = busy;
  const input = $("#repo-url");
  const fetchBtn = $("#repo-fetch");
  if (fetchBtn) {
    fetchBtn.disabled = busy;
    fetchBtn.textContent = busy ? "处理中…" : "从仓库获取";
  }
  if (input) input.disabled = busy;
}

/** 复位仓库导入块。clearUrl=true 同时清空输入框（清空队列/上传成功后）；
 *  移除单张远程卡时保留输入框里的仓库地址，方便改完重试。gen 代际让在飞的轮询失效。 */
function resetRepoImportState({ clearUrl = true } = {}) {
  const s = state.repoImport;
  s.gen += 1;
  s.busy = false;
  s.ticket = "";
  s.status = "";
  s.repoUrl = "";
  s.phase = "idle";
  s.candidates = [];
  s.chosen = null;
  s.error = "";
  const input = $("#repo-url");
  const fetchBtn = $("#repo-fetch");
  const cands = $("#repo-candidates");
  if (clearUrl && input) input.value = "";
  if (fetchBtn) {
    fetchBtn.disabled = false;
    fetchBtn.textContent = "从仓库获取";
  }
  if (input) input.disabled = false;
  if (cands) {
    cands.hidden = true;
    cands.textContent = "";
  }
  hideRepoStatus();
}

function renderRepoCandidates(list) {
  const box = $("#repo-candidates");
  if (!box) return;
  box.textContent = "";
  if (!list || !list.length) {
    box.hidden = true;
    return;
  }
  box.hidden = false;
  box.append(node("p", "repo-import__cands-title", `找到 ${list.length} 个候选安装包，请选择要导入的一个：`));
  for (const c of list) {
    const btn = node("button", "btn btn--ghost btn--sm repo-import__cand");
    btn.type = "button";
    const tag = c.tag || "未知版本";
    const size = c.size ? ` · ${fmtBytes(c.size)}` : "";
    const pre = c.prerelease ? " · 预发布" : "";
    btn.textContent = `${tag}${pre} · ${c.assetName || "模块 ZIP"}${size}`;
    btn.title = c.assetName || "";
    btn.addEventListener("click", () => onPickRepoCandidate(c));
    box.append(btn);
  }
}

function bindRepoImport() {
  const input = $("#repo-url");
  const fetchBtn = $("#repo-fetch");
  if (fetchBtn) fetchBtn.addEventListener("click", () => startRepoImport());
  if (input) {
    input.addEventListener("keydown", (e) => {
      if (e.key === "Enter") {
        e.preventDefault();
        startRepoImport();
      }
    });
  }
}

async function startRepoImport() {
  const s = state.repoImport;
  if (s.busy) return;
  // 互斥（计划 §7.4 首版最小规则）：远程卡必须单独提交；已有本地卡时先清空。
  if (remoteCard()) {
    showRepoStatus("error", "队列中已有一张仓库导入卡片：仓库导入必须单独提交，请先移除它或点队列的「清空列表」，再获取新的仓库。");
    return;
  }
  if (hasLocalCards()) {
    showRepoStatus("error", "队列里已有本地 ZIP 卡片：仓库导入必须单独提交，请先点队列的「清空列表」移除本地包，再从仓库获取。");
    return;
  }
  if (s.phase === "choose" && s.candidates.length) {
    showRepoStatus("error", "请先在下方选择一个候选安装包；如需更换仓库，请先清空队列。");
    return;
  }
  const input = $("#repo-url");
  const repoUrl = normalizeRepoInput(input ? input.value : "");
  if (!repoUrl) {
    showRepoStatus("error", "请填写合法的 GitHub 仓库地址，例如 https://github.com/owner/repo，或直接写 owner/repo 简写。");
    if (input) input.focus();
    return;
  }
  // 身份（计划 §4.1 / §9）：/repo-import/* 只认与 coolapkUid 一致的 90 天会话令牌；
  // 旧的「改酷安签名口令」路径不支持仓库导入（取包前无法先证明整包签名）。
  const uid = fieldValue("coolapkUid");
  if (state.auth !== "in" || !sessionFor(uid) || !state.session || !state.session.token) {
    showRepoStatus(
      "error",
      "仓库导入需要先完成「核实身份」，并使用与当前酷安 UID 一致的 90 天免签名会话令牌；旧的签名口令方式不支持仓库导入。请先在下方完成核实。"
    );
    if (typeof openAuthPrompt === "function") openAuthPrompt();
    const uidEl = fieldEls.coolapkUid;
    if (uidEl) uidEl.scrollIntoView?.({ block: "center", behavior: "smooth" });
    return;
  }

  const gen = s.gen;
  s.repoUrl = repoUrl;
  s.error = "";
  s.ticket = "";
  s.candidates = [];
  s.chosen = null;
  s.phase = "preparing";
  renderRepoCandidates([]);
  setRepoImportBusy(true);
  showRepoStatus("busy", "已提交后台解析，正在等待 GitHub Actions 读取 Release（通常需要几十秒）…");
  try {
    const prepared = await repoImportPrepare({
      repoUrl,
      session: state.session.token,
      coolapkUid: uid,
    });
    if (gen !== s.gen) return;
    s.ticket = prepared.ticket;
    s.phase = "waiting";
    await watchRepoResolve(gen, prepared.ticket, repoUrl);
  } catch (err) {
    if (gen !== s.gen) return;
    s.phase = "error";
    s.error = failReason(err);
    showRepoStatus("error", s.error);
  } finally {
    if (gen === s.gen) setRepoImportBusy(false);
  }
}

/** 第一段轮询：等到 choose / ready / error（queued/resolving 只更新状态行）。 */
async function watchRepoResolve(gen, ticket, repoUrl) {
  const s = state.repoImport;
  const status = await pollRepoImport(ticket, {
    until: (st) => ["choose", "ready", "error"].includes(st.state),
    timeoutMs: 120000,
    mirrorPrefix: state.mirror ? mirrorPrefix() : "",
    useMirror: Boolean(state.mirror),
    onState: (st) => {
      if (gen !== s.gen) return;
      s.status = st.state;
      if (st.state === "queued") showRepoStatus("busy", "已排队，等待 GitHub Actions 开始处理…");
      else if (st.state === "resolving") showRepoStatus("busy", "正在下载 Release 资产并解析 module.prop…");
    },
  });
  if (gen !== s.gen) return;
  if (!status) {
    s.phase = "error";
    showRepoStatus(
      "error",
      "等待后台解析状态超时（120 秒内未读到 status.json）。可能是 GitHub Actions 排队较久，或镜像暂时不可达；票据仍可能在后台处理，可稍后在右上角头像菜单的「上传记录」查询，或重新获取。"
    );
    return;
  }
  if (status.state === "error") {
    s.phase = "error";
    showRepoStatus("error", failReason(repoStatusToError(status)));
    return;
  }
  if (status.state === "choose") {
    s.phase = "choose";
    s.candidates = status.candidates || [];
    renderRepoCandidates(s.candidates);
    if (!s.candidates.length) {
      showRepoStatus("error", "后台没有在该仓库的 Release 中找到可用的模块 ZIP（需要 .zip 资产且不超过大小上限）。请确认仓库已发布 Release 并上传模块包。");
    } else {
      showRepoStatus("busy", `找到 ${s.candidates.length} 个候选安装包，请在下方选择要导入的一个。`);
    }
    return;
  }
  if (status.state === "ready") {
    await adoptRemoteReady(gen, status, repoUrl);
    return;
  }
  // 超时最后一拍仍是 queued/resolving（until 未命中）：不能静默恢复按钮，给出可操作的中文提示。
  s.phase = "error";
  showRepoStatus(
    "error",
    "等待后台解析超时（120 秒内未得到候选或结果）：GitHub Actions 可能仍在排队、下载或解析，票据在约 30 分钟内仍有效。可稍后在右上角头像菜单的「上传记录」查询，或直接重新获取。"
  );
}

/** 用户点候选：choose 通知 Worker，再轮询到 ready/error。 */
async function onPickRepoCandidate(candidate) {
  const s = state.repoImport;
  if (s.busy || !s.ticket) return;
  const gen = s.gen;
  setRepoImportBusy(true);
  const box = $("#repo-candidates");
  if (box) box.querySelectorAll("button").forEach((b) => { b.disabled = true; });
  s.phase = "resolving";
  showRepoStatus("busy", `已选择 ${candidate.tag || candidate.assetName || "候选包"}，后台正在下载并解析…`);
  try {
    await repoImportChoose({
      ticket: s.ticket,
      releaseId: candidate.releaseId,
      assetId: candidate.assetId,
      tag: candidate.tag,
      assetName: candidate.assetName,
      session: state.session.token,
      coolapkUid: fieldValue("coolapkUid"),
    });
    const status = await pollRepoImport(s.ticket, {
      until: (st) => ["ready", "error"].includes(st.state),
      timeoutMs: 120000,
      mirrorPrefix: state.mirror ? mirrorPrefix() : "",
      useMirror: Boolean(state.mirror),
      onState: (st) => {
        if (gen !== s.gen) return;
        s.status = st.state;
        if (gen === s.gen && (st.state === "resolving" || st.state === "queued")) {
          showRepoStatus("busy", "后台正在下载并解析所选资产…");
        }
      },
    });
    if (gen !== s.gen) return;
    if (!status) {
      s.phase = "error";
      showRepoStatus("error", "等待解析结果超时（120 秒）。后台可能仍在处理，可稍后在右上角头像菜单的「上传记录」查询。");
      return;
    }
    if (status.state === "error") {
      s.phase = "error";
      showRepoStatus("error", failReason(repoStatusToError(status)));
      renderRepoCandidates(s.candidates);
      return;
    }
    if (status.state === "choose") {
      s.candidates = status.candidates || s.candidates;
      s.phase = "choose";
      renderRepoCandidates(s.candidates);
      showRepoStatus("busy", "请重新选择候选包。");
      return;
    }
    if (status.state === "ready") {
      await adoptRemoteReady(gen, status, s.repoUrl);
      return;
    }
    // 超时最后一拍仍在 queued/resolving：恢复候选按钮让用户可改选，同时说明情况。
    s.phase = "choose";
    renderRepoCandidates(s.candidates);
    showRepoStatus("error", "等待所选资产解析超时（120 秒）：后台可能仍在处理，可稍候再点候选，或重新获取。");
  } catch (err) {
    if (gen !== s.gen) return;
    s.phase = "error";
    showRepoStatus("error", failReason(err));
    // choose 请求失败时恢复候选按钮，允许直接改选，不必重新 prepare。
    renderRepoCandidates(s.candidates);
  } finally {
    if (gen === s.gen) setRepoImportBusy(false);
  }
}

/** ready：构造远程卡入队，复用本地 ZIP 的表单回填 / 继承 / 查重主链路。 */
async function adoptRemoteReady(gen, status, repoUrl) {
  const s = state.repoImport;
  const m = status.module || {};
  if (!m.id || !m.versionCode || !status.sha256) {
    s.phase = "error";
    showRepoStatus("error", "后台返回的 ready 状态缺少模块 ID、版本代号或校验值，请重新获取。");
    return;
  }
  // 双保险：等待期间队列若已出现其他卡片（正常会被互斥拦住），不混批。
  if (hasLocalCards() || remoteCard()) {
    s.phase = "error";
    showRepoStatus("error", "队列状态已变化（已有其他卡片）：仓库导入需单独提交，请清空队列后重新获取。");
    return;
  }
  const card = makeCard(null);
  card.remote = {
    ticket: status.ticket || s.ticket,
    repoUrl,
    sha256: status.sha256,
    size: status.size || 0,
    releaseId: (status.chosen && status.chosen.releaseId) || 0,
    assetId: (status.chosen && status.chosen.assetId) || 0,
    tag: (status.chosen && status.chosen.tag) || "",
    assetName: (status.chosen && status.chosen.assetName) || "",
  };
  card.zipSha = status.sha256;
  state.cards.push(card);
  // 先切到新卡（applyView 装空表单），再写仓库地址并跑共用回填，避免被其他卡的视图租约挡住。
  selectCardNow(card.key);
  const repoEl = fieldEls.repoUrl;
  if (repoEl) {
    repoEl.value = repoUrl;
    // 仓库地址是用户指定的来源（等价手填权威值），不打 data-auto，后续自动推断不得覆盖。
    delete repoEl.dataset.auto;
    repoEl.closest(".field")?.classList.remove("is-pre");
  }
  card.values.repoUrl = repoUrl;
  const prop = {
    id: m.id,
    name: m.name,
    version: m.version,
    versionCode: String(m.versionCode),
    author: m.author,
    description: m.description,
    updateJson: m.updateJson || "",
  };
  // 与本地 intake 同一段回填：applyProp → commitView → 身份锁 → 仓库继承 → 提示。
  // 手填优先的纯函数判据（planInheritRepoFromUpdate / planResetUpdateRepo）保证 repoUrl 不被覆盖。
  applyParsedCard(card, prop);
  if (fieldValue("repoUrl") !== repoUrl && repoEl) {
    repoEl.value = repoUrl;
    card.values.repoUrl = repoUrl;
  }
  const metaSrc = $("#meta-src");
  if (metaSrc) metaSrc.textContent = "仓库自动填入";
  if ($("#repo-url")) $("#repo-url").value = "";
  renderRepoCandidates([]);
  s.phase = "ready";
  s.ticket = card.remote.ticket;
  s.chosen = status.chosen || null;
  s.candidates = [];
  showRepoStatus(
    "ok",
    `已从 ${repoUrl.replace(/^https:\/\/github\.com\//, "")} 读取到「${m.name || m.id}」，已加入下方队列并开始查重；核对信息后即可单独提交。`
  );
  renderQueue();
  refreshGate();
  // 与本地 intakeBatch 同一时机：卡已入队就提前加载人机校验。否则远程卡没有「选文件」动作，
  // ensureTurnstile 只会在确认层里调用，而底栏「去确认」按钮要等 turnstileOk 才启用，形成死锁。
  ensureTurnstile();
  try {
    await runBatchCheck([card]);
  } catch {
    /* runBatchCheck 内部已把失败降级为 unknown 并落卡，这里不重复弹错 */
  }
  if (gen !== s.gen) return;
  renderQueue();
  refreshGate();
}

/* ------------------------------------------------------- 02 舞台（轮播换卡） */

/**
 * 舞台 = 02 区那张元数据表外面的一层壳：中间那张永远是当前这一枚，左右两侧各露一窄条
 * （看得出还有别的，但不抢注意力），底下圆点标位置。壳是纯装饰，表单本身一个字没动 ——
 * 所以切卡仍然是 selectCard()，这里只负责把「左右是谁、现在第几枚」画出来。
 */
let stageTimer = 0;

/** 循环取邻居：只有一枚时上一张和下一张都是它自己（那时舞台不出箭头，也没人来点）。 */
function stageNeighbor(delta) {
  const n = state.cards.length;
  if (!n) return null;
  const at = state.cards.indexOf(activeCard());
  const from = at === -1 ? 0 : at;
  return state.cards[(((from + delta) % n) + n) % n];
}

/** 把一张露头卡填成某一枚：没有那一枚时整块藏起来，三个 span 一起清空（不留上一枚的残字）。 */
function paintPeek(box, card) {
  if (!box) return;
  const parts = [".stage__peek-id", ".stage__peek-nm", ".stage__peek-ver"].map((sel) => box.querySelector(sel));
  if (!card) {
    box.hidden = true;
    for (const el of parts) if (el) el.textContent = "";
    return;
  }
  const v = cardValues(card);
  box.hidden = false;
  if (parts[0]) parts[0].textContent = v.id || "（没填 ID）";
  if (parts[1]) parts[1].textContent = v.name || "—";
  if (parts[2]) parts[2].textContent = v.version ? `v${v.version}` : "";
}

function renderStage() {
  const stage = $("#stage");
  if (!stage) return;
  const multi = state.cards.length > 1;
  stage.classList.toggle("is-multi", multi);
  paintPeek($("#stage-peek-prev"), stageNeighbor(-1));
  paintPeek($("#stage-peek-next"), stageNeighbor(1));

  const prev = $("#stage-prev");
  const next = $("#stage-next");
  for (const btn of [prev, next]) if (btn) btn.disabled = !multi;

  const dots = $("#stage-dots");
  if (!dots) return;
  dots.textContent = "";
  const cur = activeCard();
  for (const card of state.cards) {
    const dot = node("button", "stage__dot" + (card === cur ? " is-on" : ""));
    dot.type = "button";
    dot.setAttribute("aria-label", `切到第 ${state.cards.indexOf(card) + 1} 个`);
    dot.addEventListener("click", () => selectCard(card.key));
    dots.append(dot);
  }
}

/** 切到相邻的那一枚。加一个 is-switching 类让主卡先淡下去再换内容（220ms 后摘掉）。 */
function switchStage(delta) {
  const target = stageNeighbor(delta);
  if (!target || target.key === state.active) return;
  const stage = $("#stage");
  if (stage) {
    stage.classList.add("is-switching");
    clearTimeout(stageTimer);
    stageTimer = setTimeout(() => stage.classList.remove("is-switching"), 220);
  }
  selectCard(target.key);
}

/** 舞台上的三种手势：箭头 / 点露头 / 拖拽滑动；键盘左右另挂在 document 上。 */
function bindStage() {
  const stage = $("#stage");
  if (!stage) return;
  const prev = $("#stage-prev");
  const next = $("#stage-next");
  if (prev) prev.addEventListener("click", () => switchStage(-1));
  if (next) next.addEventListener("click", () => switchStage(1));
  const peekPrev = $("#stage-peek-prev");
  const peekNext = $("#stage-peek-next");
  if (peekPrev) peekPrev.addEventListener("click", () => switchStage(-1));
  if (peekNext) peekNext.addEventListener("click", () => switchStage(1));

  // 拖拽 / 滑动：按下记起点，松开比位移。40px 是「明显是想翻页」而不是「手抖了一下」的那一档。
  let startX = 0;
  let startY = 0;
  let tracking = false;
  stage.addEventListener("pointerdown", (e) => {
    // 鼠标只认左键；触摸与笔一律认。在箭头 / 圆点上按下不算拖（那是点击）。
    if (e.pointerType === "mouse" && e.button !== 0) return;
    // 输入框里的拖拽是「选文字」，不是翻页：textarea 里横向拖过 40px 就会被当成一次滑动，
    // 于是用户在 A 的「模块描述」里拖选，回来发现表单已经换成 B 了（焦点没动、内容换了）。
    if (e.target.closest && e.target.closest(".stage__arrow, .stage__dot, .stage__peek")) return;
    if (e.target.closest && e.target.closest("input, textarea, select, [contenteditable]")) return;
    startX = e.clientX;
    startY = e.clientY;
    tracking = true;
  });
  stage.addEventListener("pointermove", (e) => {
    if (!tracking) return;
    if (Math.abs(e.clientX - startX) > 8) stage.classList.add("is-dragging");
  });
  const endDrag = (e) => {
    if (!tracking) return;
    tracking = false;
    stage.classList.remove("is-dragging");
    const dx = e.clientX - startX;
    const dy = e.clientY - startY;
    // 竖着划走是滚页面，不是换卡：只在横向位移明显大于纵向时才算一次翻页。
    if (Math.abs(dx) < 40 || Math.abs(dx) <= Math.abs(dy)) return;
    switchStage(dx < 0 ? 1 : -1);
  };
  stage.addEventListener("pointerup", endDrag);
  stage.addEventListener("pointercancel", () => {
    tracking = false;
    stage.classList.remove("is-dragging");
  });

  // 键盘：焦点在这一屏里时左右键换卡。只认焦点在舞台内的情况 ——
  // 全局监听左右键会跟输入框里移动光标、跟浏览页的翻页抢按键。
  document.addEventListener("keydown", (e) => {
    if (e.key !== "ArrowLeft" && e.key !== "ArrowRight") return;
    if (!stage.contains(document.activeElement)) return;
    // #stage-main 里装的全是输入框：在它们里面按左右键是移动光标，不是换卡。
    // 少了这一道，光标一动就把整张表单换成另一枚（switchStage → selectCard → selectCardNow
    // 会先 commitView 再 applyView），用户以为还在改 A，后面的字全写进 B。
    const el = document.activeElement;
    if (el && el.closest && el.closest("input, textarea, select, [contenteditable]")) return;
    if (state.cards.length < 2) return;
    e.preventDefault();
    switchStage(e.key === "ArrowRight" ? 1 : -1);
  });
}

/* ----------------------------------------------------------- 02 查重 /check */

function showCheck(tone, chip, title, desc) {
  const box = $("#check");
  box.hidden = false;
  box.className = `status${tone === "ok" ? " status--ok" : tone === "warn" ? " status--warn" : ""}`;
  const chipEl = $("#check-chip");
  chipEl.textContent = chip;
  const toneClass = { ok: "chip--ok", warn: "chip--warn", idle: "chip--idle" }[tone] || "";
  chipEl.className = `chip${toneClass ? " " + toneClass : ""}`;
  $("#check-t").textContent = title;
  $("#check-d").textContent = desc;
}

/**
 * 那两档边界要说给用户听的话（recorded / version_update）。
 * 为什么写在这儿而不是 api.js：CHECK_STATUS 是 /check 契约的措辞，本站只有后端那一份判据；
 * 这里加的是「这道前端预拦能做到什么、做不到什么」，属于本页的说明，不是第二份判据。
 *
 * 措辞的边界要说真话，三句都不能少：
 * ① 公开索引里没有上传者 UID（build-index 的投影层故意不带）⇒ 光看索引只能说「这个 id 已被上传过」，
 *    **不能从索引暗示归属**；归属只有一条来源：`/check` 带上 uid 之后后端回的 `update_eligible`。
 *    所以下面这段正文里仍然不写「别人传的」，那句话改由 gateNote() 按 update_eligible 说。
 * ② 正在待审（pending/ 里、还没合进索引）的同 id 今天查不到 ⇒ 这一档拦不住，得后端加一档状态；
 * ③ 摘出之后签名那一串会变 —— 签名绑的是这套的全集，少一枚就是另一个前缀。
 */
const CHECK_EXTRA = {
  recorded:
    " 该模块已移除：不会进入本次上传，也不会计入签名或提交。" +
    "签名将按剩余模块重新计算；已填入酷安的签名需要再次填写。" +
    "查重仅依据模块商店中的 ID，而 ID 不含酷安账号，无法确认上传者；" +
    "仍在审核、尚未收录的模块也无法查到。如需保留，可留在队列中并点击「移除」。" +
    "自己的模块无需猜测：完成 UID 核实后，上传记录中会列出，点击「上传更新版」即可继续。",
  // 这句原来说「不会被自动合进索引」—— 那是假话（契约 §4.1 点名要改）。版本更新与首投走
  // 同一套机器判据，过了就自动进索引；页面从前教人「更新永远进不去」，而它其实进得去。
  version_update:
    " 这不属于重复上传，仍会正常提交。版本更新适用同一套自动检查，通过后即收录。",
};

const checkTimers = new Map();

/** 每一枚各查各的：合并同一枚的连续按键（结论要落到各自的卡上）。批量那一条路见 runBatchCheck。 */
function scheduleCheck(card, delay = 420) {
  if (!card) return;
  clearTimeout(checkTimers.get(card.key));
  checkTimers.set(
    card.key,
    setTimeout(() => {
      checkTimers.delete(card.key);
      runCheckFor(card);
    }, delay)
  );
}

function cancelCheck(card) {
  clearTimeout(checkTimers.get(card.key));
  checkTimers.delete(card.key);
}

/**
 * 早期重复拦截（§17.6 的 `POST /check`）：一批包解析完就一次查完，命中「已被上传过」的那一枚
 * 当场标出来、摘出后续步骤 —— 不让它白走一遍填表、白抄一次签名、白占一次限流。
 *
 * 这条路走不通时（后端还没上批量那个入口、或网络失败）逐枚 `GET /check` 顶上：功能不降级，
 * 只是多打几个请求。两种来路都要在界面上说得出是哪一种 —— 「查过了」和「用另一种法子查的」
 * 不是同一句话，而这里说的边界（分不清归属、待审查不到）两种来路都一样。
 */
async function runBatchCheck(cards) {
  const list = (cards || [])
    .map((card) => ({ card, v: cardValues(card) }))
    .filter(({ v }) => v.id && VERSION_CODE_RE.test(v.versionCode))
    .map(({ card, v }) => ({ card, id: v.id, versionCode: v.versionCode }));
  if (!list.length) return;
  for (const row of list) cancelCheck(row.card);
  // 归属这一问要带上 uploader UID，和逐枚那条一个道理（`runCheckFor` 也是现读表单）。
  // 现读表单而不是读 `cardValues(card)`：coolapkUid 是整套共享的那一格（SHARED_KEYS），
  // 它不在卡上 —— 非当前卡的 `card.values` 里没有它，读卡的会恒拿到空串，
  // 于是批量这条路的归属永远问不出来（这正是这次要修的那个缺口）。
  const uid = fieldValue("coolapkUid");
  const r = await checkModulesBatch(list.map(({ id, versionCode }) => ({ id, versionCode, uid })));
  state.checkVia = r.via;
  // Task G：via:"local" 是静态索引 + ownership 快照在本地推导的结论，与 "batch" 同形，
  // 直接落卡；只有 "single"（Worker 批量没走通 / 静态快照不可用）才退回逐枚 GET /check。
  if (r.via !== "batch" && r.via !== "local") {
    // 批量那一条没走通 ⇒ 回到逐枚那一条。原因留着给清单与说明页说（不假装查过）。
    state.checkWhy = r.why || "";
    for (const row of list) scheduleCheck(row.card, 0);
    return;
  }
  for (const row of list) {
    if (!state.cards.includes(row.card)) continue;
    // 同一套里允许两枚同 ID 不同版本号的卡：批量结果按 (id, versionCode) 配对，
    // 只按 id 取会让后一枚覆盖前一枚的结论与归属。
    const got = r.statuses.get(checkKeyOf(row.id, row.versionCode)) || r.statuses.get(row.id);
    // 后端没给这一枚的结论 == 这一枚没查到，不等于「没被投过」：交回逐枚那一条再问一次。
    if (!got) {
      scheduleCheck(row.card, 0);
      continue;
    }
    // 归属三态跟着 status 一起落卡（同一次判定，不许分两处写）：
    // 它决定闸门清单里那一发会不会被拦，而批量这条路正是「一键更新」走的那一条。
    row.card.checkUid = uid;
    row.card.updateEligible = got.updateEligible;
    row.card.updateReason = got.updateReason || "";
    setCheck(row.card, got.status, checkKeyOf(row.id, row.versionCode), "");
  }
  renderQueue();
  refreshGate();
}

/**
 * 来源一动就先作废，不等那 420ms 的 debounce，也不等下一次网络回来。
 * 「这一枚已经收录了」的结论挂在改了 ID 的表单上，就等于屏幕上写着一句关于上一个 ID 的话。
 */
function invalidateCheck(card) {
  if (!card) return;
  card.checkStatus = null;
  card.checkKey = "";
  card.checkWhy = "";
  // 归属结论（updateEligible / updateReason / checkUid）是随同一次 /check 落在卡上的，
  // 键一变它就和 checkStatus 一样过期 —— 一起清掉，别让旧卡的「非首发账号」误伤新键。
  card.updateEligible = null;
  card.updateReason = "";
  card.checkUid = "";
  if (card === activeCard()) {
    state.checkStatus = null;
    $("#check").hidden = true;
  }
  renderQueue();
  if (card === activeCard()) refreshGate();
}

async function runCheckFor(card) {
  if (!card || !state.cards.includes(card)) return;
  const v = cardValues(card);
  const id = v.id;
  const code = v.versionCode;
  // 归属这一问要带上上传者 UID：后端只有在拿到 uid 且 status 是 version_update 时才会答
  // 「这一版该不该由你发」。
  //
  // **必须现读表单**，不能走 `cardValues(card).coolapkUid` —— 它是 `SHARED_KEYS` 里那一格，
  // 不在 `CARD_KEYS` 里，而 `cardValues()` 只按 `CARD_KEYS` 建（当前卡）或从 `card.values`
  // 拷（别的卡）。两条路都拿不到它，`v.coolapkUid` 恒为 `undefined` ⇒ uid 恒为空串 ⇒
  // 后端永远只会回 `update_eligible: null`，归属闸在这条路上从来没生效过（批量那条同病，一起修）。
  const uid = fieldValue("coolapkUid");
  const isActive = card === activeCard();
  if (!id || !VERSION_CODE_RE.test(code)) {
    setCheck(card, null, "", "");
    if (isActive) $("#check").hidden = true;
    return;
  }
  const key = checkKeyOf(id, code);
  // uid 也是这一问的输入：换了账号而 (id, versionCode) 没变，结论照样会变。
  // 所以缓存命中要连 uid 一起比 —— 只比 (id, versionCode) 会让「换号之后界面还写着别人能发」。
  if (card.checkStatus && card.checkKey === key && (card.checkUid || "") === uid) {
    if (isActive) renderCheck();
    return; // 这一对 (id, versionCode, uid) 已经查过了，切回来不再打一次
  }
  card.checkRun = key;
  card.checkWhy = "";
  if (isActive) showCheck("idle", "checking", "正在查询…", `正在查询 ${id} 是否已收录。`);
  renderQueue();
  let status = null;
  let eligible = null;
  let gateReason = "";
  let why = "";
  try {
    const out = await checkModule(id, code, uid);
    status = out.status;
    eligible = out.updateEligible;
    gateReason = out.updateReason || "";
  } catch (err) {
    why = err instanceof BackendError ? err.message : "查询失败，不影响继续上传。";
  }
  // 这一枚在等回包期间被移除了就什么都不做；结论落卡，视图只在租约还在时跟着动。
  if (!state.cards.includes(card)) return;
  card.checkUid = uid;
  card.updateEligible = eligible;
  card.updateReason = gateReason;
  setCheck(card, status, key, why);
  if (isActive) {
    if (status) {
      const meta = CHECK_STATUS[status];
      showCheck(
        meta.tone === "ok" ? "ok" : meta.tone === "warn" ? "warn" : "muted",
        meta.label,
        meta.title,
        meta.hint + (CHECK_EXTRA[status] || "") + gateNote(card)
      );
    } else {
      showCheck("warn", "无法确认", "当前无法查询", why);
    }
  }
  renderQueue();
}

/**
 * 归属那一格的补充说明（契约 §3.1 的 `update_eligible` 三态）。
 *
 * 三态必须分得开，因为它们对用户的意思完全不同：
 *   true  —— 是你的模块，可以发更新（不用多说，正文已经讲了怎么发）；
 *   false —— 不是你的：现在就该说清「别白抄签名了」，而不是等他填完一整页再被 403 打回来；
 *   null  —— 不知道（没填 UID / 后端还没这一格 / 请求失败）。**不许猜成 true 或 false**：
 *            猜 true 会让人白走一趟，猜 false 会诬告一次「这不是你的模块」。
 *
 * 这里多一道 `checkUid` 比对，理由与闸门清单那一格相同：归属结论是**某一次带着某个 UID
 * 的询问**的产物，换了账号它就是上一个账号的答案。
 */
function ownershipOf(card) {
  if (!card || card.updateEligible === null) return null;
  if ((card.checkUid || "") !== fieldValue("coolapkUid")) return null;
  // 结论是针对某一次 (id, versionCode, uid) 的询问：键对不上（卡片刚改了 ID / 版本代号、
  // 新 /check 还没回来）就当作不知道，不拿旧键的归属拦人。
  const v = cardValues(card);
  if (!v.id || !VERSION_CODE_RE.test(v.versionCode)) return null;
  if (card.checkKey !== checkKeyOf(v.id, v.versionCode)) return null;
  return card.updateEligible === true ? "mine" : "other";
}

function gateNote(card) {
  if (ownershipOf(card) !== "other") return "";
  const why = card.updateReason ? `（服务端返回：「${card.updateReason}」）` : "";
  return (
    " 但此版本无法提交：该模块已由其他账号收录，仅归属人可以发布新版本" +
    why +
    "。整次上传将被退回。请先确认酷安 UID 为首次上传该模块的账号；若非你的账号，请不要重试。"
  );
}

/** 视图切到某一枚之后，把它的查重结论原样画回那一格（没有就收起）。 */
function renderCheck() {
  const card = activeCard();
  const status = card ? checkOf(card) : null;
  if (!status) {
    $("#check").hidden = true;
    return;
  }
  const meta = CHECK_STATUS[status];
  showCheck(
    meta.tone === "ok" ? "ok" : meta.tone === "warn" ? "warn" : "muted",
    meta.label,
    meta.title,
    meta.hint + (CHECK_EXTRA[status] || "") + gateNote(card)
  );
}

function bindCheck() {
  for (const key of ["id", "versionCode"]) {
    // 第一下就作废旧结论，然后再排一次查询 —— 顺序反了就会有一段时间屏幕上挂着旧的那句。
    fieldEls[key].addEventListener("input", () => {
      const card = commitView();
      invalidateCheck(card);
      renderProof();
      scheduleCheck(card);
    });
  }
  // 签名文本是 (id, 整包 sha256, nonce) 的派生值，id 一动就得重算 —— 与查重同一个触发点。
  // 另一个来源（包）在 intake 里到货，那里算完哈希自己再渲染一次。
  fieldEls.id.addEventListener("input", renderProof);
  // 模块 ID 一确定，就知道这是不是索引里已经收录的那一枚：来源 / 源码仓库 / 作者主页按索引补空位，
  // 并把「留空将沿用」那两句提示换到这一枚上。只填空格，用户已经写下的不动。
  fieldEls.id.addEventListener("input", () => {
    inheritOrigin(commitView());
    paintRepoHint(activeCard());
    paintAuthorHint(activeCard());
  });
  fieldEls.coolapkUid.addEventListener("input", () => {
    // 「这个昵称属于上一串 UID」在按键那一刻就已经成立，等不到 debounce 后的核实结果
    syncUploaderField();
    runUidCheck();
    // 归属那一问的输入是 (id, versionCode, uid)：UID 一改，上一轮的「能不能发更新」就过期了。
    // 不作废的话，换号之后界面上还挂着「这一版发不了」—— 那句话说的是上一个账号。
    const card = commitView();
    invalidateCheck(card);
    scheduleCheck(card);
  });
  fieldEls.source.addEventListener("blur", () => {
    // 很多人会直接粘 www.coolapk.com/feed/…，补上协议再存，省一次报错
    const fixed = normalizeCoolapkUrl(fieldEls.source.value);
    if (fixed && fixed !== fieldEls.source.value.trim()) fieldEls.source.value = fixed;
  });
  fieldEls.repoUrl.addEventListener("input", () => {
    // 用户手改仓库格即取消「按更新地址自动填入」的资格：清掉自动来源标记，后续换包 / 索引
    // 刷新不再把这格当成可被自动值接管的占位（与 App updateRepoUrl 同口径）。
    // 程序预填（applyProp / inheritOrigin / inheritRepoFromUpdate）直接写 value 与 data-auto，
    // 不触发 input，不会误清；只在用户按键 / 粘贴的编辑路径上生效。
    const card = activeCard();
    if (card) clearRepoAutoMark(card);
    const el = fieldEls.repoUrl;
    if (el && el.dataset.auto === "1") {
      delete el.dataset.auto;
      el.closest(".field").classList.remove("is-pre");
    }
  });
  for (const el of Object.values(fieldEls)) {
    if (!el) continue;
    el.addEventListener("input", () => {
      if (el.dataset.auto !== "1" && el.value.trim()) el.closest(".field").classList.remove("is-bad");
      refreshGate();
    });
    el.addEventListener("blur", () => {
      if (state.attempted) paintFieldErrors();
    });
  }
  $("#meta-note").insertAdjacentElement(
    "afterend",
    (() => {
      const p = node("p", "field__help");
      p.append("想先确认是否已有上传记录？", " ");
      const a = node("a", null, "按此 ID 搜索模块商店");
      a.href = "#";
      a.addEventListener("click", (e) => {
        e.preventDefault();
        const id = fieldValue("id") || "";
        location.hash = `#/index?q=${encodeURIComponent(id)}`;
      });
      p.append(a);
      return p;
    })()
  );
}

/* -------------------------------------------------- 04 门禁清单与校验状态 */

/**
 * 整套那份齐没齐 —— 一次提交一整套，所以这里判的是「这一套发得出去吗」，不是「当前这一枚」。
 * 当前卡的那份单值镜像（state.zip / state.zipSha）只用来决定屏幕上那一串现不现（见 gateItems
 * 里那条 shown），**它不是判据**：判据是每一枚各自的卡，判据只有一份（cardGaps）。
 */
function collect() {
  const targets = submitTargets();
  const missing = SHARED_KEYS.filter((k) => !fieldValue(k));
  const badUid = fieldValue("coolapkUid") && !isCoolapkUid(fieldValue("coolapkUid"));
  return {
    zipOk: targets.length > 0 && targets.every((c) => c.zip && c.zip.inspect && c.zip.inspect.ok),
    missing,
    badCode: targets.some((c) => {
      const v = cardValues(c);
      return v.versionCode && !VERSION_CODE_RE.test(v.versionCode);
    }),
    badUid: Boolean(badUid),
    badSource: targets.some((c) => {
      const v = cardValues(c);
      return v.source && !normalizeCoolapkUrl(v.source);
    }),
    targets,
  };
}

function uidBlocked() {
  if (!IS_UID_VERIFY_ON) return false;
  if (state.uidStatus === "not_found" || state.uidStatus === "invalid") return true;
  // 只有「查无此人」和「UID 形状不对」算不是本人。核实没接上 / 酷安抖动是「平台没核实成」，
  // 不是「你不是本人」，所以放行 —— 签名成不成由 Worker 判，前端不加第二道闸。
  return false;
}

/* 签名只在「UID 核实通过」那一刻拿到随机段（赋值集中在 setNonce 这一个函数里：核实通过补空缺、
   签名烧掉换串两个调用点），所以这条没过时，
   原因可能在站点这边（核实根本没接），也可能在流程还没走完（正在查 / 还没查）。两者写成同一句
   「签名没生成」，被拦住的人就只剩一个说不清为什么的坏按钮 —— 状态文案必须说清卡在谁手上。
   随机段就位之后还差两个来源：模块 ID 和整包 sha256。签名串绑的是它们三个（设计文档 §14.1），
   所以哈希没算完的那一刻不能说「已生成」—— 那时屏幕上还没有可抄进签名的一串。
   注意这里改的全是说明文字：ok 只看 Boolean(state.nonce)，前端不加第二条闸，判定在 Worker。
   说明文字一律先说「还差什么」再说已有什么 —— 底栏那句「全部就绪」也由这些句子代写，
   签名还没出现在屏幕上时它不许说就绪（见 refreshGate 里那段 shown）。 */
const NONCE_WHY = {
  off: "服务器尚未接入酷安账号核实，无法生成签名，上传暂未开放",
  self_reported: "服务器已收到 UID，但尚未完成核实，无法生成签名，上传暂未开放",
  unavailable: "本次核实未通过，签名尚未生成。重新输入 UID 将再次核实",
  checking: "正在核实 UID。核实通过后，还需模块 ID 与安装包校验值才能生成签名",
  need_session: "需先核实身份（90 天内免改签名）；也可在上方选择「仍使用每次修改签名的旧方式」后生成签名",
};

function gateItems() {
  const targets = submitTargets();
  const recorded = state.cards.filter((c) => isRecorded(c));
  const acked = state.cards.filter((c) => c.ack);
  const spent = acked.length > 0;
  const missingShared = SHARED_KEYS.filter((k) => !fieldValue(k));
  const badUid = fieldValue("coolapkUid") && !isCoolapkUid(fieldValue("coolapkUid"));
  const badSource = targets.filter((c) => {
    const v = cardValues(c);
    return v.source && !normalizeCoolapkUrl(v.source);
  });
  const badRepo = targets.filter((c) => {
    const v = cardValues(c);
    return v.repoUrl && !normalizeRepoUrl(v.repoUrl);
  });
  // 作者主页两格（契约 §6 第 1 条）：空着不是错，填错了才进这一格。与来源/仓库同一个判据形状，
  // 但这两格没有「至少一项」的要求，所以不进 noOrigin —— 没填就是没填，不拦。
  const badAuthorCoolapk = targets.filter((c) => {
    const v = cardValues(c);
    return v.authorCoolapkUrl && !normalizeCoolapkUserUrl(v.authorCoolapkUrl);
  });
  const badAuthorGithub = targets.filter((c) => {
    const v = cardValues(c);
    return v.authorGithubUrl && !normalizeGithubUserUrl(v.authorGithubUrl);
  });
  // 二选一：两边都空是「还没填」，不是「填错了」—— 所以既不进 badSource，也不进 badRepo。
  const noOrigin = targets.filter((c) => {
    const v = cardValues(c);
    return !v.source && !v.repoUrl;
  });
  const incomplete = targets.filter((c) => cardGaps(c).length > 0);
  const metaKeys = ["id", "name", "version", "versionCode"];
  // 这一整套的 (id, 整包 sha256) 能不能算出规范串 —— `canonicalProofSet` 拒「同一个模块 id 出现
  // 两次」（服务端 normalizeDeclaredSet 同样整单拒，§16）。这种时候屏幕上那一格写的是「这一套
  // 现在算不出签名」，所以底栏那句「全部就绪」与下面那条清单都得跟着这同一个判据走 ——
  // 判据只有一份，不在这里另发明第二条闸（按钮的 enable 条件一个字不动）。
  const idsInSet = targets.map((c) => cardValues(c).id).filter(Boolean);
  const dupId = new Set(idsInSet).size !== idsInSet.length;
  const metaBad = targets.filter((c) => {
    const v = cardValues(c);
    return metaKeys.some((k) => !v[k]) || (v.versionCode && !VERSION_CODE_RE.test(v.versionCode));
  });
  const overCount = overModuleCount(targets.length);
  const overTotal = overTotalBytes(targets);
  // 归属闸（契约 §3.3）：这一套里有模块的更新权不属于当前 UID。
  // 只有后端**明确**回了 false 才算 —— updateEligible 是 null（没填 UID / 后端还没这一格 /
  // 这一枚不是版本更新）时一律不进这一格：猜一个 false 就是诬告一次「这不是你的模块」。
  // 拦在这里而不是等提交被 403：签名是一次性的，白抄一次就烧掉了。
  //
  // 还要比 `checkUid`：`invalidateCheck` 只清 status/key/why，不清这一格（清了也没用 ——
  // 它和 status 是同一次判定的产物）。换了账号而没重查时，上一轮那句「不是你的」说的是
  // 上一个 UID 的事；只认「这个结论是在当前这个 UID 下问到的」才准许它拦人。
  // 判据收在 ownershipOf 一处 —— 队列那枚 chip 与这道闸各写一份，迟早会漂成
  // 「清单说能发、屏幕说不是你的」。那个函数在这里声明在后面，但函数声明有提升。
  const notMine = targets.filter((c) => cardValues(c).versionCode && ownershipOf(c) === "other");

  // 下面每一格说的都是**这一整套**，不是「当前这一枚」—— 因为提交是整套一次。
  // 所以每一格都要点不出「是哪一枚」（枚数一多，「还差一步」不说差在哪一枚就等于没说）。
  // 清单只保留会直接阻断提交的条目：能合并的合并，通过态不占位（作者主页两格只在填错时才出现）。
  // 每一项说的都是「这一整套」—— 提交是整批一次，逐枚报错会让人看不清差在哪一枚。
  const items = [
    ...(state.intakeError
      ? [
          {
            ok: false,
            text: `上一组安装包未能读取：${state.intakeError}。请重新选择。若反复出现，请将本句原文反馈给站点。`,
          },
        ]
      : []),
    {
      ok: targets.length > 0 && incomplete.length === 0 && metaBad.length === 0,
      text:
        targets.length === 0
          ? "尚未选择安装包：可上传单个模块，也可批量上传"
          : incomplete.length || metaBad.length
          ? `本次上传有 ${incomplete.length || metaBad.length} 个模块信息未填完：${namesOf(incomplete.length ? incomplete : metaBad)}。模块 ID、模块名称、版本名、版本代号均为必填，版本代号须为整数`
          : `本次上传的 ${targets.length} 个安装包已选好，模块信息已填齐`,
    },
    {
      ok: noOrigin.length === 0 && badSource.length === 0 && badRepo.length === 0 && targets.length > 0,
      text:
        noOrigin.length || badSource.length || badRepo.length
          ? [
              noOrigin.length ? `来源或源码仓库至少填写一项：${namesOf(noOrigin)}` : "",
              badSource.length ? `来源必须是酷安站内链接：${namesOf(badSource)}` : "",
              badRepo.length ? `源码仓库必须写成 https://github.com/<owner>/<repo>：${namesOf(badRepo)}` : "",
            ]
              .filter(Boolean)
              .join("；")
          : targets.length
          ? "来源与源码仓库链接格式正确"
          : "来源请填写酷安站内链接，源码仓库请填写 https://github.com/<owner>/<repo>，两者至少填写一项",
    },
    ...(badAuthorCoolapk.length || badAuthorGithub.length
      ? [
          {
            ok: false,
            text: [
              badAuthorCoolapk.length
                ? `作者酷安主页必须写成 https://www.coolapk.com/u/<4-12 位数字>：${namesOf(badAuthorCoolapk)}`
                : "",
              badAuthorGithub.length
                ? `作者 GitHub 主页必须写成 https://github.com/<用户名>：${namesOf(badAuthorGithub)}`
                : "",
            ]
              .filter(Boolean)
              .join("；"),
          },
        ]
      : []),
    {
      ok: !missingShared.includes("uploader") && !missingShared.includes("coolapkUid") && !badUid,
      text: badUid
        ? "酷安 UID 格式不正确：应为 4–12 位数字"
        : !missingShared.includes("uploader") && !missingShared.includes("coolapkUid")
        ? "上传者昵称与酷安 UID 已填写"
        : "请填写上传者昵称与酷安 UID（整组共用一份）",
    },

  ];
  if (IS_UID_VERIFY_ON) {
    const verified = state.uidStatus === "verified";
    const blocked = uidBlocked();
    const needSession = state.uidStatus === "need_session";
    const uidVal = fieldValue("coolapkUid");
    const label = verified
      ? "酷安账号核实已通过"
      : blocked
      ? "该酷安账号未能核实：UID 不存在或格式不正确"
      : needSession
      ? "酷安账号核实：请先核实身份（90 天免改签名），或显式选择旧的每次修改签名方式"
      : // 「该项不阻断提交」只说自己这一条，不承诺整张清单放行 —— 核实没成时签名也不会有，
        // 于是下一条才是真正按住按钮的那条。两句并排时必须各说各的范围，否则互相打脸。
        "酷安账号核实（此项不影响提交；核实通过后才会生成签名）";
    items.push({
      // ok 仍只表示「拦不拦提交」，判据一个字没动。
      ok: !blocked,
      // 但绿勾只能表示「这一项通过了」。没核实也没被拦时它只是「不影响提交」，
      // 画成 pass 就等于在清单第一屏亮一颗假绿灯 —— 这一档改用 note 的黄点。
      note: !verified && !blocked,
      // 连 UID 都还没填时这一步根本没开始：不占位，别让空表单上先冒出一颗点。
      shown: Boolean(uidVal) || verified || blocked,
      text: label,
    });
  }
  // 三条上限全部来自本站静态 data/limits.json：拿到了才拦，拿不到就不假装拦 —— 前端猜一个数字当闸，
  // 就是这个站漂过「前端 8MB、后端 2MB」那一类的形状。
  if (overCount !== null) {
    items.push({
      ok: false,
      text: `本次上传共 ${targets.length} 个模块，超过单次数量上限（${overCount} 个）。请拆分为多次上传。`,
    });
  }
  if (overTotal !== null) {
    items.push({
      ok: false,
      text: `本次上传共 ${fmtBytes(totalBytes(targets))}，超过整组上限（${fmtBytes(overTotal)}）。请将较大的安装包移到下一次上传。`,
    });
  }
  if (notMine.length) {
    // 措辞只说后端答了什么，不替它编原因：updateReason 是服务端原话，有就带上。
    // 「整单会被拒」这句是真的 —— 归属闸在「已算出 rows、准备开 PR」之前，任一枚不符就整单 403。
    const why = notMine[0].updateReason ? `（服务端返回：「${notMine[0].updateReason}」）` : "";
    items.push({
      ok: false,
      text:
        `${namesOf(notMine)} 的更新权限不属于当前酷安账号：已收录模块仅归属人可发布新版本，` +
        `整次上传将被退回，全部无法提交${why}。` +
        "请先确认酷安 UID 为首次上传该模块的账号；若非你的账号，请通过举报入口处理，请勿在此重试，以免消耗签名串。",
    });
  }
  if (spent && !targets.length) {
    // 这一套已经提交掉了（每一枚都拿到回执）：签名在服务端记过账了，再发只会回一句「用过」。
    // 随机段在成功那一刻就换过了，所以这里说的不是「你不能再用这一串」，而是「这一套已经交了」。
    items.push({
      ok: false,
      text: `${namesOf(acked)} 已随本次上传提交（审核已提交）。同一次上传不能重复提交；如需上传其他安装包，请重新选择。`,
    });
  } else {
    const card = activeCard();
    const proofId = fieldValue("id");
    // 会话凭据那一档：这一次不用抄任何一串（renderProof 把签名那一格整个收起了），
    // 于是「屏幕上有没有一串可抄」这个问题的答案换成「手里这张令牌还成不成立」。
    // 判据仍是 sessionFor 那一份 —— 不在这里另发明第二条，也不改按钮的 enable 条件。
    const viaSession = sessionFor(fieldValue("coolapkUid"));
    let nonceText;
    if (viaSession) {
      nonceText = state.cards.length > 1
        ? `本次上传的 ${targets.length} 个模块使用会话凭据（90 天内免改签名），无需修改签名，也无需填写签名串`
        : "使用会话凭据（90 天内免改签名），无需修改签名，也无需填写签名串";
    } else if (!state.nonce) {
      nonceText =
        NONCE_WHY[state.uidStatus] ||
        "签名尚未生成：需先通过 UID 核实并选择安装包";
    } else if (recorded.length && !targets.length) {
      nonceText = "本次上传没有待提交的安装包：均因「已有上传记录」被移除，无需生成签名或填写内容。";
    } else if (!proofId && card && !isRecorded(card)) {
      nonceText = "签名缺少模块 ID：校验段已就绪，仍需模块 ID 与安装包校验值";
    } else if (incomplete.length) {
      // 两句各说一个来源缺哪一样：没选包是「还没得选」，选了包是「正在算 / 没算出来」。
      // 都不写「正在算」的肯定语气 —— 算失败时那句话就成假话了。
      const noZip = incomplete.filter((c) => !c.zip);
      const noSha = incomplete.filter((c) => c.zip && !c.zipSha);
      nonceText = noZip.length
        ? "签名缺少安装包：签名绑定本组安装包的字节，选择后才会生成"
        : noSha.length
        ? `签名缺少校验值：正在计算，完成后会自动显示；若长时间未出现，请为 ${namesOf(noSha)} 更换安装包`
        : `签名缺少 ${namesOf(incomplete)} 的模块信息：签名按整组计算，缺一项即无法生成`;
    } else if (dupId) {
      // 三个来源都在，但这一套的形状本身算不出串：两枚模块 ID 相同 ⇒ canonicalProofSet 抛。
      // 这一句必须存在，否则下面那句「共用一串签名」就成了屏幕上的一句假话。
      nonceText =
        "签名缺少：队列中有两个相同的模块 ID。ID 重复时无法生成签名，" +
        "服务端也会退回整组，请移除其中一个或修改 ID";
    } else {
      nonceText = state.cards.length > 1
        ? `本次上传的 ${targets.length} 个模块共用一串签名（填入酷安签名，仅需修改一次）`
        : "签名已生成（填入酷安签名）";
    }
    // shown 说的是「屏幕上现在有没有一串可抄进签名」。v2 那一串的来源是「整套的 (id, 整包 sha256)」
    // 加这一枚随机段，所以当前这枚少 id 或少哈希时屏幕上根本没有可抄的东西 —— 那一格不许自称就绪。
    // 集合形状不对（两枚同一个模块 ID）时同样没有：renderProof 那时候画的是「算不出签名」那一行，
    // 而下面这格还在说「已生成」—— 那就正是这条钉子要抓的现场。
    // 它不参与 ready，也就不参与按钮 —— 全局约束是前端不加第二条闸，判据在 Worker。
    // 它只改底栏那两句：少一个来源时那里写的是这一条的实话，而不是「全部就绪，可以确认」。
    items.push({
      ok: viaSession || Boolean(state.nonce),
      shown: viaSession
        ? targets.length > 0 && incomplete.length === 0 && !dupId
        : Boolean(state.nonce && proofId && state.zipSha) && targets.length > 0 && incomplete.length === 0 && !dupId,
      text: nonceText,
    });
  }
  // 人机校验：Worker 那边没令牌就是 403，所以它必须自己占一格 —— 否则用户会被放进那个
  // 全屏确认层，勾完确认才吃到一个 403，再被退回来找这个部件。
  // ok 落进 ready（就绪判据还是唯一的 items.every），「上传前确认」跟着灭；
  // shown 说的是「这一格在不在屏幕上」：部件是按需加载的，还没到加载时机（没选包、没开确认层）
  // 时先不显示，免得首屏就写一句「还没完成」。
  // 没配 sitekey 时不 push：那时后端也不校验，写一条 ok 恒假的条目等于把整页锁死。
  if (IS_TURNSTILE_CONFIGURED) {
    items.push({
      ok: turnstileOk(),
      shown: Boolean(turnstileStarted),
      text: turnstileOk()
        ? "人机校验已通过"
        : turnstileStarted
        ? "人机校验未通过：04 区组件显示「成功」后才会发放令牌；若未能加载，请点击该组件重试"
        : "人机校验尚未开始：选择安装包后会自动加载，也可点击 04 区组件手动加载",
    });
  }
  if (recorded.length) {
    // 早期重复拦截：这几枚已经被摘出这一套 —— 不进 manifest、不进签名那一串、也不提交。
    // 判据是后端 /check 给的那一档，前端没有另判一份「这个包合不合规」。
    // 措辞的边界：只能说「这个 id 已被上传过」—— 公开索引里没有上传者 UID，分不清是谁投的；
    // 还在待审（pending/）里的同 id 今天查不到，那一档这一轮拦不住。
    //
    // `ok: true` 是这一格的关键，不是笔误：要的是「不再参与接下来的步骤」，不是「把剩下几枚
    // 一起扣下」。`ready = items.every(i => i.ok)` 是唯一的就绪判据，这里写 ok:false 就等于
    // 让一枚已收录的老模块挡住整套提交 —— 而这一句明明写着「已摘出、不进这次提交」，
    // 红着灯说这句话是自相矛盾的。它得看得见，所以走 note 那一档：黄点、不拦人、也不算通过。
    items.push({
      ok: true,
      note: true,
      text: `${namesOf(recorded)}：该 ID 已有上传记录，已从本次上传移除，` +
        `签名将按剩余 ${targets.length} 个模块重新计算（移除前填入的签名需要再次填写）；` +
        `查重无法确认上传者，也无法查到仍在审核的记录。`,
    });
  }
  if (state.cards.length > 1) {
    // 队列读数与「这一套有几枚」必须是同一个判据（submitTargets）：说 3 枚就得真在 manifest 里
    // 写 3 条、真发 3 个 file part、签名真按 3 枚算 —— 差一枚就是界面在骗人。
    const n = submitTargets().length;
    items.push({
      ok: true,
      shown: n > 0,
      text: n
        ? `队列中本次将上传 ${n} 个模块。整组一次提交：签名修改一次，提交一次`
        : "队列中没有待上传模块：均因「已有上传记录」被移除，或已完成上传",
    });
  }
  // 仓库导入卡走独立门禁清单（计划 §7.4）：它没有 file/zip，本地那套签名与整组 manifest
  // 判据不适用；放在函数末尾 return 前，保证上面本地分支的全部既有断言与行为原样保留。
  const remote = remoteCard();
  if (remote) return remoteGateItems(remote);
  return items;
}

/**
 * 仓库导入卡片的门禁清单（首版：队列里只有这一张远程卡，必须单独提交）。
 * 与本地 gateItems 共用同一套 item 形状（ok / note / shown / text）与 refreshGate 渲染，
 * 所以底栏亮灭、确认层、失败展示都不需要第二套状态机。
 */
function remoteGateItems(card) {
  const v = cardValues(card);
  const uid = fieldValue("coolapkUid");
  const uploader = fieldValue("uploader");
  const repo = normalizeRepoUrl(v.repoUrl);
  const ticketOk = Boolean(card.remote && /^[0-9a-f]{32}$/.test(card.remote.ticket || ""));
  const shaOk = SHA256_HEX_RE.test(card.zipSha || "");
  const items = [
    {
      ok: ticketOk && shaOk,
      text:
        ticketOk && shaOk
          ? `仓库导入票据与包校验值已就绪：${String(card.remote.repoUrl || "").replace(/^https:\/\/github\.com\//, "")} · ${fmtBytes(
              card.remote.size || 0
            )} · sha256 ${card.zipSha.slice(0, 12)}…`
          : "仓库导入状态不完整（缺少票据或包校验值），请移除该卡片后重新从仓库获取。",
    },
  ];
  const gaps = cardGaps(card);
  const metaBad =
    ["id", "name", "version", "versionCode"].some((k) => !v[k]) ||
    (v.versionCode && !VERSION_CODE_RE.test(v.versionCode));
  items.push({
    ok: gaps.length === 0 && !metaBad,
    text:
      gaps.length || metaBad
        ? `仓库导入的模块信息未填齐：${
            gaps.length
              ? gaps.join("、")
              : "模块 ID、模块名称、版本名、版本代号均为必填，版本代号须为整数"
          }`
        : `模块信息已由 Release 内 module.prop 填齐（${v.id || "—"} · ${
            v.version ? `v${String(v.version).replace(/^v/i, "")}` : "—"
          } · 代号 ${v.versionCode || "—"}）；ID 与版本代号只读，以服务端解析结果为准`,
  });
  items.push({
    ok: Boolean(repo),
    text: repo
      ? `源码仓库：${repo}`
      : "源码仓库缺失或格式不正确（仓库导入会自动填入；若被清空，请移除卡片后重新获取）。",
  });
  const uidOk = Boolean(uid) && isCoolapkUid(uid);
  const viaSession = sessionFor(uid);
  items.push({
    ok: uidOk && Boolean(uploader) && Boolean(viaSession),
    text: !uidOk
      ? "请先填写并核实酷安 UID（4–12 位数字）：仓库导入只接受已核实身份的 90 天会话令牌"
      : !uploader
        ? "请填写上传者昵称"
        : viaSession
          ? "已使用与当前酷安 UID 一致的 90 天会话令牌，无需修改签名"
          : "仓库导入必须使用已核实身份的 90 天会话令牌：请先完成酷安身份核实（令牌 UID 需与上方一致）；旧的签名口令方式不支持仓库导入",
  });
  // 查重结论沿用 /check 同一份 card.checkStatus（runBatchCheck([card]) 写入），不另发请求。
  const status = checkOf(card);
  if (status === "recorded") {
    items.push({
      ok: false,
      text: `该模块（${v.id || "未知 ID"}）已收录且线上版本不低于本次版本，无需重复导入；请移除该卡片。`,
    });
  } else if (ownershipOf(card) === "other") {
    items.push({
      ok: false,
      text: `${v.id || "该模块"} 的更新权限不属于当前酷安账号：已收录模块仅归属人可发布新版本，仓库导入同样会被服务端退回。`,
    });
  } else if (status === "new" || status === "version_update") {
    items.push({
      ok: true,
      text:
        status === "version_update"
          ? "查重：已有同名模块，本次为版本更新"
          : "查重：新模块，索引中尚无记录",
    });
  } else if (status === "unknown" || card.checkWhy) {
    items.push({
      ok: true,
      note: true,
      text: "暂时无法确认查重结果（网络或索引不可用）：不阻断提交，服务端会再判一次；若该版本已收录将被退回。",
    });
  } else {
    items.push({
      ok: true,
      note: true,
      text: "查重尚未完成：提交前会自动查询，服务端也会再判一次。",
    });
  }
  if (IS_TURNSTILE_CONFIGURED) {
    items.push({
      ok: turnstileOk(),
      shown: Boolean(turnstileStarted),
      text: turnstileOk()
        ? "人机校验已通过"
        : turnstileStarted
          ? "人机校验未通过：请完成 04 区组件显示的验证"
          : "人机校验尚未开始：打开确认层后会自动加载，也可点击 04 区组件手动加载",
    });
  }
  items.push({
    ok: true,
    note: true,
    text: "仓库导入单独提交：不会与本地 ZIP 混批；提交后由 GitHub Actions 从 Release 取包、校验并归档到 modules-repo，同时创建审核 PR，可在右上角头像菜单的「上传记录」查询结果。",
  });
  return items;
}

/** 点名的时候要说得出是哪一枚 —— 卡上填的那个 id，没解析出来就用文件名。 */
function namesOf(cards) {
  return cards
    .map((c) => {
      const v = cardValues(c);
      return v.id || (c.file ? c.file.name : c.key);
    })
    .join("、");
}

function totalBytes(cards) {
  return cards.reduce((n, c) => n + (c.file ? Number(c.file.size) || 0 : 0), 0);
}

/** 超出静态上限文件给的枚数上限时返回那个上限，否则 null（没拿到 == 不判，而不是判成一个猜的数）。 */
function overModuleCount(n) {
  const max = state.limits.maxModules;
  return max !== null && n > max ? max : null;
}

/** 超出静态上限文件给的整套上限时返回那个上限，否则 null。 */
function overTotalBytes(cards) {
  const max = state.limits.maxTotalBytes;
  if (max === null) return null;
  return totalBytes(cards) > max ? max : null;
}

/* ---------------------------------------------- 上传页：资料完整度提示 */

/**
 * 「资料完整度」：不阻断提交，只帮助上传者看到还缺哪些能让别人更了解模块的信息。
 * 七个字段的顺序就是展示顺序；name 是必填（缺了本来就过不了闸门），其余是「建议填写」。
 * 判据只写这一份：paintCompleteness 用它画进度条、芯片和 04 区那句提示。
 */
const COMPLETENESS_FIELDS = [
  { key: "name", label: "模块名称", required: true, why: "模块在模块商店里的显示名称（必填）" },
  { key: "author", label: "模块作者", why: "让使用者知道原作者是谁" },
  { key: "authorCoolapkUrl", label: "作者酷安主页", normalize: normalizeCoolapkUserUrl, why: "方便用户找到作者本人" },
  { key: "authorGithubUrl", label: "作者 GitHub 主页", normalize: normalizeGithubUserUrl, why: "方便查看作者的其他项目" },
  { key: "description", label: "模块描述", why: "一句话说明模块用途，最容易帮到后来的人" },
  { key: "source", label: "酷安帖子", normalize: normalizeCoolapkUrl, why: "模块的发布或存档帖，出问题时能找到发布者" },
  { key: "repoUrl", label: "源码仓库", normalize: normalizeRepoUrl, why: "公开 GitHub 仓库，通过核对后显示源码标记" },
];

function completenessOf(values) {
  const items = COMPLETENESS_FIELDS.map((f) => {
    const raw = String((values && values[f.key]) || "").trim();
    const ok = Boolean(raw) && (!f.normalize || Boolean(f.normalize(raw)));
    return { key: f.key, label: f.label, required: Boolean(f.required), ok, bad: Boolean(raw) && !ok, why: f.why };
  });
  return { items, filled: items.filter((i) => i.ok).length, total: items.length };
}

function paintCompleteness() {
  const box = $("#completeness");
  if (!box) return;
  const card = activeCard();
  const values = card
    ? cardValues(card)
    : Object.fromEntries(COMPLETENESS_FIELDS.map((f) => [f.key, fieldValue(f.key)]));
  const { items, filled, total } = completenessOf(values);
  const score = $("#complete-score");
  if (score) score.textContent = `${filled} / ${total}`;
  const fill = $("#complete-fill");
  if (fill) fill.style.width = `${total ? Math.round((filled / total) * 100) : 0}%`;
  const chips = $("#complete-chips");
  if (chips) {
    chips.textContent = "";
    for (const it of items) {
      const cls = `complete__chip ${it.ok ? "is-ok" : it.required ? "is-req" : "is-missing"}`;
      const chip = node("button", cls, `${it.label}${it.bad ? "（待修正）" : ""}`);
      chip.type = "button";
      chip.title = it.why;
      chip.addEventListener("click", () => {
        const el = fieldEls[it.key];
        if (!el) return;
        el.focus();
        el.scrollIntoView({ block: "center", behavior: "smooth" });
      });
      chips.append(chip);
    }
  }
  // 04 区那句「还可以更完整」：只描述当前模块，不是闸门条目，不影响提交。
  const hint = $("#pack-hint");
  if (hint) {
    const missing = items.filter((i) => !i.ok && !i.required);
    if (!card || !missing.length) {
      hint.hidden = true;
      hint.textContent = "";
    } else {
      hint.hidden = false;
      hint.textContent =
        `当前模块还有 ${missing.length} 项建议补充：${missing.map((i) => (i.bad ? `${i.label}（格式待修正）` : i.label)).join("、")}。` +
        "不影响提交——暂时不知道可以留空，收录后社区知情者可以补充完善。";
    }
  }
}

function refreshGate() {
  const list = $("#gate");
  const items = gateItems();
  list.textContent = "";
  for (const item of items) {
    // shown === false 的是「这一步还没到」的状态行（签名要等先选包、人机要等组件加载）。
    // 初始状态下把它们一并列出来，清单就变成一串「还没开始」，看的人得先读五行才知道自己要做三件事。
    // 只影响画哪几行：ready 仍按整份 items 算，按钮的亮灭一个字没动。
    if (item.shown === false) continue;
    // 三档而不是两档：note 那一格不拦提交（它的 ok 为真），但画成 ✓ 就成了「这一项通过了」，
    // 而它讲的是「有一枚被摘出去了」。
    const cls = item.note ? "note" : item.ok ? "pass" : "";
    const li = node("li", cls, item.text);
    list.append(li);
  }
  const ready = items.every((i) => i.ok);
  $$("[data-open-confirm]").forEach((btn) => (btn.disabled = !ready));
  const firstBad = items.find((i) => !i.ok);
  // 底栏那句「全部就绪」必须是真话。清单里那条签名行自己不拦人（ok 为真、按钮照常亮），
  // 但屏幕上还没有一串可抄进签名的东西 —— 这时候说就绪就是把假话写在了最显眼的地方。
  // 所以这里排在 firstBad 之后、成功语之前插一段「还差什么」，enable 条件一个字没动。
  const firstNotShown = firstBad ? null : items.find((i) => i.ok && i.shown === false);
  const blocking = firstBad || firstNotShown;
  // 未验证的人也能填、也能点：底栏直接换成核实身份入口，验证过的人仍走「前往确认」。
  const needAuth = syncDockAuth();
  $("#dock-t").textContent = needAuth
    ? "上传前请先核实身份"
    : blocking
      ? blocking.text
      : "信息已填写，可以确认";
  $("#dock-s").textContent = needAuth
    ? "核实酷安身份后即可继续填写与提交"
    : blocking
      ? "仍有待补项"
      : "点击「去确认」并勾选";
  $("#gate-note").textContent = blocking || firstNotShown ? "请先完成上方内容" : needAuth ? "确认后需核实身份" : "尚未勾选确认";
  if (state.attempted) paintFieldErrors();
  // 身份页那颗「验证并继续」的亮灭与这一处同一口感：都是「还差什么」——
  // 所以挂在 refreshGate 尾巴上，凡是会改这些输入的地方都不必各自记得再叫一次。
  renderIdentityGate();
  // 资料完整度跟着表单一起刷新：所有输入事件都会走 refreshGate。
  paintCompleteness();
}

const FIELD_MSGS = {
  versionCode: (v) => (v ? "必须为整数" : "请填写版本代号（整数，可在 module.prop 中查看）"),
  coolapkUid: (v) => (v ? "4–12 位数字，请勿填写链接" : "请填写你的酷安 UID"),
  // 「来源」与「源码仓库」二选一：空着不在这里报（那是下面 #src-err 那一行的事），
  // 这里只管「填了但形状不对」。
  source: (v) => (v ? "必须是酷安站内链接，例如 https://www.coolapk.com/feed/65432100" : ""),
  repoUrl: (v) => (v ? "必须写成 https://github.com/<owner>/<repo>" : ""),
  // 作者主页两格（契约 §6 第 1 条）：空着合法，所以文案只在「填了」时才有意义。
  // 说的是「个人主页」而不是「链接」—— 这两格最常见的错法就是把帖子或仓库地址粘进来。
  authorCoolapkUrl: (v) => (v ? "必须是作者个人主页，例如 https://www.coolapk.com/u/123456" : ""),
  authorGithubUrl: (v) => (v ? "必须是作者个人主页，例如 https://github.com/octocat" : ""),
  uploader: (v) => (v ? "" : "未能获取昵称，请手动填写"),
  id: (v) => (v ? "" : "请填写模块 ID"),
  name: (v) => (v ? "" : "请填写模块名称"),
  version: (v) => (v ? "" : "请填写版本名"),
};

/**
 * 表单里「选填 + 形状校验」的那几格：值就是归一函数本身。
 * 判据只写这一份 —— 红字、闸门清单、载荷三处都从这里取，谁单独抄一份 `v ? ... : ...` 就会漂成
 * 「红字说行、闸门说不行」。作者主页两格与来源/仓库同一档：空着合法，填错才红。
 */
const OPTIONAL_URL_FIELDS = {
  source: normalizeCoolapkUrl,
  repoUrl: normalizeRepoUrl,
  authorCoolapkUrl: normalizeCoolapkUserUrl,
  authorGithubUrl: normalizeGithubUserUrl,
};

function paintFieldErrors() {
  for (const key of REQUIRED_KEYS) {
    const el = fieldEls[key];
    if (!el) continue;
    const field = el.closest(".field");
    const value = el.value.trim();
    let bad = !value;
    if (value && key === "versionCode") bad = !VERSION_CODE_RE.test(value);
    if (value && key === "coolapkUid") bad = !isCoolapkUid(value);
    field.classList.toggle("is-bad", bad);
    const err = field.querySelector(`[data-err="${key}"]`);
    // 只换文案，可见性交给 .field.is-bad 的 CSS：内联 display 会把这套规则盖掉
    if (err && FIELD_MSGS[key]) err.textContent = FIELD_MSGS[key](value);
  }
  // 这四格单独判：空着不算错（二选一里另一边可能填了；作者主页本来就可选），填了但形状不对才挂红。
  for (const [key, normalize] of Object.entries(OPTIONAL_URL_FIELDS)) {
    const el = fieldEls[key];
    if (!el) continue;
    const value = el.value.trim();
    const field = el.closest(".field");
    field.classList.toggle("is-bad", Boolean(value) && !normalize(value));
    const err = field.querySelector(`[data-err="${key}"]`);
    if (err && FIELD_MSGS[key]) err.textContent = FIELD_MSGS[key](value);
  }
  // 两条都没填：这句话不属于任何一个字段，所以单独一行（.field__err.is-on 才显示）。
  const pairErr = $("#src-err");
  if (pairErr) {
    pairErr.classList.toggle("is-on", !fieldValue("source") && !fieldValue("repoUrl"));
  }
}

/* ------------------------------------------------------ 酷安 UID 核实状态 */

function showUid(tone, chip, title, desc, avatar) {
  const box = $("#uid-check");
  box.hidden = false;
  // 「无会话引导核实身份」那一档动态追加的操作按钮，每次重画状态都先摘掉，
  // 避免切到 checking / verified 后旧按钮还挂在状态行里。
  const oldActions = $("#uid-actions");
  if (oldActions) oldActions.remove();
  box.className = `status${tone === "ok" ? " status--ok" : tone === "warn" ? " status--warn" : ""}`;
  // 核实通过那一下给勾号描边与头像淡入一个触发点：动画全在 CSS 里（.status.is-verified），
  // 这里只负责把类加上/摘掉 —— 别的档位（含 checking 重查）必须摘掉，否则上一次的勾还留着。
  box.classList.toggle("is-verified", tone === "ok");
  const chipEl = $("#uid-chip");
  chipEl.textContent = chip;
  chipEl.className = `chip${tone === "bad" ? " chip--bad" : tone === "ok" ? " chip--ok" : tone === "warn" ? " chip--warn" : tone === "idle" ? " chip--idle" : ""}`;
  const img = $("#uid-avatar");
  if (avatar) {
    img.src = secureAvatarUrl(avatar);
    img.hidden = false;
    // 头像的淡入也挂在同一个判据上（.uid__avatar.is-verified），两处必须同步：
    // 勾号动、头像不动就是「验过了但没验过」两种说法。
    img.classList.toggle("is-verified", tone === "ok");
    // 用 onerror 覆盖而不是每次 addEventListener：同一枚 <img> 反复核实会堆一摞旧监听。
    img.onerror = () => {
      img.hidden = true;
    };
  } else {
    img.hidden = true;
    img.classList.remove("is-verified");
    img.removeAttribute("src");
  }
  // 昵称是这一档的身份主体：有昵称就把标题换成昵称（UID 留在同一行的说明里），
  // 各档位的原名仍作为没有昵称时的兜底。
  const nick =
    tone === "ok" && state.uidInfo && state.uidInfo.nickname ? String(state.uidInfo.nickname).trim() : "";
  $("#uid-t").textContent = nick || title;
  $("#uid-d").textContent = desc;
  // 档位切换要看得见换了一档：remove → 强制 reflow → add，动画才会在每次切换时重放。
  box.classList.remove("is-swap");
  void box.offsetWidth;
  box.classList.add("is-swap");
}

// 昵称不是要填的字段，是按 UID 反查回来的结果，所以整行默认藏起来：取到了才出现、只读显示，
// 想改署名只能改 UID —— 这样「UID 是 A、署名写 B」这种组合根本进不了索引。
// 只有一种情况例外：这次没取到昵称。Worker 那边 uploader 空着直接 400，而酷安抖动、核实被运维
// 关掉都不该把真人挡在上传之外，所以这时把同一行放开成可填，并写明是哪一种原因 ——
// 能被任何人复核的锚点从来是 UID，不是这个随便能起的昵称。
const UPLOADER_FALLBACK = {
  not_found: "该 UID 在酷安不存在，未能获取昵称。填写正确后会自动带出；也可先手动填写。",
  unavailable: "本次未能从酷安获取昵称（接口无响应或被限流）。请先手动填写；该昵称将按「上传者自行申报」处理。",
  self_reported: "服务器尚未核实该 UID，无法获取昵称。请先手动填写；该昵称将按「上传者自行申报」处理。",
  off: "服务器尚未接入核实功能，无法获取昵称。请先手动填写；该昵称将按「上传者自行申报」处理。",
  need_session: "先在上方核实身份（90 天免改签名）；也可选择旧的「每次修改签名」方式自动获取昵称，或直接手动填写。",
};

function syncUploaderField() {
  const el = fieldEls.uploader;
  if (!el) return;
  const field = el.closest(".field");
  const row = $("#nick-field");
  const tag = $("#uploader-tag");
  const help = $("#uploader-help");
  // 只认「输入框里这串 UID」反查回来的昵称 —— verified 的结果可能属于上一串数字。
  const nickname =
    state.uidStatus === "verified" &&
    state.uidInfo &&
    state.uidInfo.uid === fieldValue("coolapkUid")
      ? state.uidInfo.nickname
      : "";
  // UID 刚改过、debounce 还没把核实跑完：这时说「需要你填」是假的，正在重查。
  const rechecking = state.uidStatus === "verified" && !nickname;

  if (nickname) {
    el.value = nickname; // 以反查结果为准
    el.dataset.auto = "1";
    el.readOnly = true;
    field.classList.add("is-pre");
    // 昵称已经进了绿色核实卡（showUid 拿 state.uidInfo.nickname 当标题），这一整行收起来：
    // 同一个名字在一屏出现两次，读者只会猜哪个才是署名。
    if (row) row.hidden = true;
    if (tag) tag.textContent = "已从酷安获取";
    if (help) help.textContent = "";
    return;
  }

  el.readOnly = false;
  field.classList.remove("is-pre");
  // 只要现在没有反查到的昵称，上一个 UID 带出来的那份就必须消失 —— 放在藏行之前，
  // 因为「正在查」的时候也能提交（核实没接 / 酷安抖动都不该拦人），清空晚一步就漏进索引。手填的不动。
  if (el.dataset.auto === "1") {
    el.value = "";
    delete el.dataset.auto;
  }
  // 还没填 / 正在查 / 形状不对：这一行没有可说的，别占位
  if (state.uidStatus === "idle" || state.uidStatus === "checking" || state.uidStatus === "invalid") {
    if (row) row.hidden = true;
    return;
  }
  if (row) row.hidden = false;
  if (tag) tag.textContent = rechecking ? "正在重新核实" : "手动填写";
  if (help)
    help.textContent = rechecking
      ? "UID 已更改，上一账号的昵称不可沿用，请等待新的核实结果。"
      : UPLOADER_FALLBACK[state.uidStatus] || "本次未能获取昵称，请手动填写。";
}

/**
 * 这一套的签名来源：每一枚的 (模块 ID, 整包 sha256)，加那一枚共用的一次性随机段。
 * 被 recorded 摘出去的、以及这一次已经提交掉的那些都不在这里：它们不进 manifest，
 * 让它们留在集合里等于骗人抄一串永远用不上的字符 —— 而 v2 那一串绑的就是「这套的全集」，
 * 多一枚、少一枚算出来的都是另一个前缀（§15）。
 * 当前卡读视图（用户刚敲的那一下就是它的值），其余读它自己那张卡的快照。
 */
function proofTargets() {
  const out = [];
  const cur = activeCard();
  for (const card of submitTargets()) {
    const live = card === cur;
    const id = live ? fieldValue("id") : cardValues(card).id;
    const zipSha = live ? state.zipSha : card.zipSha;
    out.push({ card, id, zipSha, live });
  }
  return out;
}

/** 这一套现在能不能算出签名：每一枚都得有 id 与整包哈希，少一枚都算不出那一串。 */
function setSources() {
  const targets = proofTargets();
  return {
    targets,
    items: targets.map((t) => ({ id: t.id, zipSha: t.zipSha })),
    incomplete: targets.filter((t) => !t.id || !SHA256_HEX_RE.test(String(t.zipSha || ""))),
    nonce: state.nonce,
  };
}

// 派生显示：签名 = sha256("sukisu-proof-v2:" + 规范串) 前 12 位 + "-" + 那一枚随机段，
// 每次都在这里现算整套的来源，屏幕上那一串永远跟着队列里当前这几枚的 id 与字节走 ——
// 缓存派生值迟早和来源脱钩，而「换了包还拿着旧签名抄」正是这条闸要封死的那件事。
// v2 的规范串按 **id 升序（同 id 再按整包哈希升序）**排，与用户选的次序无关（§15）：
// 前端按选的次序、Worker 按 multipart 到达的次序，两边不同序就会算出两个前缀，
// 而「对不上」在那条闸里读起来跟「你不是本人」一模一样。
async function renderProof() {
  const box = $("#proof-field");
  const id = fieldValue("id");
  const zipSha = state.zipSha;
  const nonce = state.nonce;
  const set = setSources();
  // 走会话凭据的那一次上传不需要改签名 —— 这一整格收起（连同它上面那句「去酷安改签名」）。
  // 判据与核实那一步同一份：会话属于输入框里这串 UID，就别让人白抄一次签名。
  if (sessionFor(fieldValue("coolapkUid"))) {
    box.hidden = true;
    $("#proof-cap").textContent = "";
    $("#proof-list").textContent = "";
    return;
  }
  if (!nonce || !set.targets.length) {
    // 随机段来自 UID 核实，没有它就没有任何一串；整套是空的也没有可绑的东西。整格收起。
    box.hidden = true;
    $("#proof-cap").textContent = "";
    return;
  }
  if (!id || !zipSha) {
    // 当前卡这两个来源少任何一个，就没有属于这一枚的那一份 ⇒ 那一串算不出来。
    // （别的枚齐不齐不影响这一句：签名绑的是全集，少一枚就没有串。）
    if (!set.items.length) {
      box.hidden = true;
      $("#proof-cap").textContent = "";
      return;
    }
  }
  // 来源一动就得当场把那一行抹掉，不等下面 await 回来换串 ——
  // 那几十毫秒里屏幕上挂着一串属于上一个 id / 上一个包的签名，正是这条闸要封死的那件事。
  killStaleProofRows();
  let text = "";
  let bad = "";
  if (set.incomplete.length) {
    // 这一套还没齐：不拿「齐了的那几枚」算一串出来 —— 那一串对不上将要提交的那一套，
    // 用户抄进签名就是白改一次签名，而且提交会撞 sha/集合对不上。
    text = "";
    bad = `本次上传仍有 ${set.incomplete.length} 个模块缺少模块 ID 或校验值（${namesOf(set.incomplete.map((t) => t.card))}）`;
  } else {
    try {
      text = await buildProofStringV2(set.items, nonce);
    } catch (err) {
      // canonicalProofSet 那三条拒绝（空集 / 形状不对的 sha / 同 id 两次）都是客户端可控的输入，
      // 不是内部不可能状态：这里必须把它显示成一句人话，而不是让那一串停在旧值上。
      bad = `本次上传当前无法生成签名：${(err && err.message) || "数据格式不正确"}`;
    }
  }
  // 来源在 await 期间动过都不许贴这一串：连打 id / 连着换包时先发的请求可能后到，
  // 而失败换串（showFailure 里那次重掷）也可能正好落在等待中间（runUidCheck 里同一类竞态踩过一次）。
  const now = setSources();
  if (
    state.nonce !== nonce ||
    now.targets.length !== set.targets.length ||
    now.items.some((it, i) => !set.items[i] || it.id !== set.items[i].id || it.zipSha !== set.items[i].zipSha)
  ) {
    return;
  }
  paintProofs(now, text, bad);
}

/** 那一行记住自己是按哪一套算的：整套的规范串 + 随机段。这两个东西一换，那一行就当场死。 */
function proofSrc(canonical, nonce) {
  return `${canonical}\u0000${nonce}`;
}

function setFingerprint(items, nonce) {
  try {
    return proofSrc(canonicalProofSet(items), nonce);
  } catch {
    // 形状不对时没有「规范串」可记 —— 用不可能等于任何合法来源串的那个值，
    // 于是那一行一定被抹掉，屏幕上不会留一串属于别的集合的签名。
    return "\u0000invalid\u0000";
  }
}

/**
 * 那一行按 data-src 记住自己是按哪一套算出来的；来源一换，那一行当场消失，不等下一次渲染。
 * 被摘出去的枚、已经提交掉的那一套同样在这里当场没 —— 集合一变就是另一串，屏幕上不许留上一串。
 */
function killStaleProofRows() {
  const list = $("#proof-list");
  const set = setSources();
  const src = set.incomplete.length ? "\u0000invalid\u0000" : setFingerprint(set.items, state.nonce);
  for (const row of Array.from(list.children)) {
    if (String(row.dataset.src || "") !== src) row.remove();
  }
}

function paintProofs(set, text, bad) {
  const list = $("#proof-list");
  const box = $("#proof-field");
  list.textContent = "";

  const row = node("div", "proof");
  row.dataset.src = text ? setFingerprint(set.items, state.nonce) : "\u0000invalid\u0000";
  if (text) {
    const code = node("code", "mono proof__txt", text);
    row.append(code);
    const copy = node("button", "btn btn--ghost btn--sm proof__copy", "复制");
    copy.type = "button";
    copy.addEventListener("click", async () => {
      try {
        await navigator.clipboard.writeText(text);
        copy.textContent = "已复制";
      } catch {
        copy.textContent = "无法自动复制，请手动选择";
      }
      setTimeout(() => (copy.textContent = "复制"), 1500);
    });
    row.append(copy);
  } else {
    row.append(node("span", "proof__pending", bad || "本次上传当前无法生成签名。"));
  }
  list.append(row);

  // 签名绑的是这一套的全集 ⇒ 必须把这 N 枚点名出来，否则「这一串顶的是哪几枚」没人知道，
  // 而摘进/摘出一枚就会悄悄换掉屏幕上这一串。
  const roster = node("div", "proof__set");
  roster.append(node("span", "proof__set-k", `此签名覆盖本次上传的 ${set.targets.length} 个模块`));
  for (const t of set.targets) {
    roster.append(node("span", "proof__m", t.id || (t.card.file ? t.card.file.name : "（未填写 ID）")));
  }
  const rec = state.cards.filter((c) => isRecorded(c));
  if (rec.length) roster.append(node("span", "proof__out", `不包含：${namesOf(rec)}`));
  list.append(roster);

  const cap = $("#proof-cap");
  // 容量这一格说现行的事实：一串 19 字符、覆盖整套、与枚数无关（§15 第 4 条把前缀从 8 位扩到 12 位
  // 正是为了这个）。旧那份「一次大约放 3 条、改一次投一枚」的读数是 v1 的账，已经作废 ——
  // 留着它就是让界面在用户已经不需要改 N 次签名的时候继续骗他改 N 次。
  cap.textContent =
    `此签名共 ${text.length || 19} 个字符，覆盖本次上传（${set.targets.length} 个模块）。酷安签名最多 60 个字符。` +
    "签名只需修改一次，整组一次提交。签名绑定本次上传的全部模块：增删模块、修改 ID 或更换安装包都会改变签名，" +
    "需重新填写并保存；若酷安中仍是旧签名，服务端将拒绝。";
  box.hidden = false;
}

/* ------------------------------------------------- 会话凭据（90 天免改签名） */

/**
 * 会话令牌 = 「这个账号已经证明过自己是这个 UID」的一张凭据。
 * 有它的时候，核实那一步不用再打酷安、随机段也不用再发 —— 于是这一次上传根本不需要
 * 让人去改酷安签名。它不替代签名（签名那一串仍然照算照显示），只是把「还要不要改签名」
 * 这一个问题的答案换成「不用」。
 *
 * 三处判据只有一份：state.session.uid === 输入框里那串 UID。别的地方一律读这个判断，
 * 不许各自 `state.session && ...` 半句话 —— 那迟早会漂成「核实说不用、签名那格说要改」。
 */
const SESSION_KEY = "sukisu-session";
/* 会话自检结果缓存：checkSession 每次整页刷新都打一次 Worker，而 90 天令牌在 30 分钟内
   不会突然换人。Task G A3 起从 sessionStorage 挪到 localStorage：同浏览器多个标签页共享一份
   自检结果（令牌本身本就存在 localStorage，不新增暴露面），TTL 从 10 分钟提到 30 分钟；
   退出 / 换令牌 / 401 失效时 clearSession / clearSessionCheck 会一并清掉。 */
const SESSION_CHECK_KEY = "sukisu-session-check";
const SESSION_CHECK_TTL = 30 * 60 * 1000;

function readSessionCheck(token) {
  try {
    const raw = JSON.parse(localStorage.getItem(SESSION_CHECK_KEY) || "null");
    if (!raw || raw.ok !== true || raw.token !== token) return null;
    const at = Number(raw.at) || 0;
    if (!Number.isFinite(at) || Date.now() - at > SESSION_CHECK_TTL) return null;
    return {
      ok: true,
      uid: raw.uid ? String(raw.uid) : "",
      nickname: raw.nickname || "",
      avatar: raw.avatar || "",
      level: raw.level ?? null,
      expiresAt: Number(raw.expiresAt) || 0,
    };
  } catch {
    return null;
  }
}

function writeSessionCheck(token, res) {
  if (!token || !res || !res.ok) return;
  try {
    localStorage.setItem(
      SESSION_CHECK_KEY,
      JSON.stringify({
        at: Date.now(),
        token,
        ok: true,
        uid: res.uid ? String(res.uid) : "",
        nickname: res.nickname || "",
        avatar: res.avatar || "",
        level: res.level ?? null,
        expiresAt: Number(res.expiresAt) || 0,
      })
    );
  } catch {
    // 隐私模式 / 存满：缓存只是省一次请求，失败不影响会话本身。
  }
}

function clearSessionCheck() {
  try {
    localStorage.removeItem(SESSION_CHECK_KEY);
  } catch {
    // 同上
  }
}

/** 会话属于现在输入框里这串 UID 吗。空会话、空输入都算「不属于」。 */
function sessionFor(uid) {
  return Boolean(state.session && uid && state.session.uid === uid);
}

function loadSession() {
  try {
    const raw = localStorage.getItem(SESSION_KEY);
    if (!raw) return null;
    const obj = JSON.parse(raw);
    const token = obj && typeof obj.token === "string" ? obj.token : "";
    if (!/^[0-9a-f]{64}$/.test(token)) return null;
    const expiresAt = Number(obj.expiresAt) || 0;
    // 本地就能判过期：过了期还留着它，页面会先说「90 天内免改签名」再被后端打回来一次。
    if (expiresAt && expiresAt <= Date.now()) return null;
    return { token, expiresAt };
  } catch {
    // localStorage 被禁（隐私模式）/ 存进去的不是 JSON —— 都按「没有会话」处理，别让它把首屏搞崩。
    return null;
  }
}

function saveSession(s) {
  if (!s || !s.token) return;
  try {
    localStorage.setItem(SESSION_KEY, JSON.stringify({ token: s.token, expiresAt: Number(s.expiresAt) || 0 }));
  } catch {
    // 存不进去只是「下次还得改签名」，不该报错给用户看。
  }
  // 刚拿到 / 刷新令牌这一趟不欠 checkSession 一次核验：把已知的整张结果记进
  // 本标签页的缓存，下次刷新在 10 分钟内直接复用。
  writeSessionCheck(s.token, {
    ok: true,
    uid: s.uid || "",
    nickname: s.nickname || "",
    avatar: s.avatar || "",
    level: s.level ?? null,
    expiresAt: Number(s.expiresAt) || 0,
  });
}

/**
 * 收下「这一次提交」带回来的会话令牌。
 *
 * 只在提交成功那一支调：那一支的应答是 `{ ok, pr, modules, session? }`。没有 session 键
 * （后端还没上线这一档、或这一档按策略没发）就什么都不做 —— 页面照旧「每次都要改签名」，
 * 这不是失败，是今天的正常形态。
 *
 * uid / nickname 不从令牌里读：令牌只是一串随机数，后端认回来的是它记着的那个人；
 * 这里填的是**这一次提交用的**那两样（输入框里的 UID 与昵称），与令牌一一对应。
 */
function adoptSession(res) {
  const s = res && res.session;
  if (!s || typeof s.token !== "string" || !/^[0-9a-f]{64}$/.test(s.token)) return;
  const uid = fieldValue("coolapkUid");
  if (!uid) return;
  state.session = {
    token: s.token,
    uid,
    nickname: fieldValue("uploader") || (state.uidInfo && state.uidInfo.nickname) || "",
    avatar: (state.uidInfo && state.uidInfo.avatar) || "",
    expiresAt: Number(s.expiresAt) || 0,
  };
  // 后端刚给了令牌 = 这一刻起这趟浏览器算「已验证」，闸要跟着开（否则下次刷新还会被送回来）。
  state.auth = "in";
  saveSession(state.session);
  paintSession();
  // 登录成功：点赞回填重新开始（未登录、或上一轮撞上端点未部署时它已经收手了）。
  armLikeBackfill();
  // 会话一到手，「我的模块」当场可以问了 —— 刚提交成功的人正是最想看见自己那几枚的人。
  loadMine();
  // 会话一到手，签名那一格当场收起（renderProof 的判据就是 sessionFor），清单也要跟着改口。
  renderProof();
  refreshGate();
}

function clearSession() {
  state.session = null;
  // 清单一并作废：它属于刚才那串令牌。留着的话，下一个人验证完会在 paintMine 之前
  // 先看见上一个人的模块 —— asked 为空正好让 loadMine 重问一次。
  state.mine = { asked: "", rows: [], degraded: false, loading: false };
  clearSessionCheck();
  // 退出 / 会话失效后，「旧签名方式」的显式选择也作废：新身份默认重新引导核实身份（90 天）。
  uidLegacyMode = false;
  try {
    localStorage.removeItem(SESSION_KEY);
    // UID 核实结果缓存（昵称/头像）也是上一个身份留下的：退出 / 换号后一并清掉。
    sessionStorage.removeItem(UID_CHECK_CACHE_KEY);
  } catch {
    // 同上：清不掉本地那份也只是下次多改一次签名。
  }
  // 共建叠加层属于刚才那个人 / 那串令牌：换人或退出后不再把旧叠加套到新索引上。
  editEffectiveByModule.clear();
  editView.data = null;
}

/* ---------------------------------------------------- 顶栏：那个人与他的菜单 */

/**
 * 顶栏右上角那一个人：验证过之后露出头像 + 昵称，点开是「上传记录 / 退出」。
 *
 * 读的是 state.session，不是输入框里那串 UID：这个控件回答的是「这张浏览器上现在是谁」，
 * 而身份页那一格输入框是**草稿** —— 让草稿决定顶栏显示谁，一改输入框头像就跟着换人。
 */
function paintWho() {
  const box = $("#who");
  if (!box) return;
  const s = state.session;
  // pending 时不露：此刻还不知道这串令牌算不算数，先露头像等于替后端答应了。
  const on = state.auth === "in" && Boolean(s && s.token);
  box.hidden = !on;
  // 登录胶囊（头像 + 昵称）出现或消失会改变顶栏留给导航的宽度：立刻重排一次。
  layoutNav();
  if (!on) {
    closeWhoMenu();
    return;
  }
  const pending = Boolean(s.transient);
  const mono = $("#who-mono");
  if (mono) mono.textContent = (s.nickname || s.uid || (pending ? "…" : "?")).trim().slice(0, 1).toUpperCase();
  const name = $("#who-name");
  if (name) name.textContent = pending ? "待确认" : s.nickname || (s.uid ? `UID ${s.uid}` : "已验证");
  const avatar = $("#who-avatar");
  const src = secureAvatarUrl(s.avatar || "");
  if (avatar) {
    if (src) {
      avatar.hidden = false;
      if (avatar.getAttribute("src") !== src) avatar.setAttribute("src", src);
      // 头像取自酷安那边，跨域加载失败是常态之一：退回「首字」那一枚，别留一个破图标。
      avatar.onerror = () => {
        avatar.hidden = true;
        if (mono) mono.hidden = false;
      };
      if (mono) mono.hidden = true;
    } else {
      avatar.hidden = true;
      if (mono) mono.hidden = false;
    }
  }
  const btn = $("#who-btn");
  if (btn)
    btn.setAttribute(
      "aria-label",
      pending ? "会话待确认，打开菜单" : `已登录：${s.nickname || s.uid || "已验证"}，打开菜单`
    );
}

function closeWhoMenu() {
  const menu = $("#who-menu");
  const btn = $("#who-btn");
  if (menu) menu.hidden = true;
  if (btn) btn.setAttribute("aria-expanded", "false");
}

function toggleWhoMenu(open) {
  const menu = $("#who-menu");
  const btn = $("#who-btn");
  if (!menu) return;
  const want = open === undefined ? menu.hidden : Boolean(open);
  menu.hidden = !want;
  if (btn) btn.setAttribute("aria-expanded", want ? "true" : "false");
  if (want) {
    const first = menu.querySelector(".who__item");
    if (first) first.focus();
  }
}

/** 菜单是浮层：点外面 / 按 Esc 都得收起来，否则它会一直压着下面的按钮。 */
function bindWho() {
  const btn = $("#who-btn");
  if (btn) {
    btn.addEventListener("click", (e) => {
      e.stopPropagation();
      toggleWhoMenu();
    });
  }
  document.addEventListener("click", (e) => {
    const box = $("#who");
    if (box && !box.hidden && !box.contains(e.target)) closeWhoMenu();
  });
  document.addEventListener("keydown", (e) => {
    if (e.key !== "Escape") return;
    const menu = $("#who-menu");
    if (!menu || menu.hidden) return;
    closeWhoMenu();
    const b = $("#who-btn");
    if (b) b.focus();
  });
  // 「上传记录」点了就收起浮层（跳转本身由 hash 完成）。
  const records = $("#who-records");
  if (records) records.addEventListener("click", () => closeWhoMenu());
}

/* ----------------------------------------- 顶栏导航：管理器下载 + 「⋯」溢出折叠 */

/* —— 管理器下载 ——
   顶栏的「管理器下载」要直达本仓库最新 Release 里的管理器 APK。
   Release 的资产名带着版本号（如 SukiSU_mod_41151-release.apk），写死不了直链，
   所以这里向 GitHub API 问一次 releases/latest，取其中第一个 .apk 资产；
   问不到（限流、断网）就老老实实退回 Release 页面，由用户自己点，不伪造直链。 */

const MANAGER_APK_CACHE_KEY = "sukisu-manager-apk";
const MANAGER_APK_CACHE_TTL = 10 * 60 * 1000;
const MANAGER_API_TIMEOUT_MS = 4000;

// 原始 GitHub 资产地址（不裹镜像）；链接上屏时再按「国内镜像」开关决定是否走镜像。
let managerApkRaw = "";
let managerApkLookup = null;

function readRememberedManagerApk() {
  try {
    const raw = sessionStorage.getItem(MANAGER_APK_CACHE_KEY);
    if (!raw) return "";
    const saved = JSON.parse(raw);
    if (!saved || typeof saved.url !== "string" || !saved.url) return "";
    if (Date.now() - Number(saved.at) > MANAGER_APK_CACHE_TTL) return "";
    return saved.url;
  } catch {
    return ""; // 隐私模式下 sessionStorage 会抛，当作没缓存
  }
}

function rememberManagerApk(url) {
  try {
    sessionStorage.setItem(MANAGER_APK_CACHE_KEY, JSON.stringify({ url, at: Date.now() }));
  } catch {
    /* 存不下只影响下一次点击要不要再问 API */
  }
}

/** 解析最新 Release 里的 APK 直链；一次会话里只问一次，失败返回空串。 */
function lookupManagerApk() {
  if (managerApkLookup) return managerApkLookup;
  managerApkLookup = (async () => {
    const remembered = safeUrl(readRememberedManagerApk());
    if (remembered) {
      managerApkRaw = remembered;
      return managerApkRaw;
    }
    const repo = String(CONFIG.MANAGER_REPO || "").trim();
    if (!repo) return "";
    const ctrl = new AbortController();
    const timer = setTimeout(() => ctrl.abort(), MANAGER_API_TIMEOUT_MS);
    try {
      const res = await fetch(`https://api.github.com/repos/${repo}/releases/latest`, {
        headers: { Accept: "application/vnd.github+json" },
        signal: ctrl.signal,
      });
      if (!res.ok) return "";
      const data = await res.json();
      const assets = data && Array.isArray(data.assets) ? data.assets : [];
      const apk = assets.find(
        (a) =>
          a &&
          typeof a.name === "string" &&
          /\.apk$/i.test(a.name) &&
          typeof a.browser_download_url === "string" &&
          a.browser_download_url
      );
      if (!apk) return "";
      const raw = safeUrl(apk.browser_download_url);
      if (!raw) return "";
      managerApkRaw = raw;
      rememberManagerApk(managerApkRaw);
      return managerApkRaw;
    } catch {
      return "";
    } finally {
      clearTimeout(timer);
    }
  })();
  return managerApkLookup;
}

function managerReleaseFallback() {
  return safeUrl(
    String(CONFIG.MANAGER_RELEASE_PAGE || "").trim() ||
      "https://github.com/yufeng-liang/TsukiSU/releases/latest"
  );
}

/** 把解析结果（或 Release 页兜底）写到每一枚「管理器下载」链接上（含浮层菜单里的镜像项）。 */
function syncManagerLinks() {
  const target = (managerApkRaw && mirrorDownloadUrl(managerApkRaw)) || managerReleaseFallback();
  if (!target) return;
  $$("a[data-manager-download]").forEach((a) => {
    if (a.getAttribute("href") !== target) a.setAttribute("href", target);
  });
}

function bindManagerDownload() {
  // 顶栏改为直达仓库主页后不再有下载链接：没有目标就不去请求 GitHub API。
  if (!document.querySelector("a[data-manager-download]")) return;
  syncManagerLinks();
  // 链接解析不阻塞首屏：解析到了把 href 换成 APK 直链，没解析到就继续指向 Release 页。
  lookupManagerApk().then(() => syncManagerLinks());
  document.addEventListener("click", (e) => {
    const target = e.target instanceof Element ? e.target.closest("a[data-manager-download]") : null;
    if (!target) return;
    // 已经拿到直链：链接的 href 就是它，让浏览器按普通链接走。
    if (managerApkRaw) {
      syncManagerLinks();
      return;
    }
    // 带修饰键 / 中键的点击照浏览器默认行为（新标签打开 Release 页）。
    if (e.defaultPrevented || e.button !== 0 || e.metaKey || e.ctrlKey || e.shiftKey || e.altKey)
      return;
    // 还在解析（或解析失败）：等它一下，拿到直链就跳直链，拿不到就跳 Release 页。
    e.preventDefault();
    if (document.querySelector("a[data-manager-download].is-busy")) return; // 连点不重复排队
    closeNavMenu();
    // 解析期间给个忙碌态：不然被墙的 api.github.com 超时前这几秒看起来像点不动。
    const links = $$("a[data-manager-download]");
    links.forEach((a) => {
      a.classList.add("is-busy");
      a.setAttribute("aria-busy", "true");
    });
    lookupManagerApk().then((raw) => {
      links.forEach((a) => {
        a.classList.remove("is-busy");
        a.removeAttribute("aria-busy");
      });
      syncManagerLinks();
      const target = (raw && mirrorDownloadUrl(raw)) || managerReleaseFallback();
      if (target) window.location.href = target;
    });
  });
}

/* —— 窄屏溢出折叠 ——
   只在手机档（≤760px，顶栏被锁成不许换行的一条横线）才折叠：
   导航项摊不开时把末尾放不下的几项收进「⋯」按钮，点开是浮层菜单。
   桌面档（>760px）宽度够用，一律全部平铺、绝不出现三个点；窗口再窄也交给
   顶栏既有的 flex-wrap 换行行为。折叠与否按当时的实际宽度量出来，不写死断点。 */

const NAV_COLLAPSE_MQ = "(max-width: 760px)";

function closeNavMenu() {
  const menu = $("#nav-menu");
  const btn = $("#nav-more");
  if (menu) {
    menu.hidden = true;
    menu.style.transform = "";
  }
  if (btn) btn.setAttribute("aria-expanded", "false");
}

/**
 * 浮层按 .nav-wrap 右对齐；顶栏窄（或登录胶囊把导航挤到左边）时它会伸出视口左侧。
 * 展开后按视口再夹一次：左/右至少留 8px，用 transform 平移，不改定位基准。
 */
function clampNavMenuToViewport() {
  const menu = $("#nav-menu");
  if (!menu || menu.hidden) return;
  menu.style.transform = "";
  const rect = menu.getBoundingClientRect();
  const margin = 8;
  let dx = 0;
  if (rect.left < margin) dx = margin - rect.left;
  else if (rect.right > window.innerWidth - margin) dx = window.innerWidth - margin - rect.right;
  if (dx) menu.style.transform = `translateX(${Math.round(dx)}px)`;
}

function toggleNavMenu(open) {
  const menu = $("#nav-menu");
  const btn = $("#nav-more");
  if (!menu || !btn) return;
  const want = open === undefined ? menu.hidden : Boolean(open);
  if (want && !menu.querySelector(".nav__menu-item")) return; // 没有可收起的项就别弹空壳
  menu.hidden = !want;
  btn.setAttribute("aria-expanded", want ? "true" : "false");
  if (want) {
    clampNavMenuToViewport();
    const first = menu.querySelector(".nav__menu-item");
    if (first) first.focus();
  } else {
    menu.style.transform = "";
  }
}

function renderNavMenu(collapsed) {
  const menu = $("#nav-menu");
  if (!menu) return;
  menu.textContent = "";
  menu.style.transform = "";
  // 被收起的项逐个克隆成菜单项：href / 文本 / 当前页高亮都从原项照抄，
  // 「管理器下载」那条带上 data-manager-download，下载点击处理器对两者一视同仁。
  collapsed.forEach((src) => {
    const item = document.createElement("a");
    item.className = "nav__menu-item";
    item.setAttribute("role", "menuitem");
    const href = src.getAttribute("href");
    if (href) item.setAttribute("href", href);
    if (src.hasAttribute("data-manager-download")) item.setAttribute("data-manager-download", "");
    if (src.hasAttribute("aria-current")) item.setAttribute("aria-current", src.getAttribute("aria-current"));
    item.textContent = src.textContent;
    menu.append(item);
  });
  menu.hidden = true;
}

function layoutNav() {
  const nav = $("#nav");
  const more = $("#nav-more");
  const menu = $("#nav-menu");
  if (!nav || !more || !menu) return;
  const links = $$(".nav > a");
  if (!links.length) return;
  closeNavMenu();
  // 桌面档不折叠：全部平铺，按钮收起（桌面顶栏宽度足够，也不该出现三个点）。
  if (!window.matchMedia(NAV_COLLAPSE_MQ).matches) {
    links.forEach((a) => {
      a.hidden = false;
    });
    more.hidden = true;
    renderNavMenu([]);
    return;
  }
  const wrap = nav.closest(".nav-wrap");
  // 先把所有项摊开、按钮收起，并临时放开 .nav-wrap 的收缩：
  // 此时 flex 把导航压到的宽度，就是顶栏（扣掉品牌、主题开关、登录胶囊）留给导航的预算。
  if (wrap) wrap.classList.add("is-measuring");
  links.forEach((a) => {
    a.hidden = false;
  });
  more.hidden = true;
  const cs = getComputedStyle(nav);
  const gap = parseFloat(cs.columnGap || cs.gap) || 0;
  const widths = links.map((a) => a.getBoundingClientRect().width);
  const full = widths.reduce((sum, w) => sum + w, 0) + gap * (links.length - 1);
  const budget = nav.getBoundingClientRect().width;
  // 去掉量宽状态：之后 .nav-wrap 按内容宽（flex: none）排版，不再被压窄。
  if (wrap) wrap.classList.remove("is-measuring");
  if (full <= budget - 0.5) {
    renderNavMenu([]);
    return;
  }
  more.hidden = false;
  const moreW = more.getBoundingClientRect().width;
  // 从头贪心保留尽量多的前缀：前 k 项 + 「⋯」 = 前 k 项宽度 + k 个间距 + 按钮宽度。
  // 留 0.5px 余量，避免四舍五入后刚好顶出顶栏。
  let k = 0;
  let used = 0;
  for (let i = 0; i < links.length; i++) {
    const need = used + widths[i] + (i + 1) * gap + moreW;
    if (need > budget - 0.5) break;
    used += widths[i];
    k = i + 1;
  }
  links.forEach((a, i) => {
    a.hidden = i >= k;
  });
  renderNavMenu(links.slice(k));
}

function bindNavOverflow() {
  const more = $("#nav-more");
  if (more) {
    more.addEventListener("click", (e) => {
      e.stopPropagation();
      toggleNavMenu();
    });
  }
  document.addEventListener("click", (e) => {
    const menu = $("#nav-menu");
    if (!menu || menu.hidden) return;
    if (!(e.target instanceof Element)) return;
    // 点在浮层里（菜单项自身）或「⋯」按钮上：交给各自的处理器，不在这里提前收
    if (menu.contains(e.target)) return;
    if (more && more.contains(e.target)) return;
    closeNavMenu();
  });
  document.addEventListener("keydown", (e) => {
    if (e.key !== "Escape") return;
    const menu = $("#nav-menu");
    if (!menu || menu.hidden) return;
    closeNavMenu();
    if (more && !more.hidden) more.focus();
  });
  // 菜单项点了就收起浮层（跳转本身由 href / 下载处理器完成）。
  document.addEventListener("click", (e) => {
    const menu = $("#nav-menu");
    if (!menu || menu.hidden || !(e.target instanceof Element)) return;
    if (menu.contains(e.target)) closeNavMenu();
  });
  // 窗口变宽变窄、字体加载完、滚动条出现都可能改变可用宽度：合并到一帧里重排。
  let raf = 0;
  const queue = () => {
    if (raf) return;
    raf = requestAnimationFrame(() => {
      raf = 0;
      layoutNav();
    });
  };
  window.addEventListener("resize", queue);
  // 跨过 760px 这条档位线（手机 ↔ 桌面）也要立刻重排：桌面不能残留三个点。
  const collapseMq = window.matchMedia(NAV_COLLAPSE_MQ);
  if (collapseMq.addEventListener) collapseMq.addEventListener("change", queue);
  else if (collapseMq.addListener) collapseMq.addListener(queue); // 老 WebView 兜底
  if (document.fonts && document.fonts.ready) document.fonts.ready.then(queue);
  if (typeof ResizeObserver !== "undefined") {
    const header = document.querySelector(".bezel__in");
    if (header) new ResizeObserver(queue).observe(header);
  }
}

/** 底栏的身份态：未核实前只引导去核实身份，核实后再换回「前往确认」。 */
function syncDockAuth() {
  const needAuth = state.auth !== "in";
  const confirm = $("#dock-confirm");
  const auth = $("#dock-auth");
  if (confirm) confirm.hidden = needAuth;
  if (auth) auth.hidden = !needAuth;
  if (needAuth) {
    const t = $("#dock-t");
    const s = $("#dock-s");
    if (t) t.textContent = "上传前请先核实身份";
    if (s) s.textContent = "核实酷安身份后即可继续填写与提交";
  }
  return needAuth;
}

/** 身份闸的加载态：pending 时把上传表单整个藏起来，只留那一行字。 */
function paintAuth() {
  const pending = state.auth === "pending";
  const form = $("#form");
  if (form) form.hidden = pending;
  const wait = $("#auth-wait");
  if (wait) wait.hidden = !pending;
  // 身份提示条：验证过就不必再提；还在问会话的时候也不闪。
  const bar = $("#authbar");
  if (bar) bar.hidden = pending || state.auth === "in";
  syncDockAuth();
}

/** 会话条：只在真有会话、且它属于输入框里这串 UID 时出现。 */
function paintSession() {
  const bar = $("#session-bar");
  const uid = fieldValue("coolapkUid");
  const pending = Boolean(state.session && state.session.transient);
  const on = sessionFor(uid) || pending;
  if (bar) {
    bar.hidden = !on;
    if (on) {
      const t = $("#session-t");
      const d = $("#session-d");
      if (pending) {
        // 瞬态失败（断网 / 超时 / 5xx）：令牌原封保留，但身份信息这次没问到 —— 明说「待确认」。
        if (t) t.textContent = "已登录（待确认）";
        if (d) d.textContent = "暂时无法向服务端确认这串凭据（网络或服务异常），已保留本地登录状态；稍后刷新会重新确认。";
      } else {
        if (t) t.textContent = `已登录：${state.session.nickname || uid}`;
        if (d) d.textContent = "90 天内再次上传无需修改签名。更换账号请点「退出当前身份」。";
      }
    }
  }
  paintWho();
}

/**
 * 页面启动时问一次：本地那串令牌还有效吗。
 *
 * 这个函数**不抛错**（checkSession 已经把网络/超时/非 JSON 都归到 ok:false）：
 * 后端抖一下就抛，等于让一次与用户无关的刷新把整个上传页按成红的 ——
 * 失效方向必须是「按没会话处理」，多抄一次签名只是麻烦，把能用的页面报成坏的是骗人。
 *
 * 但「这一次按没会话处理」与「把令牌销毁」是两件事。checkSession 的 transient 档说的就是
 * 前一种：断网、超时、5xx、读不懂的应答 —— 那一次只是没问到答案，令牌本身可能好得很。
 * 只有非 transient（服务端明确说这串不能用）才 clearSession；transient 时只把会话条藏起来，
 * localStorage 里那份原封不动留着，等下一次刷新再问。
 */
async function refreshSession() {
  const saved = loadSession();
  if (!saved) {
    // 本地没有可用的串（没有 / 形状不对 / 已过期）：直接判「没验证」，闸会把上传页送去身份页。
    state.auth = "out";
    paintSession();
    paintMine();
    renderRoute();
    return;
  }
  // 30 分钟内刚核过这张令牌就不再打 /session/check；缓存存 localStorage，同一浏览器多标签共享。
  // 退出 / 换令牌 / 服务端明确判失效时缓存会被清，所以不会把上一张令牌的结果套到新令牌上。
  const cachedCheck = readSessionCheck(saved.token);
  const res = cachedCheck || (await checkSession(saved.token));
  if (!res || !res.ok) {
    // 「问不到答案」那一档（断网 / 超时 / 5xx / 非 JSON）与「服务端看了并拒了」必须分开：
    // 前者一次抖动就销毁 90 天令牌，比让用户多改一次签名贵得多。
    const transient = Boolean(res && res.transient);
    // 只有服务端明确说了「不认这串」才清本地 —— 这一行的形状被 selftest 钉住，别拆成块。
    if (!res || !res.transient) clearSession();
    if (transient) {
      // 按「还是已登录」撑住：uid / 昵称 / 头像这一档拿不到，先按本地那串把闸撑起来。
      state.session = {
        token: saved.token,
        uid: "",
        nickname: "",
        avatar: "",
        level: null,
        expiresAt: saved.expiresAt,
        // 「这串令牌还没被服务端确认」：顶栏与会话条据此说「待确认」，不冒充已验证。
        transient: true,
      };
      state.auth = "in";
    } else {
      // 服务端看了这串并拒了：判「没验证」，地址由闸收敛到身份页。
      state.auth = "out";
    }
    paintSession();
    paintMine();
    refreshGate();
    renderRoute();
    return;
  }
  state.auth = "in";
  state.session = {
    token: saved.token,
    uid: res.uid ? String(res.uid) : "",
    nickname: res.nickname || "",
    avatar: res.avatar || "",
    level: res.level,
    expiresAt: res.expiresAt || saved.expiresAt,
  };
  if (!cachedCheck) writeSessionCheck(saved.token, res);
  // 会话刚被服务端认下来：上一轮「端点没部署」的判断作废，点赞回填重新开始。
  armLikeBackfill();
  // 把 UID 填进表单并派发 input：核实那一步会走 session 那条近路（见 runUidCheck），
  // 也就是「一次上传一份署名」那两格仍然有值可读 —— 提交载荷里的 coolapkUid 就是它。
  const el = fieldEls.coolapkUid;
  if (el && state.session.uid && !el.value.trim()) {
    el.value = state.session.uid;
    el.dispatchEvent(new Event("input", { bubbles: true }));
  }
  paintSession();
  refreshGate();
  // 已经有会话了：身份页不必再看（renderRoute 会把 #/identity 收敛到 #/submit）。
  // 「我的模块」不再在这里顺手拉：只有真的进入 #/records 才问（renderRoute 会调 loadMine），
  // 否则每个已登录访客打开上传页 / 说明页都白花一次 Worker 请求。
  renderRoute();
}

/**
 * 退出验证：注销令牌（幂等，失败也照样清本地）+ 把 UID 一起清掉，回到「每次改签名」那一档。
 *
 * 判「退出成功」不认网络：令牌注销那一发只是让服务端也忘掉这串，退不出去也要退 ——
 * 本地那份留着才是真问题（下次刷新又会自称「已验证」，而顶栏还会挂着别人的昵称）。
 */
async function logout() {
  const token = state.session ? state.session.token : "";
  if (token) {
    try {
      await revokeSession(token);
    } catch {
      // 注销失败照样往下走：本地这份必须清掉，见上面的注释。
    }
  }
  clearSession();
  state.auth = "out";
  state.idError = "";
  const el = fieldEls.coolapkUid;
  if (el) {
    el.value = "";
    el.dispatchEvent(new Event("input", { bubbles: true }));
  }
  closeWhoMenu();
  // 上一轮随机段跟着上一个人一起作废：下一个人拿到的是新的一串。
  if (state.nonce) setNonce(makeNonce());
  paintSession();
  // 退出验证 = 换人：确认层那一枚勾是上一个人点过的，跟着一起复原，
  // 别让下一个人一进确认层就看见「我已知晓」已经勾好（openConfirm 故意不清零，见那里的注释）。
  const ack = $("#ck-confirm");
  if (ack) ack.checked = false;
  const goBtn = $("#confirm-go");
  if (goBtn) goBtn.disabled = true;
  // 立刻收起来，不等 runUidCheck 那 500ms 的防抖 —— 退出验证之后还挂着自己的模块清单，
  // 是那种「看起来已经退出了其实没有」的界面。
  paintMine();
  renderProof();
  refreshGate();
  // 地址先落地再画：闸看到 auth=out 会把 #/submit 与 #/records 都收敛到身份页。
  if (location.hash !== "#/identity") history.replaceState(null, "", "#/identity");
  renderRoute();
}

function bindSession() {
  const forget = $("#session-forget");
  if (!forget) return;
  forget.addEventListener("click", async () => {
    forget.disabled = true;
    try {
      await logout();
    } finally {
      forget.disabled = false;
    }
  });
}

/* ------------------------------------------------- 我的模块（GET /mine，契约 §4.2） */

/**
 * 这一格是**便利**，不是闸 —— 这条原则决定了下面每一处「出错怎么办」：
 * 读不到索引（degraded）、令牌失效、清单为空，全都只是「这一格没东西可看」，
 * 绝不许弹错、绝不许挡住首投。首投的人根本不该知道这里有这么一格。
 *
 * 反过来，只要后端说了话就照实说：degraded 时清单可能不全，这一句必须写出来 ——
 * 「你确实没有模块」与「这次没读到索引」是两件完全不同的事，混成一句就是拿一次索引抖动
 * 去骗用户说他没投过东西。
 */
function paintMine() {
  // 记录页那一格空态跟着这一条线走：清单的三种「没东西」由它说清，别处不再各判一次。
  paintRecords();
  const bar = $("#mine-bar");
  if (!bar) return;
  const uid = fieldValue("coolapkUid");
  const mine = state.mine;
  // 会话成立（属于输入框这个人）才有资格看这一格；loading 时也先占位，避免闪一下才出现。
  const show = sessionFor(uid) && (mine.loading || mine.rows.length > 0 || mine.degraded);
  if (!show) {
    bar.hidden = true;
    // 藏起来也要把内容清掉：退出验证之后 state.mine 已经重置，DOM 里却还留着上一个人的模块名。
    // 现在它们是 hidden 的，但任何一处「只切 hidden」的将来改动都会把别人的清单露出来 —— 不留这个雷。
    const stale = $("#mine-list");
    if (stale) stale.textContent = "";
    const staleNote = $("#mine-note");
    if (staleNote) staleNote.textContent = "";
    const staleN = $("#mine-n");
    if (staleN) staleN.textContent = "";
    return;
  }
  bar.hidden = false;
  const n = $("#mine-n");
  if (n) n.textContent = mine.loading ? "正在读取…" : mine.rows.length ? `${mine.rows.length} 个已收录` : "";
  const list = $("#mine-list");
  if (list) {
    list.textContent = "";
    for (const row of mine.rows) list.append(mineRow(row));
  }
  const note = $("#mine-note");
  if (note) {
    if (mine.loading) note.textContent = "";
    else if (mine.degraded) note.textContent = "本次未能读取模块商店，清单可能不完整；不影响继续上传。";
    else if (mine.rows.length)
      note.textContent =
        "点击「上传更新版」将自动填入信息、版本代号加 1，随后选择安装包。";
    else note.textContent = "";
  }
}

function mineRow(row) {
  const li = node("li", "mine__row");
  const head = node("div", "mine__head");
  head.append(node("span", "mine__id", row.id));
  // 模块名是记录页最想先看到的那一格：没有它，一行「abcdef12」认不出是哪一枚。
  if (row.name) head.append(node("span", "mine__name", row.name));
  if (row.prerelease === true) head.append(node("span", "chip chip--pre", "预发布"));
  li.append(head);
  const bits = [];
  bits.push(
    row.version ? `线上版本 v${row.version}${row.versionCode ? `（版本代号 ${row.versionCode}）` : ""}` : "当前收录版本未知"
  );
  // 历史版本、提交时间、PR 链接：后端回来了才显示，没有就一个字都不编。
  if (Array.isArray(row.versions) && row.versions.length) bits.push(`已上传版本 ${row.versions.join(" / ")}`);
  // 最近提交时间：后端给的是 time（毫秒数字，与 App 端同一口径）；老字段 submittedAt（字符串）也认。
  const submitted = row.time > 0 ? formatEditTime(row.time) : row.submittedAt || "";
  if (submitted) bits.push(`最近提交 ${submitted}`);
  li.append(node("span", "mine__meta", bits.join(" · ")));
  const pr = row.pr ? safeUrl(row.pr) : "";
  if (pr) {
    const link = node("a", "mine__link", "查看本次审核");
    link.href = pr;
    link.target = "_blank";
    link.rel = "noopener noreferrer";
    li.append(link);
  }
  const go = node("button", "mine__go", "上传新版本");
  go.type = "button";
  go.setAttribute("aria-label", `为 ${row.id} 上传新版本`);
  go.addEventListener("click", () => {
    // 复用上传页那条「为已收录模块挑新版」的路：ID / 名称 / 作者 / 来源预填、版本号 +1。
    prefillFromMine(row);
    if (location.hash !== "#/submit") history.replaceState(null, "", "#/submit");
    renderRoute();
  });
  li.append(go);
  return li;
}

/**
 * 去问一次清单。同一串令牌只问一次：refreshSession 与提交成功都会叫到这里，
 * 每次都问等于每回一次页面就打一次网络。`asked` 记的是**哪一串令牌**问过，
 * 不是「问过没有」—— 换号换令牌之后必须重问，否则会把上一个人的清单摆给下一个人看。
 */
async function loadMine() {
  const token = state.session ? state.session.token : "";
  if (!token) {
    state.mine = { asked: "", rows: [], degraded: false, loading: false };
    paintMine();
    return;
  }
  if (state.mine.asked === token) {
    paintMine();
    return;
  }
  state.mine.asked = token;
  state.mine.loading = true;
  paintMine();
  let res = null;
  try {
    // Task G A4：带上当前会话 uid，api.js 优先用 data/pub/mine.json + 本地索引静态拼装，
    // 快照不可用才回落 Worker GET /mine。
    res = await fetchMine(token, { uid: state.session && state.session.uid ? state.session.uid : "" });
  } finally {
    // 无论回包是哪一档、会话有没有在等待期间被换掉，loading 都必须归零：
    // 以前早退 / 失败分支不复位，「正在读取…」会一直挂到下次刷新。
    state.mine.loading = false;
  }
  // 等回包期间会话被退出或换成了别人：这份清单不属于现在这个人，丢掉。
  if ((state.session ? state.session.token : "") !== token) {
    paintMine();
    return;
  }
  if (!res || !res.ok) {
    // 静默降级：**不清**会话（那是 refreshSession 的判决，这里没有资格越权），也不弹错。
    // transient（断网 / 超时 / 5xx）不算这串令牌问过了：清掉 asked，下次进入记录页还能再问；
    // 服务端明确拒了（非 transient）就不反复拿同一串坏令牌去撞。
    state.mine.rows = [];
    state.mine.degraded = false;
    if (!res || res.transient) state.mine.asked = "";
    paintMine();
    return;
  }
  state.mine.rows = res.modules || [];
  state.mine.degraded = res.degraded === true;
  paintMine();
}

/**
 * 一键更新（契约 §4.3）：把已收录那一版的读数填成一张新卡。
 *
 * 三处留白都是有意的：
 * ① `version` 留空 —— 新版本串只能由作者写（`2.1.0`、`v2.1`、`2026.10.26` 都合法），
 *    替他猜一个等于替他发错版；
 * ② `versionCode` = 当前 +1 —— 这是唯一能算出来的一格；手改之后还有一道「必须更大」的拦（见 cardGaps）；
 * ③ `file` 留 null —— `submitTargets()` 的过滤式一个字没动，所以这张卡在选包之前
 *    根本不进提交集，签名也不会提前算出来。
 */
function prefillFromMine(row) {
  const base = Number(row.versionCode) || 0;
  const card = makeCard(null);
  card.fromMine = { id: row.id, version: row.version || "", versionCode: base };
  card.values = {
    ...emptyValues(),
    id: row.id,
    name: row.name || "",
    author: row.author || "",
    source: row.source || "",
    repoUrl: row.repoUrl || "",
    version: "",
    versionCode: base ? String(base + 1) : "",
  };
  // 这一枚在索引里登记过源码仓库的话，这张卡也带上 —— 一键更新这条路同样不该让人重抄
  inheritOrigin(card);
  state.cards.push(card);
  selectCardNow(card.key);
  renderQueue();
  // 就在这次点击里把选包对话框打开（同一个用户手势，浏览器不会拦）：
  // 「上传更新版」之后紧接着要做的唯一一件事就是选包，多一步点击只是多一次卡壳的机会。
  // 取消也不要紧 —— 卡留在队列里，之后点这一枚右边的 ↻ 还能把包选上。
  requestSwap(card);
}

/**
 * 「我的模块」里那几颗按钮是每次 paintMine 现建的，所以这里没有逐颗绑定的活；
 * 保留这个函数是为了让 init() 里那一串 bind 的形状一致 —— 也留一个将来接「刷新清单」的挂点。
 */
function bindMine() {
  const bar = $("#mine-bar");
  if (!bar) return;
  // 点这一格里的空白不该把焦点带跑（它是面板，不是链接）；键盘用户走 Tab 到按钮即可。
  bar.addEventListener("mousedown", (e) => {
    if (e.target === bar) e.preventDefault();
  });
}

/* -------------------------------------------------------- 身份验证（#/identity） */

/**
 * 本机那枚 secret 的存储键（契约 v2 §5）。它一经生成就不再变 —— 页面上没有换一串的入口了。
 *
 * 为什么非存下来不可：要填进酷安签名的承诺串是从 secret 现算的（commit = sha256(前缀+secret)
 * 前 24 位）。secret 一丢，commit 就变成另一串，用户得到酷安再改一次签名 —— 而我们承诺的是
 * 「验过之后 90 天内不用再碰签名」。存储只在这一台浏览器里，别处没有副本。
 * （清站点数据、换设备、换浏览器仍会换一串：那是本机凭据的边界，这一屏补不了，也不该假装能补。）
 *
 * 口径说明：worker 侧 proof.ts 注释里「不落任何存储」指的是**服务端不把 secret 落库**；
 * 前端把 v2 长效 secret 留在本机 localStorage 是有意设计（否则 90 天免改签名不成立），
 * 两边说的不是一层。若改这边的持久化策略，需同步改 proof.ts 那段注释。
 */
const IDENTITY_SECRET_KEY = "sukisu.identity.secret";

function readIdentitySecret() {
  try {
    const saved = localStorage.getItem(IDENTITY_SECRET_KEY) || "";
    return /^[0-9a-f]{32}$/.test(saved) ? saved : "";
  } catch {
    return "";
  }
}

function saveIdentitySecret(secret) {
  try {
    localStorage.setItem(IDENTITY_SECRET_KEY, secret);
  } catch {
    // 无痕 / 存储被禁：这一串只活到这次刷新。承诺照样算得出、验证照样过，
    // 只是下次进来会换一串、得再去改一次签名 —— 那是浏览器的限制，不该把整页拦下来。
  }
}

/** 取本机这一串；没有或形状不对就现生成一枚并落盘。 */
function ensureIdentitySecret() {
  const saved = readIdentitySecret();
  if (saved) return saved;
  const fresh = identitySecret();
  saveIdentitySecret(fresh);
  return fresh;
}

/* -------------------------------------------------- 身份闸的两枚本地记忆（冷却 / 等级死局）

   两条键都落在本机 localStorage，键名写进自检钉子，改名等于把用户手里那一份锁丢掉：

   - sukisu.identity.cooldown     同一个指纹（uid + commit）连续失败后的截止时刻与失败次数
   - sukisu.identity.levelBlocked 「等级不足」这个死局记的那个 uid

   冷却为什么必须落盘：刷新一次页面就清零的话，这道门等于没有 —— 它挡的正是「拿同一对
   uid + 签名串每三秒撞一次后端」这种白烧额度的折腾法。而指纹里带上 commit 是故意的：
   换 uid 或换 secret 都是**另一个人/另一把钥匙**，不该被上一轮的失败连坐。 */
const IDENTITY_COOLDOWN_KEY = "sukisu.identity.cooldown";
const IDENTITY_LEVEL_BLOCKED_KEY = "sukisu.identity.levelBlocked";

/* 同一个指纹连续失败：第 1 次等 30s、第 2 次 60s、第 3 次 120s、之后 300s 封顶。
   成功一次就整段清掉（见 submitIdentity）。服务端那边自有限流，这一层只负责别让
   同一个人在同一个输入上连点 —— 所以它宁可短，不要长。 */
const IDENTITY_COOLDOWN_STEPS = [30, 60, 120, 300];

/**
 * 读回那一份冷却。形状不对一律当「没有」：这枚键躺在用户可编辑的 localStorage 里，
 * 一个手改出来的 until: "明天" 不该让这一屏永远点不动。
 */
function readIdentityCooldown() {
  try {
    const raw = localStorage.getItem(IDENTITY_COOLDOWN_KEY);
    if (!raw) return null;
    const parsed = JSON.parse(raw);
    if (!parsed || typeof parsed !== "object") return null;
    const fp = typeof parsed.fp === "string" ? parsed.fp : "";
    const fails = Number(parsed.fails);
    const until = Number(parsed.until);
    if (!fp || !Number.isFinite(fails) || fails < 1 || !Number.isFinite(until)) return null;
    return { fp, fails, until };
  } catch {
    return null;
  }
}

/** 写回（传 null 就是清掉）。存储被禁时静默退化 —— 这一层是节流，不是安全边界。 */
function saveIdentityCooldown(cd) {
  try {
    if (cd) {
      localStorage.setItem(
        IDENTITY_COOLDOWN_KEY,
        JSON.stringify({ fp: cd.fp, fails: cd.fails, until: cd.until })
      );
    } else {
      localStorage.removeItem(IDENTITY_COOLDOWN_KEY);
    }
  } catch {
    // 无痕 / 存储被禁：退化成「每次都能点」。不该为了节流把整屏拦下来。
  }
}

/** 那一枚「等级不足」的 uid；空串 = 没有死局。 */
function readIdentityLevelBlocked() {
  try {
    return localStorage.getItem(IDENTITY_LEVEL_BLOCKED_KEY) || "";
  } catch {
    return "";
  }
}

function markIdentityLevelBlocked(uid) {
  try {
    localStorage.setItem(IDENTITY_LEVEL_BLOCKED_KEY, uid);
  } catch {
    // 同上：存不下就只在这次刷新里生效。
  }
}

function clearIdentityLevelBlocked() {
  try {
    localStorage.removeItem(IDENTITY_LEVEL_BLOCKED_KEY);
  } catch {
    // 同上。
  }
}

/**
 * 指纹 = uid + ":" + commit。commit 还没算出来时返回空串 —— 那不是「不在冷却里」，
 * 而是「现在还判不了」：真正的判据在 submitIdentity 里现算一次（那里 wait 秒数就是真的）。
 *
 * 分隔符用 ":" 是因为左半边恒为纯数字、右半边恒为小写十六进制，拼起来不可能撞车。
 */
function identityFingerprint(uid, commit) {
  const u = uid === undefined ? fieldValue("coolapkUid") : uid;
  const c = commit === undefined ? state.idCommit : commit;
  return u && c ? `${u}:${c}` : "";
}

/** 这个指纹还剩几秒冷却（0 = 没有冷却 / 已经过了）。 */
function identityCooldownRemaining(fp) {
  if (!fp) return 0;
  const cd = readIdentityCooldown();
  if (!cd || cd.fp !== fp) return 0;
  const left = Math.ceil((cd.until - Date.now()) / 1000);
  return left > 0 ? left : 0;
}

/**
 * 记一次失败并给出这一轮的冷却秒数；同一个指纹第 N 次失败 ⇒ STEPS[N-1] 秒（末档封顶）。
 *
 * 「连续」的意思是：成功一次才清零。冷却过了但没成功，下一次失败仍按下一档算 ——
 * 否则每过 30 秒就又能白撞一次，档位永远停在第一档。
 */
function countIdentityFailure(fp) {
  if (!fp) return 0;
  const prev = readIdentityCooldown();
  const fails = (prev && prev.fp === fp ? prev.fails : 0) + 1;
  const secs = IDENTITY_COOLDOWN_STEPS[Math.min(fails, IDENTITY_COOLDOWN_STEPS.length) - 1];
  saveIdentityCooldown({ fp, fails, until: Date.now() + secs * 1000 });
  return secs;
}

/**
 * 指纹变了（改了 uid 或换了 secret）就把上一轮的失败计数与冷却一起丢掉：那把锁锁的是
 * 另一个输入，不该连坐到眼前这个人身上。
 *
 * commit 还没算出来的那一瞬间什么都不做 —— 否则每次刷新都会在得知 commit 之前
 * 把刚存下的冷却误清掉，那这道门只在「算完 commit 之前」有效，等于没有。
 */
function dropIdentityCooldownIfStale() {
  const cd = readIdentityCooldown();
  if (!cd) return;
  const fp = identityFingerprint();
  if (fp && cd.fp !== fp) saveIdentityCooldown(null);
}

/** 这个 uid 是不是正卡在「等级不足」的死局里。 */
function identityLevelBlocked() {
  const uid = fieldValue("coolapkUid");
  return Boolean(uid) && readIdentityLevelBlocked() === uid;
}

/* 每秒把「请 N 秒后再试」往下数一格的那条定时器。全局一条而不是每次重画新建一条：
   renderIdentityGate 是被所有输入触发的，新建就会在打字时堆出一串定时器。 */
let identityCooldownTimer = 0;

function syncIdentityCooldownTicker() {
  const running = Boolean(identityCooldownTimer);
  if (identityCooldownRemaining(identityFingerprint()) > 0) {
    if (running) return;
    identityCooldownTimer = setInterval(() => {
      // 数到 0 时 renderIdentityGate 里的这一句会把它停掉，之后的空闲期不留后台动作。
      renderIdentityGate();
    }, 1000);
    return;
  }
  if (running) {
    clearInterval(identityCooldownTimer);
    identityCooldownTimer = 0;
  }
}


/**
 * 画出第二段那一串承诺（24 位小写十六进制）。
 *
 * 派生值每次现算、不缓存：页面回来了都重画一遍，于是屏幕上这一串与 localStorage 里
 * 那一枚在结构上不可能脱钩。算出来顺手记进 state.idCommit —— 冷却是按 (uid, commit)
 * 这一对认人的，而闸是同步画的。
 */
async function paintIdentityCommit() {
  const code = $("#identity-commit");
  if (!code) return;
  const secret = ensureIdentitySecret();
  try {
    const commit = await identityCommitment(secret);
    // sha256 是异步的：这中间 localStorage 里那一串要是被另一个标签页换掉了，就别画过期的。
    if (readIdentitySecret() !== secret) return;
    state.idCommit = commit;
    code.textContent = commit;
    // 指纹刚齐：冷却的锁与「请 N 秒后再试」都要靠它才画得出来。
    renderIdentityGate();
  } catch {
    code.textContent = "（无法计算该签名，请刷新后重试）";
  }
}

/**
 * 身份页的闸：那颗「验证并继续」亮不亮、还差什么。
 *
 * 它挂在 refreshGate() 的尾巴上（那条链已经被所有输入触发），所以这里只负责读现状，
 * 不自己找人调 —— 少一处「改了值忘了重画」的机会。
 * v2 之后这一屏不再需要包：凭据只有「UID + 签名里那一串 + 一条承诺」。
 *
 * 三档「点不了」各有各的说法，不许混成一句通用话：等级不足是死局（要先升等级，或者点
 * 「我已升级」）、冷却是等一会儿自己就过去、其余是还没填齐。按钮亮不亮只有这一处判。
 */
function renderIdentityGate() {
  const btn = $("#id-verify");
  const note = $("#id-note");
  if (!btn) return;
  const uid = fieldValue("coolapkUid");
  const pledge = $("#ck-pledge");
  // 指纹变了就解锁；commit 还没算出来的那一瞬间它什么都不做（见 dropIdentityCooldownIfStale）。
  dropIdentityCooldownIfStale();
  const blocked = identityLevelBlocked();
  const wait = identityCooldownRemaining(identityFingerprint());
  const ready = Boolean(
    !state.idBusy && !blocked && wait <= 0 && isCoolapkUid(uid) && pledge && pledge.checked
  );
  btn.disabled = !ready;
  // 死局的提示与手动出路：那一格只在 block 成立时出场（升完级点一下才解除，不自动解除）。
  const block = $("#id-level-block");
  if (block) block.hidden = !blocked;
  const recheck = $("#id-level-recheck");
  if (recheck) recheck.hidden = !blocked;
  if (note) {
    if (state.idBusy) note.textContent = "正在核实…";
    else if (!uid) note.textContent = "请先填写酷安 UID";
    else if (!isCoolapkUid(uid)) note.textContent = "4–12 位数字";
    else if (blocked) note.textContent = "请先在酷安提升等级，再点「已完成升级，重新核实」";
    else if (wait > 0) note.textContent = `${wait} 秒后可重试`;
    else if (!pledge || !pledge.checked) note.textContent = "请勾选下方的承诺";
    else note.textContent = "可以开始核实";
  }
  // 冷却中才留一条每秒的定时器，数到 0 自己停。
  syncIdentityCooldownTicker();
}

function paintIdentityError() {
  const box = $("#id-err");
  if (!box) return;
  box.hidden = !state.idError;
  box.textContent = state.idError || "";
}

/**
 * 验证并继续：拿「UID + 本机 secret + 一条承诺」换一张 90 天会话（契约 v2 §2）。
 *
 * 发上去的是 secret 本身；签名里那一串是这个 secret 的哈希承诺 —— 所以这条信道里
 * 只会出现 secret 一次，而酷安签名那个**公开可读**的字段里永远只有抄不走的前 24 位。
 *
 * 成功之后做两件容易被漏掉的事：
 * ① 把 uid / 昵称写回那两格输入框并走一次 syncUploaderField —— 上传页的提交载荷读的就是它们；
 * ② 清掉「待问清单」的缓存（state.mine.asked），让记录页按新的身份重问一次。
 */
async function submitIdentity() {
  if (state.idBusy) return;
  const uid = fieldValue("coolapkUid");
  const pledge = $("#ck-pledge");
  if (!isCoolapkUid(uid) || !pledge || !pledge.checked) {
    refreshGate();
    return;
  }
  // 等级死局没解除之前这一发不必发：服务端会照原样再回一次 level_too_low。
  if (identityLevelBlocked()) {
    refreshGate();
    return;
  }
  const secret = ensureIdentitySecret();
  /* 冷却判据是 (uid, commit) 这一对，而 commit 得现算 —— 所以先算完再决定发不发。
     按钮那层禁用已经挡了一道，这里再判一次：键盘、书签脚本、另一个标签页都能绕过 DOM 状态。 */
  let fp = "";
  try {
    state.idCommit = await identityCommitment(secret);
    fp = identityFingerprint(uid, state.idCommit);
  } catch {
    fp = "";
  }
  if (identityCooldownRemaining(fp) > 0) {
    // 屏幕上那句「请 N 秒后再试」已经把话说完了，这里只负责别把这一发送出去。
    renderIdentityGate();
    return;
  }
  state.idBusy = true;
  state.idError = "";
  paintIdentityError();
  renderIdentityGate();
  try {
    const res = await issueIdentitySession({
      coolapkUid: uid,
      secret,
      pledge: "pledge-v3",
    });
    /* 成功一次就清零：这一对 (uid, commit) 的连续失败到此为止。
       顺手清掉「等级不足」那把锁 —— 能走到这里说明服务端这一次认了等级，而同一个 uid
       卡着锁时按钮根本点不动，所以这条锁记的只可能是**另一个人**（换号验证成功）。
       留着它只会在换回那个号时莫名其妙地锁住 —— 那不是「不自动解除」，那是锁错了人。 */
    saveIdentityCooldown(null);
    if (readIdentityLevelBlocked()) clearIdentityLevelBlocked();
    state.session = {
      token: res.session.token,
      uid: res.identity.uid || uid,
      nickname: res.identity.nickname || "",
      avatar: res.identity.avatar || "",
      level: res.identity.level,
      expiresAt: res.session.expiresAt,
    };
    saveSession(state.session);
    state.auth = "in";
    // 刚验证成功 = 从现在起点赞带着令牌去问，上一轮那个 404 的结论不必留着。
    armLikeBackfill();
    // v2 的 secret 是**长期**凭据（90 天内复用的就是这一串），所以这里不清它 ——
    // 清了就等于让人每次都去酷安改一次签名。上传页那枚包绑定 nonce 与它无关，也不动。
    state.uidStatus = "verified";
    state.uidInfo = {
      uid: state.session.uid,
      nickname: state.session.nickname,
      avatar: state.session.avatar,
    };
    const el = fieldEls.coolapkUid;
    if (el && state.session.uid) el.value = state.session.uid;
    const nick = fieldEls.uploader;
    if (nick && state.session.nickname) nick.value = state.session.nickname;
    showUid("ok", "已验证", state.session.nickname || state.session.uid, "此凭据 90 天内有效，再次上传无需修改签名。");
    syncUploaderField();
    renderProof();
    // 换了人就是换了清单：asked 清空让 loadMine 重问一次。
    state.mine = { asked: "", rows: [], degraded: false, loading: false };
    paintSession();
    paintMine();
    refreshGate();
    // 身份刚核实成功：共建视图里按匿名拿到的记录（viewer_ok=false）已经过时。
    // 不作废它，回到共建 tab 会被 editSessionUsable() 判成未登录、表单与投票按钮都不出来。
    editView.data = null;
    editView.msg = "";
    editView.tone = "";
    const back = identityReturnHash();
    history.replaceState(null, "", back || "#/submit");
    renderRoute();
    loadMine();
  } catch (err) {
    if (err && err.code === "level_too_low") {
      /* 等级不足是死局，不是「再试一次」能过的：把这个 uid 记下来、锁住按钮，
         只有用户自己升完级点「我已升级，重新验证」才解除（见 clearIdentityLevelBlock）。
         这一次照样记进冷却 —— 解除之后若等级还没到，他又能连点，那正是要节流的那只手。 */
      markIdentityLevelBlocked(uid);
      countIdentityFailure(fp);
      // 这句话由 #id-level-block 那一格说（它常驻、窄屏也不藏），这里不再重复一遍。
      state.idError = "";
    } else {
      // backendFailure 已经把那句中文写好了（含服务端原话），这里原样显示，不改写。
      state.idError = err && err.message ? err.message : "尚未核实成功，请稍后重试。";
      // 任何失败都记数（断网 / 超时 / 被拒）：不记的话「再点一次」就能无限绕过冷却。
      countIdentityFailure(fp);
    }
  } finally {
    state.idBusy = false;
    paintIdentityError();
    renderIdentityGate();
  }
}

/**
 * 「复制这串」：写进剪贴板，按钮上回一句结果。
 *
 * 不能假定 clipboard 一定在：非安全上下文（拿内网 http 地址调试时）navigator.clipboard 是
 * undefined，静默失败最糟 —— 那时退回「把这段字选中」，让用户自己按一次 Ctrl+C。
 */
async function copyIdentityCommit(btn) {
  const code = $("#identity-commit");
  const text = code ? code.textContent.trim() : "";
  if (!text || !btn) return;
  let ok = false;
  try {
    if (navigator.clipboard && navigator.clipboard.writeText) {
      await navigator.clipboard.writeText(text);
      ok = true;
    }
  } catch {
    ok = false;
  }
  if (!ok) {
    try {
      const range = document.createRange();
      range.selectNodeContents(code);
      const sel = window.getSelection();
      sel.removeAllRanges();
      sel.addRange(range);
    } catch {
      // 选不中也算了：24 位字就在屏幕上，手抄一条不算什么。
    }
  }
  // 按钮里现在是「图标 + 文字」两段：只换文字节点和 svg，别用 textContent 把图标冲掉。
  // 反馈与 1.5 秒恢复走与订阅地址共用的 flashCopyButton。
  flashCopyButton(btn, ok, "复制签名串");
}

/**
 * 「我已升级，重新验证」：把「这个 uid 等级不够」那条死局手动解开，按钮交回用户。
 *
 * 不在这一下自动发一次验证：升没升级只有他本人知道，替他去撞一次后端只会在还是 Lv1 时
 * 再吃一个 level_too_low（而那一次也进冷却）。解开之后屏幕上那句「可以去验证了」立刻回来。
 */
function clearIdentityLevelBlock() {
  clearIdentityLevelBlocked();
  refreshGate();
}

function bindIdentity() {
  const pledge = $("#ck-pledge");
  if (pledge) pledge.addEventListener("change", () => refreshGate());
  const verify = $("#id-verify");
  if (verify) verify.addEventListener("click", () => submitIdentity());
  const copy = $("#identity-copy");
  if (copy) copy.addEventListener("click", () => copyIdentityCommit(copy));
  // 等级死局唯一的手动出路。
  const recheck = $("#id-level-recheck");
  if (recheck) recheck.addEventListener("click", () => clearIdentityLevelBlock());
  paintIdentityError();
  renderIdentityGate();
  paintIdentityCommit();
}

/* -------------------------------------------------------- 上传记录（#/records） */

/**
 * 记录页那一格空态：加载中 / 一条都没有 / 索引读不到 / 没验证，四种说法不许混。
 *
 * 有内容时由 paintMine() 的清单说话（那一格已经是本页主体），这里只补它不说话的那一格：
 * 「你还没投过模块」**不是**错误，而「这次没读到索引」也**不是**「你没投过」。
 */
function paintRecords() {
  const box = $("#records-state");
  if (!box) return;
  const mine = state.mine;
  const on = state.auth === "in" && Boolean(state.session && state.session.token);
  let text = "";
  if (!on) {
    text = "请先完成身份核实。核实后将在此列出你的全部上传记录。";
  } else if (!mine.loading && !mine.rows.length && !mine.degraded) {
    text = "你还没有上传过模块。上传第一个模块后，这里会列出线上版本，并可直接发布新版本。";
  }
  box.hidden = !text;
  box.textContent = text;
}

/**
 * 「我的模块」那一格现在是记录页的主体（它搬到了 #/records），所以这里没有额外的绑定；
 * 保留这个钩子是为了让 init() 里那一串 bind 与其它视图形状一致。
 */
function bindRecords() {
  paintRecords();
}

/* UID 反查结果短缓存（sessionStorage，24 小时）：同一标签页里刷新上传页 / 来回改 UID 时，
   已验证过的 UID 不必每次再打一次 GET /user（它对每 IP 每小时有严格限流）。
   只缓存 verified 结论（公开的 UID / 昵称 / 头像），不缓存失败；写缓存只留一份最小字段。 */
const UID_CHECK_CACHE_KEY = "sukisu-uid-checks";
const UID_CHECK_CACHE_TTL = 24 * 60 * 60 * 1000;

function readUidCheckCache(uid) {
  try {
    const raw = JSON.parse(sessionStorage.getItem(UID_CHECK_CACHE_KEY) || "{}");
    if (!raw || typeof raw !== "object" || Array.isArray(raw)) return null;
    const hit = raw[uid];
    if (!hit || !hit.info) return null;
    const at = Number(hit.at) || 0;
    if (!Number.isFinite(at) || Date.now() - at > UID_CHECK_CACHE_TTL) return null;
    const info = hit.info;
    if (info.uid !== uid) return null;
    return {
      status: "verified",
      uid,
      nickname: typeof info.nickname === "string" ? info.nickname : "",
      avatar: typeof info.avatar === "string" ? info.avatar : "",
    };
  } catch {
    return null;
  }
}

function writeUidCheckCache(uid, result) {
  if (!uid || !result || result.status !== "verified") return;
  try {
    const now = Date.now();
    const raw = JSON.parse(sessionStorage.getItem(UID_CHECK_CACHE_KEY) || "{}");
    const map = raw && typeof raw === "object" && !Array.isArray(raw) ? raw : {};
    for (const key of Object.keys(map)) {
      const at = Number(map[key] && map[key].at) || 0;
      if (!Number.isFinite(at) || now - at > UID_CHECK_CACHE_TTL) delete map[key];
    }
    map[uid] = {
      at: now,
      info: {
        uid,
        nickname: typeof result.nickname === "string" ? result.nickname : "",
        avatar: typeof result.avatar === "string" ? result.avatar : "",
      },
    };
    sessionStorage.setItem(UID_CHECK_CACHE_KEY, JSON.stringify(map));
  } catch {
    // 缓存写不进去只影响下次省一次请求，不影响核实结果。
  }
}

const runUidCheck = debounce(async () => {
  const uid = fieldValue("coolapkUid");
  // 会话条跟着输入框走：手改或清空 UID 时这里是唯一会被叫醒的地方。
  // 不在这里重画，会话属于旧 UID、输入框已换成别人时，条子会一直挂着说「已验证」。
  paintSession();
  // 「我的模块」也挂在同一条线上：它认的就是「输入框这串 UID 有没有会话」。
  paintMine();
  if (!uid || !isCoolapkUid(uid)) {
    state.uidStatus = uid ? "invalid" : "idle";
    state.uidInfo = null;
    $("#uid-check").hidden = true;
    syncUploaderField();
    refreshGate();
    return;
  }
  // 同一个 UID 刚核实过（切回另一枚、或把这枚改回原值）就别再打一次网络：
  // 结果本来就只认「这一串 UID 反查回来的那一份」（见 syncUploaderField）。
  if (state.uidStatus === "verified" && state.uidInfo && state.uidInfo.uid === uid) {
    syncUploaderField();
    refreshGate();
    return;
  }
  // 有会话就不用再核实：这张凭据本身就是「这个人已经证明过自己是这个 UID」。
  // 于是这一档也不发随机段（ensureNonce）—— 走会话的人这一次根本不用改签名，
  // 屏幕上也就没有那一串要抄；签名那一格由 renderProof 收起。
  if (sessionFor(uid)) {
    state.uidStatus = "verified";
    state.uidInfo = { uid, nickname: state.session.nickname || "", avatar: state.session.avatar || "" };
    const meta = USER_STATUS.verified;
    showUid(
      "ok",
      meta.label,
      meta.title,
      `UID ${uid}。90 天内免改签名。`,
      state.session.avatar || ""
    );
    syncUploaderField();
    renderProof();
    refreshGate();
    // 不在核实 UID 时顺手拉「我的模块」：只有进入 #/records 才需要它，
    // 在那里 renderRoute 会调 loadMine（同一串令牌仍只问一次）。
    return;
  }
  // Task G A2：没有有效会话时，默认不再自动 GET /user 反查酷安（每输入一次 UID 都打一次
  // Worker，且酷安侧对该接口有严格限流）。先复用 24h 内的 verified 缓存（零网络）；否则引导
  // 去「核实身份（90 天）」，只有用户显式选择旧的每次改签名方式（uidLegacyMode）才走旧反查。
  const cachedLookup = readUidCheckCache(uid);
  if (cachedLookup) {
    applyUidLookupResult(uid, cachedLookup);
    return;
  }
  if (IS_UID_VERIFY_ON && !uidLegacyMode) {
    state.uidStatus = "need_session";
    state.uidInfo = null;
    showUid(
      "warn",
      "需核实身份",
      "先核实身份（90 天免改签名）",
      `UID ${uid}：核实后上传无需每次修改酷安签名；也可以使用旧的「每次修改签名」方式。`
    );
    renderUidLegacyActions(uid);
    syncUploaderField();
    renderProof();
    refreshGate();
    return;
  }
  await lookupAndApplyUid(uid);
}, 500);

// 用户在引导条上显式选择「旧方式」后，本次页面停留期间维持旧的自动反查行为（换 UID 也继续）；
// 退出 / 会话失效时在 clearSession 里重置。
let uidLegacyMode = false;

/** 旧签名路径：GET /user 反查 UID（24h 缓存），结果落到状态行、署名与签名区。 */
async function lookupAndApplyUid(uid) {
  state.uidStatus = "checking";
  showUid("idle", "checking", "正在核实酷安账号…", `看看 ${uid} 是不是真实账号。`);
  refreshGate();

  const cachedLookup = readUidCheckCache(uid);
  const result = cachedLookup || (await lookupCoolapkUser(uid));
  if (!cachedLookup && result.status === "verified") writeUidCheckCache(uid, result);
  // 用户在你等回包的时候又改了 UID，就别把旧结果贴上去
  if (fieldValue("coolapkUid") !== uid) return;
  applyUidLookupResult(uid, result);
}

/** 把一次 UID 反查结果（网络或缓存）落到状态、署名与签名区。 */
function applyUidLookupResult(uid, result) {
  state.uidStatus = result.status;
  // 核实通过才发随机段，而且**一次上传一份**：这一整套共用一串签名（v2 绑的是全集）。
  // 一枚一份是 v1 的形状，那时 N 枚要 N 条不同签名、N 次各自带凭据的 POST。
  if (result.status === "verified") ensureNonce();
  state.uidInfo = result.status === "verified" ? result : null;
  const meta = USER_STATUS[result.status] || USER_STATUS.unavailable;
  const desc =
    result.status === "verified"
      ? `UID ${result.uid}。${meta.hint}`
      : meta.hint;
  showUid(
    meta.tone === "ok" ? "ok" : meta.tone === "bad" ? "bad" : meta.tone === "warn" ? "warn" : "muted",
    meta.label,
    meta.title,
    desc,
    result.avatar
  );

  syncUploaderField();
  renderProof(); // 第一次核实通过才生成 nonce，签名行到这一步才有东西可显示
  refreshGate();
}

/** 无会话引导状态下的两个动作：去核实身份（90 天）/ 显式改用旧签名反查。 */
function renderUidLegacyActions(uid) {
  const box = $("#uid-check");
  let bar = $("#uid-actions");
  if (!bar) {
    bar = node("div", "uid-actions");
    bar.id = "uid-actions";
    box.append(bar);
  }
  bar.textContent = "";
  const go = node("a", "btn btn--go btn--sm", "核实身份（90 天）");
  go.href = "#/identity";
  const legacy = node("button", "btn btn--ghost btn--sm", "仍使用每次修改签名的旧方式");
  legacy.type = "button";
  legacy.addEventListener("click", () => {
    uidLegacyMode = true;
    bar.remove();
    lookupAndApplyUid(uid);
  });
  bar.append(go, legacy);
}

/* --------------------------------------------------------- 上传前确认逻辑 */

let lastFocus = null;

/**
 * 未验证的人点「上传前确认」：先出身份提示层，不直接弹确认层。
 *
 * 确认层里那几行（签名、承诺、逐枚清单）都建立在「以某个已验证身份提交」之上；
 * 没验证的人看见它只会得到一屏看不懂的词，还以为站点坏了。
 */
function openAuthPrompt() {
  const layer = $("#layer-auth");
  if (!layer) return;
  lastFocus = document.activeElement;
  layer.hidden = false;
  layer.classList.add("is-open");
  document.body.style.overflow = "hidden";
  const go = $("#auth-go");
  if (go) go.focus();
}

function closeAuthPrompt() {
  const layer = $("#layer-auth");
  if (!layer) return;
  layer.classList.remove("is-open");
  layer.hidden = true;
  document.body.style.overflow = "";
  if (lastFocus && lastFocus.focus) lastFocus.focus();
}

function openConfirm() {
  // 仓库导入卡走独立确认层（没有 ZIP file part、没有签名串，提交的是票据 + module 声明）。
  const remote = remoteCard();
  if (remote) return openRemoteConfirm(remote);
  const { zipOk } = collect();
  const targets = submitTargets();
  if (!zipOk || !IS_API_CONFIGURED || !targets.length) return;
  // 兜底：万一是手填一切、没走过选包那条路，进确认层时补上。
  ensureTurnstile();
  // 人机校验没过就别开层。这个全屏层 position:fixed; z-index:80 会把 04 区的校验部件
  // 整个盖住：用户在这儿勾完确认、点确认，才吃一个 403，再被「返回修改」退出来找部件。
  // 按钮平时已经是 disabled（ready 由 items.every 决定），这里是给强行调用的兜底，
  // 顺便把人往部件那儿送一下。
  // 判据与 gateItems 同一份：只有配置了 sitekey 才要求令牌；没配就不拦（否则整条投稿流程被锁死）。
  if (IS_TURNSTILE_CONFIGURED && !turnstileOk()) {
    refreshGate();
    $("#turnstile-slot").scrollIntoView?.({ block: "center" });
    return;
  }
  commitView();
  lastFocus = document.activeElement;
  const layer = $("#layer-confirm");
  layer.hidden = false;
  layer.classList.add("is-open");
  document.body.style.overflow = "hidden";
  // 确认层现在只有一枚勾（#ck-confirm）。它**不在这里清零**：Escape 关掉多半只是想再看一眼
  // 清单，回来时勾还在是合理的；真正的复原放在提交成功之后（resetForm）与退出登录之后。
  // 「确认并上传」的亮灭跟着这一枚的当前值走，不再无条件灭。
  const ack = $("#ck-confirm");
  $("#confirm-go").disabled = !(ack && ack.checked);
  $("#confirm-go").textContent =
    targets.length > 1 ? `确认并上传（${targets.length} 个模块）` : "确认并上传";

  const sum = $("#warn-sum");
  sum.textContent = "";
  // 一次动作只有一个人、一个承诺、一枚签名 —— 这三样在整套之上，逐枚列就是把它们说成 N 份。
  const shared = [
    ["上传者昵称", fieldValue("uploader")],
    ["酷安 UID", uidLine()],
    [
      "签名的校验段",
      sessionFor(fieldValue("coolapkUid"))
        ? "（使用会话凭据，本次无需修改签名）"
        : state.nonce || "（尚未生成）",
    ],
    ["本次上传", `${targets.length} 个模块 · 合计 ${fmtBytes(totalBytes(targets))} · 一次审核`],
  ];
  for (const [k, v] of shared) {
    const line = node("div", "warn__shared");
    line.append(`${k}: `, node("b", null, v));
    sum.append(line);
  }
  // 逐枚那一份：确认之前必须能看见「这一次发出去的是哪几枚、每一枚发的是什么字段」。
  // manifest 就按这份写、file part 就按这份数 —— 这里说 3 枚，线上就得是 3 条 + 3 个包。
  for (const [i, card] of targets.entries()) {
    const v = cardValues(card);
    const block = node("div", "warn__mod");
    const head = node("div", "warn__mod-hd");
    head.append(node("b", null, `第 ${i + 1} 个 · ${v.id || "（未填写 ID）"}`));
    head.append(node("span", null, `${v.name || "—"} · ${v.version ? `v${String(v.version).replace(/^v/i, "")}` : "—"} · ${card.file ? fmtBytes(card.file.size) : "—"}`));
    block.append(head);
    block.append(
      node(
        "div",
        "warn__mod-sub",
        `包 ${card.file ? card.file.name : "—"} · 来源 ${v.source || "—"} · 源码 ${v.repoUrl || "—"}`
      )
    );
    block.append(node("div", "warn__mod-sub", `校验值 ${card.zipSha ? `${card.zipSha.slice(0, 16)}…` : "尚未计算"}`));
    sum.append(block);
  }
  // 签名是提交前最后一道能核对的东西：整套就这一串，列一次，别让人以为还要逐枚抄。
  // 但走会话凭据时这一行**整行不渲染** —— 会话档本来就不生成随机段（proofTextOf 无 nonce 返回 ""），
  // 硬画出来只会落到「这一套还差来源…现在没有可抄的一串」，跟上面那句「这一次不用改签名」自相矛盾。
  const viaSession = sessionFor(fieldValue("coolapkUid"));
  if (!viaSession) {
    const proofVal = node("b", null, "…");
    const proofLine = node("div", "warn__proof");
    proofLine.append("本次上传共用的签名：", proofVal);
    sum.append(proofLine);
    proofTextOf().then((t) => {
      proofVal.textContent = t || "本次上传信息不完整（缺少某个模块的 ID、校验值或随机段），暂无可填写的签名";
    });
  }
  const rec = state.cards.filter((c) => isRecorded(c));
  if (rec.length) {
    sum.append(
      node(
        "p",
        "warn__queue",
        `队列中另有 ${rec.length} 个（${namesOf(rec)}）因「已有人上传」被移除：不参与本次提交，` +
          "签名也不包含它们。如需保留可继续保留；如需重新上传，请先移除后再选择安装包。"
      )
    );
  }
  $("#confirm-back").focus();
}

/**
 * 仓库导入的确认层：复用同一个 #layer-confirm 外壳与勾选/焦点管理，只替换摘要内容。
 * 与本地确认层的差别：不展示签名校验段与 file 大小，改为展示来源仓库、Release 候选资产、
 * 票据与 sha256，并明确「单独提交、后台 Actions 归档开 PR」。
 */
function openRemoteConfirm(card) {
  ensureTurnstile();
  if (IS_TURNSTILE_CONFIGURED && !turnstileOk()) {
    refreshGate();
    $("#turnstile-slot").scrollIntoView?.({ block: "center" });
    return;
  }
  commitView();
  const v = cardValues(card);
  lastFocus = document.activeElement;
  const layer = $("#layer-confirm");
  layer.hidden = false;
  layer.classList.add("is-open");
  document.body.style.overflow = "hidden";
  const ack = $("#ck-confirm");
  $("#confirm-go").disabled = !(ack && ack.checked);
  $("#confirm-go").textContent = "确认并从仓库提交";

  const sum = $("#warn-sum");
  sum.textContent = "";
  const shared = [
    ["上传者昵称", fieldValue("uploader")],
    ["酷安 UID", uidLine()],
    ["身份凭据", "已核实身份的 90 天会话令牌（本次无需修改签名）"],
    ["提交方式", "仓库导入 · 单独提交 1 个模块 · 后台从 Release 取包归档"],
  ];
  for (const [k, val] of shared) {
    const line = node("div", "warn__shared");
    line.append(`${k}: `, node("b", null, val));
    sum.append(line);
  }
  const block = node("div", "warn__mod");
  const head = node("div", "warn__mod-hd");
  head.append(node("b", null, `仓库导入 · ${v.id || "（未填写 ID）"}`));
  head.append(
    node(
      "span",
      null,
      `${v.name || "—"} · ${v.version ? `v${String(v.version).replace(/^v/i, "")}` : "—"} · 代号 ${v.versionCode || "—"}`
    )
  );
  block.append(head);
  const repoShort = String(card.remote.repoUrl || "").replace(/^https:\/\/github\.com\//, "");
  block.append(node("div", "warn__mod-sub", `来源仓库 ${repoShort} · Release ${card.remote.tag || "—"} · 资产 ${card.remote.assetName || "—"}`));
  block.append(node("div", "warn__mod-sub", `仓库包大小 ${fmtBytes(card.remote.size || 0)} · 校验值 ${card.zipSha ? `${card.zipSha.slice(0, 16)}…` : "尚未计算"}`));
  block.append(node("div", "warn__mod-sub", `源码 ${v.repoUrl || "—"} · 来源 ${v.source || "—"}`));
  sum.append(block);
  sum.append(
    node(
      "p",
      "warn__queue",
      "提交后由 GitHub Actions 从该仓库 Release 下载所选资产，校验 sha256 与大小、归档到 modules-repo，并自动创建仅含模块信息的审核 PR；" +
        "归档期间可在右上角头像菜单的「上传记录」查看。仓库导入必须单独提交，不会与本地 ZIP 混批，也不消耗签名。"
    )
  );
  $("#confirm-back").focus();
}

/**
 * 上传前确认那一格要说清这一整套用的是哪一串：签名是「整套的 (id, 整包 sha256) 集合 + 随机段」
 * 的现算派生值，不缓存 —— 所以这里算完还要再认一次来源，中途动过就不许写进确认格。
 */
async function proofTextOf() {
  const set = setSources();
  if (!set.nonce || !set.targets.length || set.incomplete.length) return "";
  const items = set.items.map((i) => ({ ...i }));
  const nonce = set.nonce;
  let text;
  try {
    text = await buildProofStringV2(items, nonce);
  } catch {
    return "";
  }
  // 这中间用户又改了某一枚的 id / 换了包 / 重掷了串，就不许把这行写进上传前确认
  //（它已经不属于现在这份载荷了）。
  const now = setSources();
  if (
    now.nonce !== nonce ||
    now.items.length !== items.length ||
    now.items.some((it, i) => it.id !== items[i].id || it.zipSha !== items[i].zipSha)
  ) {
    return "";
  }
  return text;
}

function closeConfirm() {
  const layer = $("#layer-confirm");
  layer.classList.remove("is-open");
  layer.hidden = true;
  document.body.style.overflow = "";
  if (lastFocus && lastFocus.focus) lastFocus.focus();
}

function bindConfirm() {
  // 没验证的人点「上传前确认」：先出身份提示层；验证过的照旧进确认层。
  $$("[data-open-confirm]").forEach((btn) =>
    btn.addEventListener("click", () => {
      if (state.auth !== "in") return openAuthPrompt();
      openConfirm();
    })
  );
  const authGo = $("#auth-go");
  if (authGo) {
    authGo.addEventListener("click", () => {
      closeAuthPrompt();
      if (location.hash !== "#/identity") location.hash = "#/identity";
    });
  }
  const authLater = $("#auth-later");
  if (authLater) authLater.addEventListener("click", closeAuthPrompt);
  const layerAuth = $("#layer-auth");
  if (layerAuth) {
    layerAuth.addEventListener("click", (e) => {
      if (e.target === layerAuth) closeAuthPrompt();
    });
    layerAuth.addEventListener("keydown", (e) => {
      if (e.key === "Escape") {
        e.preventDefault();
        closeAuthPrompt();
        return;
      }
      if (e.key !== "Tab") return;
      const focusable = $$("#layer-auth button:not([disabled])").filter((el) => el.offsetParent !== null);
      if (!focusable.length) return;
      const first = focusable[0];
      const last = focusable[focusable.length - 1];
      if (e.shiftKey && document.activeElement === first) {
        e.preventDefault();
        last.focus();
      } else if (!e.shiftKey && document.activeElement === last) {
        e.preventDefault();
        first.focus();
      }
    });
  }
  $("#confirm-back").addEventListener("click", closeConfirm);
  // 确认层只有一枚勾（#ck-confirm）：勾上就亮「确认并上传」，取消就灭。仍然用 $$ 取一遍而不是
  // 写死 id —— 万一将来有人再加一条，至少不会因为漏绑而让按钮在没勾时亮着。
  const boxes = $$("#layer-confirm input[type=checkbox]");
  boxes.forEach((box) =>
    box.addEventListener("change", () => {
      $("#confirm-go").disabled = !boxes.every((b) => b.checked);
    })
  );
  $("#layer-confirm").addEventListener("keydown", (e) => {
    if (e.key === "Escape") {
      e.preventDefault();
      closeConfirm();
      return;
    }
    if (e.key !== "Tab") return;
    const focusable = $$(
      '#layer-confirm button:not([disabled]), #layer-confirm input[type=checkbox]'
    ).filter((el) => el.offsetParent !== null);
    if (!focusable.length) return;
    const first = focusable[0];
    const last = focusable[focusable.length - 1];
    if (e.shiftKey && document.activeElement === first) {
      e.preventDefault();
      last.focus();
    } else if (!e.shiftKey && document.activeElement === last) {
      e.preventDefault();
      first.focus();
    }
  });
  // 进度 / 结果层（#layer-run）：同一套焦点管理。
  // 上传进行中（state.uploading）不许 Esc 关掉 —— 请求还在飞，关掉弹层只会让人以为取消了；
  // 结果出来后（成功 / 失败都有按钮）才放行 Esc。
  const layerRun = $("#layer-run");
  if (layerRun) {
    layerRun.addEventListener("keydown", (e) => {
      if (e.key === "Escape") {
        if (state.uploading) return;
        e.preventDefault();
        closeRun();
        return;
      }
      if (e.key !== "Tab") return;
      const focusable = $$("#layer-run button:not([disabled]), #layer-run a[href]").filter(
        (el) => el.offsetParent !== null
      );
      if (!focusable.length) {
        e.preventDefault();
        layerRun.focus();
        return;
      }
      const first = focusable[0];
      const last = focusable[focusable.length - 1];
      if (e.shiftKey && (document.activeElement === first || document.activeElement === layerRun)) {
        e.preventDefault();
        last.focus();
      } else if (!e.shiftKey && document.activeElement === last) {
        e.preventDefault();
        first.focus();
      }
    });
  }
  $("#confirm-go").addEventListener("click", () => {
    closeConfirm();
    uploadBatch();
  });
}

/**
 * 这一整套的载荷。发给服务端的字段集合与请求形状是后端契约（§17.3），一个都不许多、
 * 一个都不能换形状（见 api.js 的 submitContribution 与它的 multipart 字段），要加东西得先改后端。
 * 派生的签名串不发：后端自己按这一套重算，前端这份只用来显示。
 *
 * 逐枚那四样（zip / id / name / version / versionCode / author / description / source + sha256）
 * 进 manifest 的 `modules[]`；共享那几样（uploader / coolapkUid / pledge / nonce / turnstile）
 * 留在顶层 —— 一次上传只有一个人、一个承诺、一枚签名，这是 §17.3 的分工，不是排版偏好。
 */
function batchPayload() {
  const targets = submitTargets();
  return {
    modules: targets.map((card) => {
      const v = cardValues(card);
      return {
        card: card.key,
        zip: card.file,
        id: v.id,
        name: v.name,
        version: v.version,
        versionCode: v.versionCode,
        author: v.author,
        description: v.description,
        source: normalizeCoolapkUrl(v.source) || v.source,
        // 源码仓库同样先过一遍形状归一（去 .git / 末尾斜杠），原样发出没归一的值只是把
        // 「这里看着对、后端说不像」的差异推给别人；空串照发。
        repoUrl: normalizeRepoUrl(v.repoUrl) || v.repoUrl,
        // 作者主页两格（契约 §2）：同一条写法 —— 先归一，归一不成原样发。原样发的意思是
        // 「让服务端按 bad_author_* 明确拒掉」，而不是把用户的错悄悄改成「没填」；
        // 空串留给 buildManifest 那一步省略键（空=没说，不等于要清空）。
        authorCoolapkUrl: normalizeCoolapkUserUrl(v.authorCoolapkUrl) || v.authorCoolapkUrl,
        authorGithubUrl: normalizeGithubUserUrl(v.authorGithubUrl) || v.authorGithubUrl,
        // 闸前移之后这一枚的声明值就是签名前缀的输入之一（§16 第 1 句），所以它**必须有**：
        // 缺任何一枚的 sha256，api.js 那一层直接不发这个请求（发出去也必然是 manifest_invalid）。
        // 落盘口径不在这里 —— 服务端逐枚实算，公开记录里只落实算那一份。
        sha256: card.zipSha,
      };
    }),
    uploader: fieldValue("uploader"),
    coolapkUid: fieldValue("coolapkUid"),
    // 承诺文本的版本号：一次整套勾一次那四条，所以它是顶层那一个字段，不逐枚重复。
    pledge: "pledge-v3",
    // 签名的随机部分：一次上传一份，覆盖这一整套。派生串不在这里算 —— 后端自己重算。
    nonce: state.nonce,
    // 会话凭据令牌（90 天免改签名）：属于输入框里这串 UID 才发。判据只有 sessionFor 一份，
    // 与「签名那一格收不收」是同一个 —— 两处各判一次迟早漂成「页面说不用改、后端说没有凭据」。
    session: sessionFor(fieldValue("coolapkUid")) && state.session ? state.session.token : "",
    turnstile: state.turnstileToken,
  };
}

/* ------------------------------------------------------------ 上传与结果 */

function openRun(kicker, title) {
  const layer = $("#layer-run");
  // 与身份层 / 确认层同一套焦点管理：记住打开前的焦点、把焦点收进弹层、关闭时还原。
  lastFocus = document.activeElement;
  layer.hidden = false;
  layer.classList.add("is-open");
  document.body.style.overflow = "hidden";
  $("#run-kicker").textContent = kicker;
  const ttl = $("#run-ttl");
  ttl.textContent = title;
  ttl.className = "done__ttl";
  $("#run-progress").hidden = false;
  $("#run-result").hidden = true;
  $("#run-result").textContent = "";
  $("#run-ft").textContent = "";
  $("#run-fill").style.width = "0%";
  $("#run-pct").textContent = "0%";
  $("#run-bytes").textContent = "0 B / 0 B";
  // 进度态没有可点按钮：焦点落在弹层本身（tabindex=-1），Tab 也不会跑到遮罩后面去。
  if (!layer.hasAttribute("tabindex")) layer.setAttribute("tabindex", "-1");
  layer.focus({ preventScroll: true });
}

function closeRun() {
  const layer = $("#layer-run");
  layer.classList.remove("is-open");
  layer.hidden = true;
  document.body.style.overflow = "";
  if (lastFocus && lastFocus.focus) lastFocus.focus();
}

/**
 * 提交**这一整套**：一次 POST、一个 manifest、N 个 zip、一串签名、一个 PR。
 * 语义是「全有全无」（§15 第 3 条已拍）：任一枚不过 ⇒ 整单拒、零 GitHub 写入、签名不烧。
 * 所以这一层不再有「这一枚成功了、那一枚失败了」那种半屏结果 —— 一个动作就一个结论。
 *
 * Turnstile 那一层反而更顺了：部件给的令牌是一次性的，旧那份逐枚提交要在 N 次 POST 之间
 * 续 N 次题（而这件事在本地验不了，本站不许拿真上传去验）；现在整套一次提交只解一次。
 */
async function uploadBatch() {
  if (state.uploading) return;
  // 仓库导入卡：没有 ZIP file part，走 /repo-import/submit + 轮询归档状态的独立链路。
  const remote = remoteCard();
  if (remote) return uploadRemoteBatch(remote);
  const payload = batchPayload();
  if (!payload.modules.length) return;
  state.attempted = true;
  state.lastBatch = payload;
  state.uploading = true;
  state.batchResult = null;
  for (const card of state.cards) card.ack = null;
  renderQueue();
  openRun("正在上传", `正在上传本次提交（${payload.modules.length} 个模块）…`);

  try {
    const { pr, modules, session } = await submitContribution(payload, {
      onProgress: (loaded, total) => {
        const pct = total ? Math.min(100, Math.round((loaded / total) * 100)) : 0;
        $("#run-fill").style.width = `${pct}%`;
        $("#run-pct").textContent = `${pct}%`;
        $("#run-bytes").textContent = `${fmtBytes(loaded)} / ${fmtBytes(total)}`;
      },
    });
    $("#run-fill").style.width = "100%";
    $("#run-pct").textContent = "100%";
    state.batchResult = { ok: true, pr, modules, at: Date.now() };
    // 后端认下了这个人 ⇒ 顺手把会话凭据收下：以后 90 天内再传不用改签名。
    // 应答里没有 `session`（后端还没上线这一档）就什么都不做 —— 页面照旧每次改签名。
    // 走令牌来的这一笔后端不重签（`session` 是 null），adoptSession 见到 null 就原样留着旧令牌。
    adoptSession({ session });
    // 逐枚回执按 id 落回各自的卡：应答里那个 sha256 是**服务端实算**的那一份（§16 第 3 句），
    // 落在卡上上传者才拿得到「我这个字节被算成了什么」，而不是只对着一句「已受理」。
    const acked = new Map();
    for (const m of modules || []) if (m && typeof m.id === "string") acked.set(m.id, m);
    for (const entry of payload.modules) {
      const card = state.cards.find((c) => c.key === entry.card);
      if (card) card.ack = acked.get(entry.id) || { id: entry.id };
    }
    // 这一次成功了 ⇒ 这一串签名在服务端记过账了（用过即废）。随机段当场换掉：
    // 留着它，下一套（新选的包）会拿一串已经烧掉的签名去提交，永远回同一句「用过」。
    if (state.nonce) setNonce(makeNonce());
    // 人机校验令牌是一次性的：这一次已经把它交上去了，服务端（真开了 TURNSTILE_SECRET 时）
    // 也已经验过。留在 state 里，下一套包会拿同一枚去撞「timeout-or-duplicate」，
    // 用户看到的却是「人机校验未通过，请重试」——重试多少次都一样。
    // 顺手让部件回到未解状态：令牌都没了，屏幕上还打着一个绿勾就是骗人。
    dropTurnstileToken();
    resetTurnstileWidget();
    showSuccess(state.batchResult);
  } catch (err) {
    state.batchResult = { ok: false, reason: failReason(err), code: errCode(err), owner: errOwner(err) };
    // 失败路径也要把令牌收回去。Token 是**一次性**的：这次提交失败时它多半已经被
    // siteverify 消费掉了（服务端那句「人机校验未通过，请重试」就是它被用过的样子），
    // 留着它，点「重试」发出去的是同一枚废令牌 —— 用户会看到同一句失败，永远出不来。
    // 网络失败（请求压根没到 Worker）时它其实还活着，但这时让用户重解一次，比让他
    // 反复撞 403 便宜。
    dropTurnstileToken();
    resetTurnstileWidget();
    showFailure(err);
  } finally {
    state.uploading = false;
    renderQueue();
    // 提交掉的那一套不该再出现在签名那一格里：那串已经在服务端记过账了，
    // 屏幕上留着一串还能提交的字符就是让它被再烧一次。
    renderProof();
    refreshGate();
  }
}

/**
 * 仓库导入提交（计划 §7.4）：POST /repo-import/submit 拿到 archiving 后，
 * 继续轮询 status.json 直到 done/failed（最长 180s），再复用 showSuccess/showFailure。
 * 与本地 uploadBatch 的关键差别：不 append 任何 ZIP、不提交签名；票据与 module 声明走 JSON。
 */
async function uploadRemoteBatch(card) {
  if (state.uploading) return;
  const uid = fieldValue("coolapkUid");
  const v = cardValues(card);
  // 先落 remote 批次上下文：会话缺失的兜底 showFailure 也要走仓库导入专用决策（reauth），
  // 而不是落到本地 ZIP 的通用「重试」。
  state.lastBatch = {
    remote: true,
    modules: [{ card: card.key, id: v.id }],
    session: state.session ? state.session.token : "",
  };
  if (!sessionFor(uid) || !state.session || !state.session.token) {
    // 结果层（#layer-run）必须先打开，否则 showFailure 渲染进隐藏节点，用户看不到任何出口。
    openRun("上传失败", "请先核实酷安身份");
    showFailure(
      new BackendError(
        "rejected",
        REPO_IMPORT_ERROR_TEXT.session_required.text,
        "",
        { code: "session_required", owner: "you" }
      )
    );
    return;
  }
  const payload = {
    v: 1,
    ticket: card.remote.ticket,
    session: state.session.token,
    coolapkUid: uid,
    uploader: fieldValue("uploader"),
    pledge: "pledge-v3",
    turnstile: IS_TURNSTILE_CONFIGURED ? state.turnstileToken : "",
    // id / versionCode / sha256 以 Worker 从 status.json 读到的服务端声明值为准；
    // 这里照发表单值仅供一致性比对，不符会被 ticket_mismatch 拒（见 api.js 注释与计划 §4.3）。
    module: {
      id: v.id,
      versionCode: Number(v.versionCode) || 0,
      name: v.name,
      version: v.version,
      author: v.author,
      description: v.description,
      source: normalizeCoolapkUrl(v.source) || v.source,
      repoUrl: normalizeRepoUrl(v.repoUrl) || v.repoUrl,
      authorCoolapkUrl: normalizeCoolapkUserUrl(v.authorCoolapkUrl) || v.authorCoolapkUrl,
      authorGithubUrl: normalizeGithubUserUrl(v.authorGithubUrl) || v.authorGithubUrl,
    },
  };
  state.attempted = true;
  state.uploading = true;
  state.batchResult = null;
  card.ack = null;
  renderQueue();
  openRun("正在提交仓库导入", `正在提交仓库导入（${v.id || "模块"}）…`);

  // 进度层那句帮助文字是静态节点，远程流程借用它显示轮询阶段文案，结束后还原。
  const helpP = $("#run-progress .field__help");
  const helpOld = helpP ? helpP.textContent : "";
  const setRunNote = (text) => {
    if (helpP) helpP.textContent = text;
    const bytes = $("#run-bytes");
    if (bytes) bytes.textContent = text;
  };
  const setBar = (pct) => {
    const fill = $("#run-fill");
    const pctEl = $("#run-pct");
    if (fill) fill.style.width = `${pct}%`;
    if (pctEl) pctEl.textContent = `${pct}%`;
  };

  try {
    setRunNote("正在把票据与模块信息提交给服务端…");
    const accepted = await repoImportSubmit(payload);
    const ticket = accepted.ticket || card.remote.ticket;
    setBar(35);
    // 轮询与终态/超时错误统一走 waitRemoteArchive：失败层「继续查询进度」复用同一套只读逻辑，
    // 不会再发一次 submit。
    const status = await waitRemoteArchive(ticket, { setBar, setRunNote });
    setBar(100);
    card.ack = { id: v.id, sha256: status.sha256 || card.zipSha, assetName: card.remote.assetName };
    state.batchResult = {
      ok: true,
      remote: true,
      pr: (status.result && status.result.pr) || accepted.pr || "",
      modules: [
        {
          id: v.id,
          versionCode: v.versionCode,
          sha256: status.sha256 || card.zipSha,
          assetName: card.remote.assetName,
        },
      ],
      at: Date.now(),
    };
    dropTurnstileToken();
    resetTurnstileWidget();
    showSuccess(state.batchResult);
  } catch (err) {
    state.batchResult = {
      ok: false,
      reason: failReason(err),
      code: errCode(err),
      owner: errOwner(err),
      remote: true,
    };
    dropTurnstileToken();
    resetTurnstileWidget();
    showFailure(err);
  } finally {
    if (helpP) helpP.textContent = helpOld;
    state.uploading = false;
    renderQueue();
    renderProof();
    refreshGate();
  }
}

/** 轮询拿到 error/failed 状态时，把状态文件里的 code/message 转成统一 BackendError（走 showFailure）。 */
function repoStatusToError(status) {
  const code = (status && status.code) || (status && status.state === "failed" ? "repo_import_failed" : "repo_import_error");
  const known = repoImportErrorText(code);
  const message = known
    ? `${known.text}${status.message ? ` 后台说明：「${status.message}」` : ""}`
    : (status && status.message) || "仓库导入在后台处理失败，请稍后重试，或在右上角头像菜单的「上传记录」查看详情。";
  return new BackendError(
    "rejected",
    message,
    JSON.stringify({ state: status.state, code, message: status.message || "" }),
    { code, owner: known ? known.owner : "us" }
  );
}

/** 归档段轮询的进度文案与进度条档位（首次提交与失败层「继续查询进度」共用一份）。 */
const REMOTE_POLL_NOTES = {
  queued: "已排队，等待 GitHub Actions 开始处理…",
  resolving: "正在下载并校验 Release 资产、解析 module.prop…",
  choose: "等待选择候选资产…",
  ready: "解析完成，正在提交归档…",
  archiving: "正在归档到 modules-repo 并创建审核 PR…",
  done: "归档完成，正在整理结果…",
  failed: "后台处理失败，正在整理原因…",
};
const REMOTE_POLL_BARS = { queued: 20, resolving: 55, ready: 70, archiving: 85, done: 100 };

/**
 * 轮询归档终态（done/failed/error），最长 180 秒。
 * - done：返回归一化 status；
 * - failed/error：抛 repoStatusToError 构造的 BackendError（detail 里带 state/code，供决策函数判终态）；
 * - 超时未读到 / 最后一拍仍是非终态：抛 code=repo_import_pending 的 network 错误——
 *   提交可能已受理，调用方（失败层决策）据此只恢复轮询，不重发 submit。
 * 纯读取 status.json（GitHub raw / 镜像），不经过 Worker，也不会产生新的 submit。
 */
async function waitRemoteArchive(ticket, { setBar = () => {}, setRunNote = () => {} } = {}) {
  const status = await pollRepoImport(ticket, {
    until: (st) => ["done", "failed", "error"].includes(st.state),
    timeoutMs: 180000,
    mirrorPrefix: state.mirror ? mirrorPrefix() : "",
    useMirror: Boolean(state.mirror),
    onState: (st) => {
      state.repoImport.status = st.state;
      if (REMOTE_POLL_BARS[st.state]) setBar(REMOTE_POLL_BARS[st.state]);
      setRunNote(REMOTE_POLL_NOTES[st.state] || `后台状态：${st.state}`);
    },
  });
  if (!status) {
    // 超时不等于失败：提交可能已被受理，归档在 Actions 侧继续，上传记录（#/records）仍可查。
    throw new BackendError(
      "network",
      "后台归档仍在进行，等待状态文件超时（最长 180 秒）。提交已被服务端受理，请勿重复提交；可点「继续查询进度」再次读取，或稍后在右上角头像菜单的「上传记录」查看归档与审核 PR 结果。",
      "",
      { code: "repo_import_pending", owner: "us" }
    );
  }
  if (status.state === "failed" || status.state === "error") {
    throw repoStatusToError(status);
  }
  if (status.state !== "done") {
    // 超时最后一拍仍停在 archiving/ready 等非终态：同样按「已受理、稍后查」处理，不能当成功。
    throw new BackendError(
      "network",
      "后台归档仍在进行（当前状态：" +
        (status.state || "未知") +
        "），等待完成超时（最长 180 秒）。提交已被服务端受理，请勿重复提交；可点「继续查询进度」再次读取，或稍后在右上角头像菜单的「上传记录」查看归档与审核 PR 结果。",
      "",
      { code: "repo_import_pending", owner: "us" }
    );
  }
  return status;
}

/** 失败原因一律用服务端原话（api.js 已经把 error/message/reason/detail 都捞出来了）。 */
function failReason(err) {
  return err instanceof BackendError
    ? err.message
    : err && err.message
    ? err.message
    : "上传失败，服务端未说明原因。";
}

/** 后端回的机器可读码（api.js 从响应体的 code 取；不是 JSON 就没有）。 */
function errCode(err) {
  return err instanceof BackendError ? err.code : "";
}

/** 这一句该谁去修：'you' 改这一套 / 'us' 改本站或后端 / 'both' / 'unknown'。 */
function errOwner(err) {
  if (err instanceof BackendError) {
    if (err.kind === "network" || err.kind === "not-configured" || err.kind === "bad-response") return "us";
    return err.owner || "unknown";
  }
  return "unknown";
}

const OWNER_LABEL = {
  you: { chip: "需你处理", cls: "chip--bad" },
  us: { chip: "需本站处理", cls: "chip--warn" },
  both: { chip: "双方均需检查", cls: "chip--warn" },
  unknown: { chip: "暂无法判定责任方", cls: "" },
};

function retryBatch() {
  // 重试发的是**上一次那一套**（state.lastBatch）还是当前队列那一套？
  // 答案：当前队列 —— 但必须重新凑齐才发得出去。用 lastBatch 重试的风险是它里面的 File 对象
  // 可能已经被换掉/移除，那时发出去的集合与签名那串不是同一套（闸前移之后声明进判据，
  // 这种错位就是 sha_mismatch / batch_incomplete 的来源）。凑不齐就回表单去，不硬发。
  const remote = remoteCard();
  const targets = remote ? [] : submitTargets();
  if (!remote && !targets.length) {
    closeRun();
    openConfirm();
    return;
  }
  // 令牌在上一次失败时已经被收回去了（uploadBatch 的 catch 里清的），而 Worker 那边
  // 没令牌就是 403。硬发一次只会让用户再读一遍同一句失败，所以先把他送回 04 区去解。
  if (IS_TURNSTILE_CONFIGURED && !turnstileOk()) {
    closeRun();
    const slot = $("#turnstile-slot");
    slot.hidden = false;
    slot.scrollIntoView?.({ block: "center" });
    ensureTurnstile();
    refreshGate();
    return;
  }
  if (remote) return uploadRemoteBatch(remote);
  uploadBatch();
}

/**
 * 失败层「继续查询进度」（决策 action=poll）：只轮询现有票据的 status.json，
 * 绝不重新调用 /repo-import/submit。用于 submit 超时/网络中断（可能已落 submitted/archiving）、
 * repo_import_pending、ticket_submitted 但最后状态显示在途等场景。
 * 轮询到终态后复用同一套成功/失败结果层；失败时重新走 decideRepoImportRetry 决定下一步。
 */
async function resumeRemotePoll(card) {
  if (state.uploading) return;
  const ticket = (card && card.remote && card.remote.ticket) || state.repoImport.ticket || "";
  if (!/^[0-9a-f]{32}$/.test(ticket)) {
    // 连有效票据都没有（卡片异常/已被移除）：只能重新 prepare。
    restartRepoImportFromFailure(card);
    return;
  }
  state.uploading = true;
  state.batchResult = null;
  renderQueue();
  openRun("正在查询仓库导入进度", "正在读取后台归档状态（不会重新提交）…");

  const helpP = $("#run-progress .field__help");
  const helpOld = helpP ? helpP.textContent : "";
  const setRunNote = (text) => {
    if (helpP) helpP.textContent = text;
    const bytes = $("#run-bytes");
    if (bytes) bytes.textContent = text;
  };
  const setBar = (pct) => {
    const fill = $("#run-fill");
    const pctEl = $("#run-pct");
    if (fill) fill.style.width = `${pct}%`;
    if (pctEl) pctEl.textContent = `${pct}%`;
  };

  try {
    const status = await waitRemoteArchive(ticket, { setBar, setRunNote });
    setBar(100);
    const v = cardValues(card);
    card.ack = { id: v.id, sha256: status.sha256 || card.zipSha, assetName: card.remote.assetName };
    state.batchResult = {
      ok: true,
      remote: true,
      pr: (status.result && status.result.pr) || "",
      modules: [
        {
          id: v.id,
          versionCode: v.versionCode,
          sha256: status.sha256 || card.zipSha,
          assetName: card.remote.assetName,
        },
      ],
      at: Date.now(),
    };
    dropTurnstileToken();
    resetTurnstileWidget();
    showSuccess(state.batchResult);
  } catch (err) {
    state.batchResult = {
      ok: false,
      reason: failReason(err),
      code: errCode(err),
      owner: errOwner(err),
      remote: true,
    };
    dropTurnstileToken();
    resetTurnstileWidget();
    showFailure(err);
  } finally {
    if (helpP) helpP.textContent = helpOld;
    state.uploading = false;
    renderQueue();
    renderProof();
    refreshGate();
  }
}

/**
 * 失败层「重新获取仓库并导入」（决策 action=reprepare）：一次性票据已终态/失效时，
 * 移除旧远程卡、复位仓库导入状态，用同一仓库地址重新走 prepare → 选包 → ready 入队。
 * 绝不重发旧票据的 submit；旧票据若仍在后台收尾，其结果仍可在右上角头像菜单的「上传记录」（#/records）查看。
 */
function restartRepoImportFromFailure(card) {
  const repoUrl =
    (card && card.remote && card.remote.repoUrl) || state.repoImport.repoUrl || "";
  closeRun();
  if (card && state.cards.includes(card)) dropCard(card);
  // dropCard 在「仍有远程卡」时不会复位；这里显式再复位一次，确保 gen/票据/候选/状态行干净。
  resetRepoImportState({ clearUrl: false });
  const input = $("#repo-url");
  if (input) input.value = repoUrl;
  if (repoUrl) {
    // 身份仍有效时会直接重新 prepare；会话失效则 startRepoImport 自己弹身份核实引导。
    startRepoImport();
  } else if (input) {
    input.focus();
  }
}

function resultBody() {
  $("#run-progress").hidden = true;
  const box = $("#run-result");
  box.hidden = false;
  box.textContent = "";
  return box;
}

function showSuccess(res) {
  // 仓库导入成功走专门的结果文案（后台归档 + PR，没有本机签名/文件回执语义）。
  if (res && res.remote) return showRemoteSuccess(res);
  const url_ = safeUrl(res.pr);
  const n = (res.modules && res.modules.length) || (state.lastBatch ? state.lastBatch.modules.length : 0);
  $("#run-kicker").textContent = "审核已提交";
  const ttl = $("#run-ttl");
  ttl.textContent = n > 1 ? `本次上传的 ${n} 个模块均已接收，审核已提交` : "已接收，审核已提交";
  ttl.classList.add("ok");

  const box = resultBody();
  box.append(node("p", null, "服务端已保存全部安装包，并自动提交了仅含模块信息的审核："));
  const link = node("a", null, url_ || "（未获取审核链接）");
  if (url_) {
    link.href = url_;
    link.target = "_blank";
    link.rel = "noopener noreferrer";
    link.className = "mono";
  }
  box.append(link);
  // 逐枚回执：这一格要说得出「哪一枚落成了什么」。服务端应答里的 sha 是**它自己实算**那一份
  //（§16 第 3 句：公开记录只落实算），把它显示出来，用户才能拿它对着自己那个文件核一遍。
  if (res.modules && res.modules.length) {
    const ul = node("ul", "run__mods");
    for (const m of res.modules) {
      const bits = [];
      if (m.versionCode !== undefined) bits.push(`版本代号 ${m.versionCode}`);
      if (m.assetName) bits.push(m.assetName);
      if (m.sha256) bits.push(`服务端实际计算的校验值 ${String(m.sha256).slice(0, 16)}…`);
      ul.append(node("li", null, `${m.id || "（未提供 ID）"} · ${bits.join(" · ") || "已接收"}`));
    }
    box.append(node("p", "done__kicker", `本次保存的 ${res.modules.length} 个模块`));
    box.append(ul);
  }

  const ul = node("ul", "next");
  // 第 4 条说的是「签名接下来怎么办」，两条路走的是两件事：
  // 会话档这一次根本没发签名（batchPayload 里 session 那一格顶掉了签名校验段），
  // 说「签名已经记账、要再改一次」就是假话 —— 用户会去找那一串根本不存在的签名。
  const viaSession = Boolean(state.lastBatch && state.lastBatch.session);
  for (const text of [
    "进入审核可查看进度及每个模块的完整信息。",
    // 这句原来说「对已收录模块的版本更新不会自动合入」—— 与契约 §4.1 同源的假话。
    // 新模块与版本更新走的是同一套机器判据，过了都自动进索引；差别只在「这一枚是不是你的」。
    "新模块与更新使用同一套自动检查，通过后自动收录。更新额外校验发布者身份：仅原作者可发布。",
    "审核合并后，这些模块才会进入模块商店，其他用户才能在管理器中搜索并一键安装。",
    viaSession
      ? "本次使用会话凭据（90 天内免改签名），酷安签名未被修改；下次上传同样无需修改。"
      : "本次签名已使用，且不可重复使用。如需上传其他安装包，页面会生成新的签名，需再次修改酷安签名。",
  ])
    ul.append(node("li", null, text));
  box.append(node("p", "done__kicker", "接下来"));
  box.append(ul);

  const ft = $("#run-ft");
  const again = node("button", "btn btn--go", "清空并上传下一批");
  again.type = "button";
  again.addEventListener("click", () => {
    closeRun();
    resetForm();
  });
  ft.append(again);
  const stay = node("button", "btn btn--ghost", "关闭");
  stay.type = "button";
  stay.addEventListener("click", closeRun);
  ft.append(stay);
  // 结果出来后焦点移到第一个操作按钮（进度态落在弹层自身的那一下到此交棒）。
  again.focus({ preventScroll: true });
}

/**
 * 仓库导入成功结果层（计划 §7.4）：Actions 已从 Release 取包归档并创建审核 PR。
 * 复用 #layer-run / #run-result 与同一套按钮，只替换文案与回执字段。
 */
function showRemoteSuccess(res) {
  const url_ = safeUrl(res.pr);
  const n = (res.modules && res.modules.length) || 1;
  $("#run-kicker").textContent = "仓库导入已完成";
  const ttl = $("#run-ttl");
  ttl.textContent = "后台已从 Release 取包归档，并创建审核 PR";
  ttl.classList.add("ok");

  const box = resultBody();
  box.append(node("p", null, "GitHub Actions 已下载所选 Release 资产、校验 sha256 与大小、归档到 modules-repo，并自动提交了仅含模块信息的审核 PR："));
  const link = node("a", null, url_ || "（暂未获取审核链接，可稍后在上传记录中查看）");
  if (url_) {
    link.href = url_;
    link.target = "_blank";
    link.rel = "noopener noreferrer";
    link.className = "mono";
  }
  box.append(link);

  if (res.modules && res.modules.length) {
    const ul = node("ul", "run__mods");
    for (const m of res.modules) {
      const bits = [];
      if (m.versionCode !== undefined) bits.push(`版本代号 ${m.versionCode}`);
      if (m.assetName) bits.push(m.assetName);
      if (m.sha256) bits.push(`归档校验值 ${String(m.sha256).slice(0, 16)}…`);
      ul.append(node("li", null, `${m.id || "（未提供 ID）"} · ${bits.join(" · ") || "已归档"}`));
    }
    box.append(node("p", "done__kicker", `本次仓库导入的 ${res.modules.length} 个模块`));
    box.append(ul);
  }

  const ul = node("ul", "next");
  for (const text of [
    "审核 PR 合并后，模块才会进入模块商店；审核进度可在右上角头像菜单的「上传记录」查询。",
    "新模块与更新使用同一套自动检查，通过后自动收录。更新额外校验发布者身份：仅原作者可发布。",
    "本次使用已核实身份的 90 天会话令牌，酷安签名未被修改；仓库导入不会在本机留下 ZIP 文件。",
    "若归档后又替换了 Release 资产，服务端会在提交阶段按校验值拦截（asset_changed），需重新获取候选。",
  ]) {
    ul.append(node("li", null, text));
  }
  box.append(node("p", "done__kicker", "接下来"));
  box.append(ul);

  const ft = $("#run-ft");
  const again = node("button", "btn btn--go", "清空并导入下一个");
  again.type = "button";
  again.addEventListener("click", () => {
    closeRun();
    resetForm();
  });
  ft.append(again);
  const stay = node("button", "btn btn--ghost", "关闭");
  stay.type = "button";
  stay.addEventListener("click", closeRun);
  ft.append(stay);
  again.focus({ preventScroll: true });
}


/**
 * 服务端只有两种说法意味着这一串签名真的被烧掉了：用过它，或者它可能已经变成了一条上传。
 * 只有这两种才重掷随机段。其余失败（400 字段问题、403 平台侧读不出记录）不轮换 ——
 * 签名绑包体之后重试同一个签名是有效的（Task 9），无故轮换等于让用户白抄一次签名。
 *
 * 判据首选机器可读的失败码：Worker 已给「签名已用过」这条回 `code: "proof_used"` —— 就写在
 * used-nonce 命中的那条 403 响应体字面量里（contrib/worker/src/index.ts:2318）。跨仓库自检在
 * --require-backend 下刮后端源码里的失败码集合与本文件逐字对齐，本机走的是真检查、不是 skip：
 * 码这一半已经两头对上。
 * 文案匹配（NONCE_SPENT_RE）继续留着当退路 —— 码随部署到达线上之前，以及响应体不是 JSON 的
 * 场合，它仍是唯一信号。两个判据并起来才是这次要的：后端改文案时不再静默停止轮换，后端没回
 * code 时行为与今天一致。
 * 如实标注其中一支：`可能已(?:经)?提交成功` 今天没有任何可发的后端文案与之对应（整个
 * worker/src 搜不到「可能已」「提交成功」这两个说法）。真正的「可能已经提交成功」发生在客户端
 * —— 网络失败、上传中断、看不懂的应答，而这些按上面的判据刻意不轮换：重试若真撞上 used-nonce，
 * 由 proof_used 码当场接住。留着这一支是前向兼容钩子：服务端将来真发这类说法时两端当场一起转，
 * 不需要谁记得回来改这个正则。
 */
const NONCE_SPENT_RE = /口令已(?:经)?用过|可能已(?:经)?提交成功/;

/** 从后端响应体里取机器可读的失败码；响应不是 JSON（网关的 HTML、纯文本）时返回空串。 */
function backendCode(err) {
  const raw = err instanceof BackendError && typeof err.detail === "string" ? err.detail : "";
  if (!raw) return "";
  let parsed;
  try {
    parsed = JSON.parse(raw);
  } catch {
    return "";
  }
  return parsed && typeof parsed.code === "string" ? parsed.code : "";
}

/** 这一串签名是不是真的被烧掉了：码优先，文案兜底。 */
function proofWasSpent(err, reason) {
  return backendCode(err) === "proof_used" || NONCE_SPENT_RE.test(reason);
}

function showFailure(err) {
  $("#run-kicker").textContent = "上传失败";
  const ttl = $("#run-ttl");
  const n = state.lastBatch ? state.lastBatch.modules.length : 0;
  ttl.textContent = n > 1 ? `本次上传的 ${n} 个模块均未成功` : "本次上传失败";
  ttl.classList.add("bad");

  const box = resultBody();
  const reason = failReason(err);
  const owner = errOwner(err);
  const label = OWNER_LABEL[owner] || OWNER_LABEL.unknown;
  // 先说这一句该谁去修，再贴服务端原话。「是你的包的问题」与「是我们的服务的问题」
  // 混成同一句是这个站写过的那种假话：两种失败要用户做的事正好相反。
  const head = node("div", "reason__hd");
  head.append(node("span", `chip${label.cls ? " " + label.cls : ""}`, label.chip));
  const code = errCode(err) || (err && err.code) || "";
  if (code) head.append(node("span", "reason__code", `code: ${code}`));
  box.append(head);
  box.append(node("p", null, "服务端返回："));
  box.append(node("div", "reason", reason));

  // 全有全无不是「保守起见」那种口彩，是 §15 第 3 条拍下的语义：说清楚它意味着什么。
  // 仓库导入走独立提交链路，没有本机签名/文件 part，措辞换成票据与归档语义（本地原句逐字保留）。
  const remoteFail = Boolean(state.lastBatch && state.lastBatch.remote);
  box.append(
    node(
      "p",
      "run__scope",
      remoteFail
        ? "仓库导入单独提交，全有全无：任一环节未通过（身份令牌失效、票据过期、提交内容与后台解析不一致、Release 资产在归档时被替换等）都不会创建归档 PR，GitHub 上不会写入任何内容，也不会消耗签名或酷安口令。"
        : `本次上传整批提交，全有全无：任一模块未通过，整批退回，GitHub 上不会写入任何内容，` +
          `签名也不会被消耗。因此${n > 1 ? `这 ${n} 个模块` : "该模块"}要么全部收录，要么全部保留在你手中，不会出现只上传成功一部分的情况。`
    )
  );

  let proofRotated = false;
  if (proofWasSpent(err, reason)) {
    // 这一串确实烧掉了：重掷那**一份**随机段（整套就一份），签名行现算新的一串，清单跟着刷新。
    setNonce(makeNonce());
    // 重试按钮复用上一份载荷，不同步的话它会带着已经烧掉的那串再打一次，永远回同一句指控。
    if (state.lastBatch) state.lastBatch = { ...state.lastBatch, nonce: state.nonce };
    renderProof();
    refreshGate();
    renderQueue();
    proofRotated = true;
  }

  // 仓库导入失败层按「错误码 + HTTP 状态 + 最后已知 status.json 状态」决定主动作：
  // 一次性票据终态/失效 → 重新 prepare；超时/可能已受理 → 只轮询；瞬时错误 → 才允许重发 submit。
  // 本地 ZIP 批量上传不走这套，仍用下面的通用归属提示与「重试」。
  const remoteDecision = remoteFail
    ? decideRepoImportRetry(err, { lastState: state.repoImport.status })
    : null;

  if (remoteDecision) {
    box.append(node("p", null, remoteDecision.hint));
  } else if (err instanceof BackendError && (err.kind === "network" || err.kind === "not-configured")) {
    const hint = node("p");
    hint.append(
      "此类失败通常无需修改内容：需要本站处理（服务端未正常响应）。"
    );
    box.append(hint);
  } else if (owner === "us") {
    box.append(
      node(
        "p",
        null,
        "此错误无需修改安装包：包、字段与签名均无需改动。请稍后重试；若仍失败，请将本页信息反馈给站点。表单与已选安装包会保留。"
      )
    );
  } else {
    box.append(
      node(
        "p",
        null,
        "表单与已选安装包会保留，修改后可直接重试本次上传，无需重新填写或选择文件。"
      )
    );
  }

  // 换串这件事必须让用户当场看见：签名里那串已经不通过了，不重抄一次就永远 403。
  if (proofRotated)
    box.append(
      node(
        "p",
        null,
        "签名已更换：表单中显示的是新签名，原签名已作废。" +
          "请先将新签名填入酷安并保存，再返回重试；未修改即重试，服务端仍会拒绝。" +
          "新签名覆盖本次上传的全部模块，一次上传只需修改一次签名。"
      )
    );

  const ft = $("#run-ft");
  // 失败层可能在同一次打开内被「继续查询进度」再次触发（openRun 已清过一次）；
  // 这里渲染前再清一次，保证任何调用路径下按钮都不会堆叠。
  ft.textContent = "";
  if (remoteDecision) {
    // —— 仓库导入：主动作随决策变化，绝不再无条件重发一次性票据的 submit ——
    const action = remoteDecision.action;
    const remote = remoteCard();
    const closeAndFocusForm = () => {
      closeRun();
      $("#f-id").focus();
    };
    if (action === REPO_IMPORT_RETRY_ACTION.DISMISS) {
      // 功能未开启 / 票据数达上限：没有可重试动作，只给关闭。
      const close = node("button", "btn btn--go", remoteDecision.button);
      close.type = "button";
      close.addEventListener("click", closeRun);
      ft.append(close);
      return;
    }
    const primary = node("button", "btn btn--go", remoteDecision.button);
    primary.type = "button";
    primary.addEventListener("click", () => {
      if (action === REPO_IMPORT_RETRY_ACTION.RESUBMIT) {
        // 仍走 retryBatch：那里保留 Turnstile 令牌检查与 uploadRemoteBatch 重发逻辑。
        retryBatch();
      } else if (action === REPO_IMPORT_RETRY_ACTION.POLL) {
        if (remote) resumeRemotePoll(remote);
        else restartRepoImportFromFailure(null);
      } else if (action === REPO_IMPORT_RETRY_ACTION.REPREPARE) {
        restartRepoImportFromFailure(remote);
      } else if (action === REPO_IMPORT_RETRY_ACTION.REAUTH) {
        closeRun();
        if (typeof openAuthPrompt === "function") openAuthPrompt();
      } else if (action === REPO_IMPORT_RETRY_ACTION.EDIT) {
        // EDIT：返回表单修改。
        closeAndFocusForm();
      } else {
        // 未知动作兜底：关闭弹层，避免出现点了没反应的主按钮。
        closeRun();
      }
    });
    ft.append(primary);
    // 次按钮：决策可显式给 secondary（poll↔reprepare 互为退路）；否则 EDIT 给「关闭」，
    // 其余动作保留「返回修改」退路。
    const secondary = remoteDecision.secondary;
    const ghostLabel = secondary
      ? secondary.button
      : action === REPO_IMPORT_RETRY_ACTION.EDIT
        ? "关闭"
        : "返回修改";
    const ghost = node("button", "btn btn--ghost", ghostLabel);
    ghost.type = "button";
    ghost.addEventListener("click", () => {
      if (secondary) {
        if (secondary.action === REPO_IMPORT_RETRY_ACTION.POLL) {
          if (remote) resumeRemotePoll(remote);
          else restartRepoImportFromFailure(null);
        } else if (secondary.action === REPO_IMPORT_RETRY_ACTION.REPREPARE) {
          restartRepoImportFromFailure(remote);
        } else if (secondary.action === REPO_IMPORT_RETRY_ACTION.REAUTH) {
          closeRun();
          if (typeof openAuthPrompt === "function") openAuthPrompt();
        } else {
          closeRun();
        }
        return;
      }
      if (action === REPO_IMPORT_RETRY_ACTION.EDIT) closeRun();
      else closeAndFocusForm();
    });
    ft.append(ghost);
    return;
  }

  const retry = node("button", "btn btn--go", n > 1 ? `重试本次上传（${n} 个）` : "重试");
  retry.type = "button";
  retry.addEventListener("click", () => retryBatch());
  ft.append(retry);
  const back = node("button", "btn btn--ghost", "返回修改");
  back.type = "button";
  back.addEventListener("click", () => {
    closeRun();
    $("#f-id").focus();
  });
  ft.append(back);
}

function uidLine() {
  const uid = fieldValue("coolapkUid");
  if (!uid) return "未填写";
  const local = { idle: "未核实", checking: "核实中…", invalid: "格式不正确", need_session: "待核实身份" };
  const label = local[state.uidStatus] || USER_STATUS[state.uidStatus]?.title || state.uidStatus;
  const nick = state.uidInfo && state.uidInfo.nickname ? `${state.uidInfo.nickname} · ` : "";
  return `${nick}${uid} · ${label}`;
}

function resetForm() {
  $("#form").reset();
  clearQueue();
  state.attempted = false;
  state.uidStatus = "idle";
  state.uidInfo = null;
  state.nonce = "";
  state.zipSha = ""; // 两个来源一起归零：nonce 与整包哈希（clearQueue 那份是包没了就清，这里是换上传）
  $("#uid-check").hidden = true;
  renderProof(); // nonce 清空后这一行跟着收起，别留一串还能提交的旧签名在屏幕上
  syncUploaderField(); // 顺手把 readOnly / 标签 / 说明一起还原，别留一个锁着的空框
  $$(".field").forEach((f) => f.classList.remove("is-bad", "is-pre"));
  // 二选一那句错误不属于任何一格，清不了 .field —— 单独摘掉
  const pairErr = $("#src-err");
  if (pairErr) pairErr.classList.remove("is-on");
  // 上传成功后再传一枚：确认层那一枚勾要复原成未勾，别把上一轮的「我已知晓」带进下一次。
  // （Escape 关层不清勾，所以复原只能放在这里 —— 那是「还没传成」与「传成了」的分界。）
  const ack = $("#ck-confirm");
  if (ack) ack.checked = false;
  const goBtn = $("#confirm-go");
  if (goBtn) goBtn.disabled = true;
  refreshGate();
  location.hash = "#/submit";
}

/* ------------------------------------------------------- 02 已收录模块视图 */

/** 模块商店读取期间的骨架卡：形状按真实卡片（标题 / 描述 / 底栏）排好，
    数据到了整块替换 —— 页面不会先空一段、再突然长出一列。 */
function skeletonCard(i) {
  const li = node("li", "mod mod--sk");
  li.setAttribute("aria-hidden", "true");
  li.style.setProperty("--sk-delay", `${i * 90}ms`);
  li.append(node("div", "sk sk--nm"));
  li.append(node("div", "sk sk--ds"));
  li.append(node("div", "sk sk--ft"));
  return li;
}

/* ---------------------------------------------- 模块商店筛选与排序（工具条下方的 .filters） */

/** 排序键的合法取值（不含默认的空串），与 index.html 的下拉选项一一对应。 */
const INDEX_SORTS = ["heat", "recent", "name"];
const RISK_CHIP_LABELS = { low: "低风险", medium: "中风险", high: "高风险" };
/** 能力特征芯片的短标签：比卡片详情里那句完整说明短，只为了塞进一行芯片。 */
const FEATURE_CHIP_LABELS = {
  network: "联网",
  exec: "执行命令",
  binary: "含二进制",
  system: "修改系统设置",
  delete: "删除文件",
  privacy: "隐私类字串",
  partial: "未完全审阅",
};

/** 按固定词表顺序过滤并去重 URL 里的一串取值（非法值、重复值、空串一律丢掉）。 */
function pickAllowed(raw, allowed) {
  const set = new Set(String(raw || "").split(","));
  return allowed.filter((v) => set.has(v));
}

/** 当前是否有任何筛选条件在生效（不含搜索词与排序：那两格各有自己的控件）。 */
function activeIndexFilters() {
  return (
    state.risk.length > 0 ||
    state.feat.length > 0 ||
    state.repoOnly ||
    state.author !== "" ||
    state.uploader !== ""
  );
}

/** 把地址栏参数读进 state 与搜索框（进入模块商店这一屏时调用；缺省参数即全部重置）。 */
function readIndexParams(params) {
  state.query = params.get("q") || "";
  const qInput = $("#q");
  if (qInput) qInput.value = state.query;
  const sort = params.get("sort") || "";
  state.sort = INDEX_SORTS.includes(sort) ? sort : "";
  state.risk = pickAllowed(params.get("risk"), MODULE_RISKS);
  state.feat = pickAllowed(params.get("feat"), AUTO_CHECK_FEATURES);
  state.repoOnly = params.get("repo") === "1";
  state.author = (params.get("author") || "").trim();
  state.uploader = (params.get("uploader") || "").trim();
}

/** 由 state 拼出规范的模块商店地址（默认值不写进地址，分享链接尽量短）。 */
function indexHash() {
  const params = new URLSearchParams();
  if (state.query.trim()) params.set("q", state.query);
  if (state.sort) params.set("sort", state.sort);
  if (state.risk.length) params.set("risk", state.risk.join(","));
  if (state.feat.length) params.set("feat", state.feat.join(","));
  if (state.repoOnly) params.set("repo", "1");
  if (state.author) params.set("author", state.author);
  if (state.uploader) params.set("uploader", state.uploader);
  // 列表参数里的逗号按原样留在地址里（risk=low,medium 比 low%2Cmedium 好读）；
  // URLSearchParams 解析时照样按一个值读回来。
  return canonicalHash("index", params).replace(/%2C/gi, ",");
}

/** 原地替换地址栏（不往后退历史里塞记录），已在模块商店时地址没变就不动。 */
function syncIndexHash() {
  if (parseHash().name !== "index") return;
  const next = indexHash();
  if (location.hash !== next) history.replaceState(null, "", next);
}

/** 筛选或排序一变就写地址栏并重画；搜索框自己的防抖走 bindSearch。 */
function commitIndexView() {
  syncIndexHash();
  if (parseHash().name === "index") renderIndex();
}

/** 「清除筛选」：只清筛选条件，搜索词与排序保持原样（排序下拉自己有“默认”选项）。 */
function clearIndexFilters() {
  state.risk = [];
  state.feat = [];
  state.repoOnly = false;
  state.author = "";
  state.uploader = "";
  commitIndexView();
}

const customSelectUIs = [];
const customSelectUI = new WeakMap();

/** 把原生 select 藏起来，换成和站内面板同款的下拉按钮 + 浮层菜单；原 select 仍负责值/事件。 */
function enhanceFilterSelect(select) {
  if (!select || customSelectUI.has(select)) return;
  const wrap = select.closest(".fsel");
  if (!wrap) return;
  const menuId = `${select.id}-menu`;
  const btn = node("button", "fsel__btn");
  btn.type = "button";
  btn.setAttribute("aria-haspopup", "listbox");
  btn.setAttribute("aria-expanded", "false");
  btn.setAttribute("aria-controls", menuId);
  const val = node("span", "fsel__val");
  const caret = node("span", "fsel__caret");
  caret.setAttribute("aria-hidden", "true");
  caret.innerHTML =
    '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M6 9l6 6 6-6"/></svg>';
  btn.append(val, caret);
  const menu = node("div", "fsel__menu");
  menu.id = menuId;
  menu.setAttribute("role", "listbox");
  menu.hidden = true;
  select.hidden = true;
  select.tabIndex = -1;
  wrap.append(btn, menu);

  let close = () => {};
  let open = () => {};
  const sync = () => {
    const options = [...select.options];
    const current = options.find((o) => o.value === select.value) || options[0];
    val.textContent = current ? current.textContent : "请选择";
    btn.setAttribute("aria-label", `${select.getAttribute("aria-label") || "选择"}：${val.textContent}`);
    menu.textContent = "";
    for (const o of options) {
      const opt = node("button", "fsel__opt", o.textContent);
      opt.type = "button";
      opt.setAttribute("role", "option");
      opt.dataset.value = o.value;
      const on = o.value === select.value;
      opt.classList.toggle("is-on", on);
      opt.setAttribute("aria-selected", on ? "true" : "false");
      opt.addEventListener("click", () => {
        if (select.value !== o.value) {
          select.value = o.value;
          select.dispatchEvent(new Event("change", { bubbles: true }));
        }
        close(true);
      });
      menu.append(opt);
    }
  };
  close = (focusBtn = false) => {
    if (menu.hidden) return;
    menu.hidden = true;
    btn.setAttribute("aria-expanded", "false");
    wrap.classList.remove("is-open");
    if (focusBtn) btn.focus();
  };
  open = () => {
    for (const other of customSelectUIs) {
      if (other.select !== select) other.close(false);
    }
    menu.hidden = false;
    btn.setAttribute("aria-expanded", "true");
    wrap.classList.add("is-open");
  };
  btn.addEventListener("click", (e) => {
    e.stopPropagation();
    if (menu.hidden) open();
    else close();
  });
  btn.addEventListener("keydown", (e) => {
    if (e.key !== "ArrowDown" && e.key !== "ArrowUp") return;
    e.preventDefault();
    open();
    const opts = [...menu.children];
    const chosen = menu.querySelector(".is-on") || opts[0];
    if (chosen) chosen.focus();
  });
  menu.addEventListener("keydown", (e) => {
    const opts = [...menu.children];
    if (!opts.length) return;
    const idx = opts.indexOf(document.activeElement);
    if (e.key === "ArrowDown" || e.key === "ArrowUp") {
      e.preventDefault();
      const next = e.key === "ArrowDown" ? Math.min(idx + 1, opts.length - 1) : Math.max(idx - 1, 0);
      opts[next].focus();
    } else if (e.key === "Home" || e.key === "End") {
      e.preventDefault();
      opts[e.key === "Home" ? 0 : opts.length - 1].focus();
    } else if (e.key === "Escape") {
      e.preventDefault();
      close(true);
    } else if (e.key === "Tab") {
      close(false);
    }
  });
  const ui = { select, wrap, btn, menu, close, sync };
  customSelectUIs.push(ui);
  customSelectUI.set(select, ui);
  sync();
}

function syncCustomSelect(select) {
  const ui = customSelectUI.get(select);
  if (ui) ui.sync();
}

/** 建一次筛选芯片与下拉/按钮的事件绑定（静态节点只绑一次）。 */
function buildIndexFilterControls() {
  const riskBox = $("#fi-risk");
  if (!riskBox) return; // 页面里没有这一块（旧缓存裁剪版）就当功能不存在
  for (const key of MODULE_RISKS) {
    const b = node("button", "fchip", RISK_CHIP_LABELS[key] || key);
    b.type = "button";
    b.dataset.risk = key;
    b.setAttribute("aria-pressed", "false");
    b.addEventListener("click", () => {
      const on = state.risk.includes(key);
      state.risk = on ? state.risk.filter((v) => v !== key) : MODULE_RISKS.filter((v) => v === key || state.risk.includes(v));
      commitIndexView();
    });
    riskBox.append(b);
  }
  const featBox = $("#fi-feat");
  for (const key of AUTO_CHECK_FEATURES) {
    const label = FEATURE_CHIP_LABELS[key] || key;
    const b = node("button", "fchip", label);
    b.type = "button";
    b.dataset.feat = key;
    b.setAttribute("aria-pressed", "false");
    b.addEventListener("click", () => {
      const on = state.feat.includes(key);
      state.feat = on ? state.feat.filter((v) => v !== key) : AUTO_CHECK_FEATURES.filter((v) => v === key || state.feat.includes(v));
      commitIndexView();
    });
    featBox.append(b);
  }
  const repo = $("#fi-repo");
  repo.addEventListener("click", () => {
    state.repoOnly = !state.repoOnly;
    commitIndexView();
  });
  $("#fi-sort").addEventListener("change", (e) => {
    state.sort = INDEX_SORTS.includes(e.target.value) ? e.target.value : "";
    commitIndexView();
  });
  $("#fi-author").addEventListener("change", (e) => {
    state.author = e.target.value;
    commitIndexView();
  });
  $("#fi-uploader").addEventListener("change", (e) => {
    state.uploader = e.target.value;
    commitIndexView();
  });
  $("#fi-clear").addEventListener("click", clearIndexFilters);
  for (const sel of [$("#fi-author"), $("#fi-uploader"), $("#fi-sort")]) enhanceFilterSelect(sel);
  document.addEventListener("click", (e) => {
    const target = e.target instanceof Element ? e.target : null;
    for (const ui of customSelectUIs) {
      if (!target || !ui.wrap.contains(target)) ui.close(false);
    }
  });
  window.addEventListener("resize", () => {
    for (const ui of customSelectUIs) ui.close(false);
  });
}

// 筛选控件只在模块商店真的开过之后才需要：启动时不上传页不该先建一套控件、挂一批监听。
let indexFilterControlsBuilt = false;
function ensureIndexFilterControls() {
  if (indexFilterControlsBuilt) return;
  indexFilterControlsBuilt = true;
  buildIndexFilterControls();
}

/** 作者 / 上传者下拉的选项：动态去重 + 计数；当前值不在选项里（链接写着一个已消失的作者）也保留显示。 */
function fillFacetSelect(select, items, current, allLabel) {
  const opts = [];
  const add = (value, text) => {
    const o = node("option", null, text);
    o.value = value;
    opts.push(o);
  };
  add("", allLabel);
  let found = false;
  for (const it of items) {
    if (it.value === current) found = true;
    add(it.value, `${it.value}（${it.count}）`);
  }
  if (current && !found) add(current, `${current}（0）`);
  select.replaceChildren(...opts);
  select.value = current;
  syncCustomSelect(select);
}

/** 把 state 里的筛选/排序状态画到控件上（选项、选中态、清除按钮显隐）。 */
function paintIndexFilters(modules) {
  const box = $("#index-filters");
  if (!box) return;
  box.hidden = false;
  const facets = moduleFacets(modules);
  fillFacetSelect($("#fi-author"), facets.authors, state.author, "全部作者");
  fillFacetSelect($("#fi-uploader"), facets.uploaders, state.uploader, "全部上传者");
  const sortSelect = $("#fi-sort");
  sortSelect.value = state.sort;
  syncCustomSelect(sortSelect);
  for (const b of $$("#fi-risk .fchip")) {
    const on = state.risk.includes(b.dataset.risk);
    b.classList.toggle("is-on", on);
    b.setAttribute("aria-pressed", on ? "true" : "false");
  }
  for (const b of $$("#fi-feat .fchip")) {
    const on = state.feat.includes(b.dataset.feat);
    b.classList.toggle("is-on", on);
    b.setAttribute("aria-pressed", on ? "true" : "false");
  }
  const repo = $("#fi-repo");
  repo.classList.toggle("is-on", state.repoOnly);
  repo.setAttribute("aria-pressed", state.repoOnly ? "true" : "false");
  $("#fi-clear").hidden = !activeIndexFilters();
}

function renderIndex() {
  const list = $("#mods");
  const shell = $("#index-state");
  const filtersBox = $("#index-filters");
  list.removeAttribute("aria-busy");
  // 早退分支（未配置 / 加载失败 / 骨架屏）里不显示筛选条，数据到位后由 paintIndexFilters 亮出来。
  if (filtersBox) filtersBox.hidden = true;

  if (!IS_INDEX_CONFIGURED) {
    list.textContent = "";
    $("#count").textContent = "";
    $("#index-readout").textContent = "模块商店地址未配置 · 暂无数据";
    $("#index-readout").classList.add("bad");
    shell.hidden = false;
    shell.textContent = "";
    shell.append(node("div", "empty__t", "模块商店地址未配置"));
    shell.append(
      node(
        "p",
        null,
        "本站尚未接入模块商店，暂无内容。"
      )
    );
    const go = node("a", "btn btn--ghost btn--sm", "看看这个站接了什么");
    go.href = "#/about";
    shell.append(go);
    return;
  }

  let staleError = "";
  if (state.indexError) {
    if (!state.index) {
      list.textContent = "";
      $("#index-readout").textContent = "无法读取模块商店";
      $("#index-readout").classList.add("bad");
      shell.hidden = false;
      shell.textContent = "";
      shell.append(node("div", "empty__t", "模块商店加载失败"));
      shell.append(node("p", null, state.indexError));
      const retry = node("button", "btn btn--ghost btn--sm", "重试");
      retry.type = "button";
      retry.addEventListener("click", loadIndex);
      shell.append(retry);
      return;
    }
    /* 回源失败但本地还有旧缓存：不能在这里提前 return —— 那会把筛选条藏掉、列表停在旧画面，
       筛选/排序/搜索也都点不动。记下错误照常走下面的筛选、排序与列表绘制，
       「缓存数据，可能不是最新」的提示与重试按钮交给 paintStaleNotice() 放进外壳。 */
    staleError = state.indexError;
  }

  if (!state.index) {
    $("#index-readout").textContent = "正在读取模块商店…";
    shell.hidden = true;
    shell.textContent = "";
    list.hidden = false;
    list.setAttribute("aria-busy", "true");
    list.textContent = "";
    state.commentOpen = "";
    for (let i = 0; i < 3; i += 1) list.append(skeletonCard(i));
    loadIndex();
    return;
  }

  // 这一批行是新画的：按钮与面板的重画入口按这一批重新登记（见 engageBar / commentPanel），
  // 旧闭包再画也只是画在已经被丢掉的节点上。清表要放在三个早退分支**之后** —— 上面那几支
  // 一行都没重画，先清就把还挂在页面上的那批按钮的重画能力一起废了。
  engagePainters.clear();
  commentPainters.clear();

  const { lastUpdate, modules } = state.index;
  const idxReadout = $("#index-readout");
  if (staleError) {
    idxReadout.textContent = "无法刷新模块商店 · 展示本地缓存，可能不是最新";
    idxReadout.classList.add("bad");
  } else {
    idxReadout.classList.remove("bad");
    // 日期包成 .nb 块整体不断行（「更新 2026-10-」/「11 11:02」拆开读起来像两段）
    idxReadout.replaceChildren(
      `公共模块商店 · ${modules.length} 个模块`,
      ...(lastUpdate ? [" · 更新 ", node("span", "nb", fmtDate(lastUpdate))] : [])
    );
  }

  /** 回源失败但还有旧缓存时，把「缓存数据，可能不是最新」提示和重试按钮放进外壳（与空态共用同一块）。 */
  const paintStaleNotice = () => {
    if (!staleError) return;
    shell.hidden = false;
    shell.textContent = "";
    shell.append(node("p", null, `${staleError}（以下为本地缓存数据，可能不是最新）`));
    const retry = node("button", "btn btn--ghost btn--sm", "重试");
    retry.type = "button";
    retry.addEventListener("click", loadIndex);
    shell.append(retry);
  };

  const q = state.query;
  const low = q.trim().toLowerCase();
  // 筛选与排序口径全在 api.js 的 selectModules 里（自检直接测那份），这里只传当前状态。
  const shown = selectModules(modules, {
    query: q,
    sort: state.sort,
    risk: state.risk,
    feat: state.feat,
    repoOnly: state.repoOnly,
    author: state.author,
    uploader: state.uploader,
  });
  ensureIndexFilterControls();
  paintIndexFilters(modules);

  $("#count").textContent = "";
  const c = $("#count");
  c.append(node("b", null, shown.length));
  c.append(` 个 / 共 ${modules.length}`);

  list.textContent = "";
  if (!shown.length) {
    state.commentOpen = "";
    list.hidden = true;
    shell.hidden = false;
    shell.textContent = "";
    paintStaleNotice();
    const filtered = activeIndexFilters();
    const matched = low ? selectModules(modules, { query: q }).length : 0;
    // 筛选把结果筛空时，跟下架公示无关：给“放宽/清除筛选”的出口，不去查公示。
    // 但「搜索词本身就一条都搜不到」仍走下面的原逻辑（查一次公示看是不是被下架了）。
    if (filtered && !(low && matched === 0)) {
      shell.append(
        node(
          "div",
          "empty__t",
          low ? "没有同时符合搜索与筛选条件的模块" : "没有符合筛选条件的模块"
        )
      );
      shell.append(
        node(
          "p",
          null,
          low && matched
            ? `匹配「${q}」的模块有 ${matched} 个，但都不符合当前筛选条件。可以放宽或清除筛选再看。`
            : "当前筛选条件组合下没有模块。可以放宽条件，或清除筛选查看全部。"
        )
      );
      const clear = node("button", "btn btn--ghost btn--sm", "清除筛选");
      clear.type = "button";
      clear.addEventListener("click", clearIndexFilters);
      shell.append(clear);
      return;
    }
    if (!low) {
      shell.append(node("div", "empty__t", "模块商店中还没有模块"));
      shell.append(node("p", null, "第一个模块上传并通过检查后，会出现在这里。"));
      return;
    }
    shell.append(node("div", "empty__t", `模块商店中没有「${q}」`));
    const hit = ledgerHitFor(q);
    if (hit) {
      shell.append(
        node(
          "p",
          null,
          `查询到一条处置记录：${incTitle(hit)}（${KIND_LABELS[hit.kind] || "其他处置"}）` +
            `。原因：${REASON_LABELS[hit.reason] || hit.reason || "见条目中的理由"}。` +
            "该模块并非未被上传，而是已被下架或拒收，因此不在模块商店中。"
        )
      );
      const why = node("a", "btn btn--ghost btn--sm", "查看该处置");
      why.href = `#/moderation?tab=ledger&q=${encodeURIComponent(q)}`;
      shell.append(why);
      return;
    }
    shell.append(node("p", null, "未找到不代表从未上传：查重仅依据模块 ID。确认自己的包尚未收录后，可直接上传。"));
    const go = node("a", "btn btn--go btn--sm", "前往上传");
    go.href = "#/submit";
    shell.append(go);
    // 公示没查过才去查一次：查回来之后这条空态可能升级成「命中了一条处置」。
    if (!state.ledgerTried) loadLedger();
    return;
  }
  list.hidden = false;
  // 正常情况列表在上、外壳收起；回源失败有旧缓存时列表与缓存提示同时在场（两者互不覆盖）。
  if (staleError) paintStaleNotice();
  else shell.hidden = true;
  for (const m of shown) list.append(modRow(m, q));
  // 列表页不展示点赞 / 评论，也不在后台逐枚回填点赞态：这两样只在详情页里按需读取。
  state.commentOpen = "";
}

/**
 * 列表里这一枚的仓库状态（契约 §4 第 4 条）：单状态，只有登记了 repoUrl 才有话可说。
 * 两档灰字都不是「错误」，是「这条证据现在不成立」—— 所以用 idle 而不是 bad。
 */
function repoChip(m) {
  if (!m.repoUrl) return null;
  if (!m.repoVerified) return node("span", "chip chip--idle", "源码不匹配");
  if (!m.repoCoversLatest) return node("span", "chip chip--idle", "未覆盖最新版本");
  // 有 LICENSE 与仅公开源码统一显示「开源」，不带勾，保持标签简洁。
  return node("span", "chip chip--ok", "开源");
}

/* ---------------------------------------------------------------- 自动检查 */

const AUTO_CHECK_RISK = {
  low: {
    label: "低风险",
    chip: "chip--ok",
    hint: "没有扫出明显的敏感行为特征。",
  },
  medium: {
    label: "中风险",
    chip: "chip--warn",
    hint: "扫出了一些需要留意的能力（例如联网、执行脚本），不代表模块有恶意。",
  },
  high: {
    label: "高风险",
    chip: "chip--bad",
    hint: "扫出了会修改系统设置的代码特征，请谨慎使用并优先查看源码仓库。",
  },
};

const AUTO_CHECK_FEATURE_TEXT = {
  network: ["联网", "会发起网络请求（fetch、http、WebSocket 等）"],
  exec: ["执行命令或脚本", "包里包含可执行的脚本或命令"],
  binary: ["含二进制文件", "带二进制文件，无法逐行审阅内容"],
  system: ["修改系统设置", "会修改启动属性、SELinux 策略等系统设置"],
  delete: ["删除文件", "运行时会删除文件"],
  privacy: ["含隐私类字串", "含邮箱、用户路径、密钥等字样的字符串"],
  partial: ["未完全审阅", "有文件没完全读完（文件过多、压缩、加密等）"],
};

function autoCheckChip(m) {
  const ac = m.autoCheck;
  const info = ac && AUTO_CHECK_RISK[ac.risk];
  if (!info) return null;
  // 自动检查详情做成标签自带的浮层：卡片菜单只留跳转与举报，点标签就地展开检查结果。
  const det = node("details", "mod__ac");
  const sum = node("summary", `chip ${info.chip} mod__ac-sum`);
  sum.append(node("span", null, `自动检查 · ${info.label}`));
  sum.title = "查看自动检查详情";
  const pop = node("div", "mod__ac-menu");
  const block = autoCheckBlock(m);
  if (block) pop.append(block);
  det.append(sum, pop);
  return det;
}

/** 自动检查块：风险等级 + 能力标签 + 检查时间 + 免责声明。opts.showHead=false 时由外层卡片标题行承载结论。 */
function autoCheckBlock(m, opts = {}) {
  const ac = m.autoCheck;
  const info = ac && AUTO_CHECK_RISK[ac.risk];
  if (!info) return null;
  const box = node("div", "mod__auto");
  if (opts.showHead !== false) {
    const head = node("div", "mod__menu-head");
    head.append(node("div", "mod__repo-t mod__menu-title", "自动检查"));
    head.append(node("span", `mod__auto-badge mod__auto-badge--${ac.risk}`, info.label));
    box.append(head);
  }
  box.append(node("p", "mod__auto-hint", info.hint));
  if (ac.features.length) {
    const list = node("ul", "mod__auto-list");
    for (const key of ac.features) {
      const text = AUTO_CHECK_FEATURE_TEXT[key];
      if (!text) continue;
      const item = node("li", "mod__auto-item");
      item.append(node("strong", null, text[0]));
      item.append(node("span", null, text[1]));
      list.append(item);
    }
    box.append(list);
  } else {
    box.append(node("p", "mod__auto-empty", "没有扫出需要特别提示的能力特征。"));
  }
  box.append(
    node(
      "p",
      "mod__auto-note",
      `自动检查只标出代码特征，不代表模块有恶意 · 检查于 ${fmtDate(ac.checkedAt)}`
    )
  );
  return box;
}

function repoFact(key, value) {
  const row = node("div", "mod__repo-row");
  row.append(node("span", "mod__repo-k", key));
  row.append(node("span", "mod__repo-v", value));
  return row;
}

/**
 * 详情证据块（契约 §4 第 5 条）：仓库、LICENSE、命中的 tag（或 checksums 分支）、
 * digest 前 12 位、最近校验时间、复验状态。
 * 索引里没有的格子整行不画 —— 这里每一行都是可选的，「没采到」写满一屏反而看不出哪条要紧。
 */
function repoEvidence(m) {
  const box = node("div", "mod__repo");
  box.append(node("div", "mod__repo-t mod__menu-title", "源码信息"));
  if (!m.repoUrl) {
    box.append(node("p", "mod__repo-none", "作者未提供公开源码"));
    return box;
  }
  const latest = m.latest || {};
  // 索引里这一格只是「读出来的字符串」：渲染前按契约再归一一次，
  // 形状不对就只当文本显示、不给它变成可点链接（绝不把索引里的任意串直接塞进 href）。
  const norm = normalizeRepoUrl(m.repoUrl);
  const link = norm ? safeUrl(norm) : "";
  const row = node("div", "mod__repo-row");
  row.append(node("span", "mod__repo-k", "仓库"));
  if (link) {
    const a = node("a", "mod__repo-a", norm.replace(/^https:\/\//, ""));
    a.href = link;
    a.target = "_blank";
    a.rel = "noopener noreferrer";
    row.append(a);
  } else {
    row.append(node("span", "mod__repo-v", m.repoUrl));
  }
  box.append(row);
  if (m.repoLicense) box.append(repoFact("LICENSE", m.repoLicense));
  const tag = typeof latest.repoTag === "string" ? latest.repoTag : "";
  const hex = String(latest.repoDigest || "").replace(/^sha256:/i, "");
  if (tag) box.append(repoFact("对应 Release", tag));
  else if (hex) box.append(repoFact("对应来源", "checksums 分支"));
  if (hex) box.append(repoFact("包的校验值", `sha256:${hex.slice(0, 12)}`));
  if (m.repoCheckedAt) box.append(repoFact("最近校验", fmtDate(Number(m.repoCheckedAt))));
  box.append(repoFact("复验状态", m.repoVerified ? "通过（与仓库一致）" : "未通过（源码不匹配）"));
  return box;
}

/**
 * 作者主页：先按契约 §3 再归一一次，形状不对就是空串。
 * 索引里那一串是外部数据 —— 这里绝不允许「原样塞进 href」，只认归一之后的值。
 */
function authorHomepage(m) {
  return normalizeCoolapkUserUrl(m.authorCoolapkUrl) || normalizeGithubUserUrl(m.authorGithubUrl) || "";
}

/* 模块下载镜像 ------------------------------------------------------------
   索引里的 latest.zipUrl 指向 github.com 的 release 资产，国内直连时好时坏，
   所以模块商店给一个「国内镜像」开关：打开时把原始地址原样接到当前选中的镜像前缀
   后面（gh-proxy 的约定就是「前缀 + 原始地址」）。
   前缀是一组（CONFIG.GH_PROXY_PREFIXES，按实测速度排），不是一条：代理会失效、会
   时快时慢，所以页面加载后在浏览器里并发探测各条前缀，自动选当下最快的一条并缓存
   1 小时；探测失败或还没选出来时按列表顺序退回第一条。
   只认 GitHub 的下载域名 —— 索引是外部数据，别的域名一律原样放行，绝不由我们
   把陌生地址塞进第三方代理。开关状态存 localStorage，没存过就是默认开。 */
const MIRROR_KEY = "sukisu-mirror";
const MIRROR_PREFIX_KEY = "sukisu-mirror-prefix";
const MIRROR_PREFIX_TTL = 60 * 60 * 1000;
// 探测用的 GitHub raw 文件：内容只有 13 字节的 "Hello World!"，小到不占流量又能
// 确认代理真的转发了 GitHub 的内容（返回了别的页面 = 这条前缀不可用）。
const MIRROR_PROBE_URL = "https://raw.githubusercontent.com/octocat/Hello-World/master/README";
// 2026-12 本机实测 v4 的 TLS 握手偶发 2.7～2.9 秒、monkeyray 首字节 1.8～2.1 秒，
// 2.5 秒会把能用的线路误判成失败；放宽到 4 秒（探测在后台跑，不阻塞页面）。
const MIRROR_PROBE_TIMEOUT_MS = 4000;
// 全部镜像都没探通时别每画一次列表就重新并发打 6 条代理：同一页里冷却 5 分钟再试。
const MIRROR_PROBE_RETRY_MS = 5 * 60 * 1000;
const GITHUB_ASSET_HOSTS = new Set([
  "github.com",
  "raw.githubusercontent.com",
  "objects.githubusercontent.com",
  "codeload.github.com",
]);
let mirrorProbeInFlight = null;
let mirrorProbeCooldownUntil = 0;

function readMirrorEnabled() {
  try {
    const raw = localStorage.getItem(MIRROR_KEY);
    return raw === null ? true : raw === "1"; // 没存过 = 默认开
  } catch {
    return true; // 隐私模式下 localStorage 会抛，仍按默认开
  }
}

function writeMirrorEnabled(on) {
  try {
    localStorage.setItem(MIRROR_KEY, on ? "1" : "0");
  } catch {
    /* 存不下只影响下次打开，当前页照常生效 */
  }
}

/** 配置的镜像前缀列表：优先 CONFIG.GH_PROXY_PREFIXES（数组），兼容旧的单一字符串 GH_PROXY_PREFIX。 */
function mirrorPrefixes() {
  const raw = Array.isArray(CONFIG.GH_PROXY_PREFIXES) ? CONFIG.GH_PROXY_PREFIXES : [];
  const out = [];
  for (const item of raw) {
    const p = String(item || "").trim();
    if (!p || out.includes(p)) continue;
    // 只认 https 的 scheme + host + 尾斜杠：拼在 https 原地址前，不能把下载降级成明文。
    if (!/^https:\/\/[^/\s]+\/$/.test(p)) continue;
    out.push(p);
  }
  if (out.length) return out;
  const legacy = String(CONFIG.GH_PROXY_PREFIX || "").trim();
  return /^https:\/\/[^/\s]+\/$/.test(legacy) ? [legacy] : [];
}

/** 读出仍在 1 小时有效期内的测速缓存（带写入时间）；过期、损坏或时间戳非法都返回 null。 */
function readMirrorPrefixCacheEntry() {
  try {
    const saved = JSON.parse(localStorage.getItem(MIRROR_PREFIX_KEY) || "null");
    if (!saved || typeof saved.prefix !== "string") return null;
    const at = Number(saved.at);
    if (!Number.isFinite(at) || at <= 0) return null;
    if (Date.now() - at > MIRROR_PREFIX_TTL) return null;
    return { prefix: saved.prefix, at };
  } catch {
    return null;
  }
}

function readMirrorPrefixCache() {
  return readMirrorPrefixCacheEntry()?.prefix || "";
}

function writeMirrorPrefixCache(prefix, at = Date.now()) {
  try {
    localStorage.setItem(MIRROR_PREFIX_KEY, JSON.stringify({ prefix, at }));
  } catch {
    /* 存不下只影响下次打开，当前页照常生效 */
  }
}

/** 当前该用的镜像前缀：1 小时内的测速结果 → 1 小时内的缓存 → 列表第一条。 */
function mirrorPrefix() {
  const list = mirrorPrefixes();
  if (!list.length) return "";
  // 当前页开很久时，内存里的测速结果也会过期：过期就退回缓存/第一条，并在后台重测一轮。
  // 没缓存时也在这里才开始探测（懒触发）：只打开上传页 / 说明页的访客不该为 6 个代理跑一轮。
  const fresh =
    state.mirrorPrefix &&
    list.includes(state.mirrorPrefix) &&
    Number(state.mirrorPrefixAt) > 0 &&
    Date.now() - Number(state.mirrorPrefixAt) <= MIRROR_PREFIX_TTL;
  if (fresh) return state.mirrorPrefix;
  if (state.mirror) refreshMirrorPrefix();
  const cached = readMirrorPrefixCache();
  return list.includes(cached) ? cached : list[0];
}

/** 探测一条前缀拿到含 "Hello World" 的响应用了多久（毫秒）；不通或内容不对返回 null。 */
async function probeMirrorPrefix(prefix, timeoutMs) {
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), timeoutMs);
  const started = performance.now();
  try {
    const res = await fetch(prefix + MIRROR_PROBE_URL, {
      mode: "cors",
      cache: "no-store",
      signal: ctrl.signal,
    });
    if (!res.ok) return null;
    const text = await res.text();
    if (!text.includes("Hello World")) return null;
    return performance.now() - started;
  } catch {
    return null;
  } finally {
    clearTimeout(timer);
  }
}

/**
 * 并发探测所有前缀，选当下最快的一条作为当前镜像，并重画已渲染的下载链接。
 * 缓存还新鲜（1 小时内）就不重复探测；并发调用共用同一轮探测。
 */
function refreshMirrorPrefix() {
  const list = mirrorPrefixes();
  if (!state.mirror || list.length < 2) return Promise.resolve();
  const entry = readMirrorPrefixCacheEntry();
  if (entry && list.includes(entry.prefix)) {
    state.mirrorPrefix = entry.prefix;
    state.mirrorPrefixAt = entry.at;
    return Promise.resolve();
  }
  if (mirrorProbeInFlight) return mirrorProbeInFlight;
  if (Date.now() < mirrorProbeCooldownUntil) return Promise.resolve();
  mirrorProbeInFlight = (async () => {
    try {
      const results = await Promise.all(
        list.map(async (prefix) => ({ prefix, ms: await probeMirrorPrefix(prefix, MIRROR_PROBE_TIMEOUT_MS) }))
      );
      // 平手时保持配置顺序（sort 是稳定的），全都失败则维持原样按列表第一条兜底。
      const best = results.filter((r) => r.ms !== null).sort((a, b) => a.ms - b.ms)[0];
      if (!best) {
        mirrorProbeCooldownUntil = Date.now() + MIRROR_PROBE_RETRY_MS;
        return;
      }
      const at = Date.now();
      state.mirrorPrefix = best.prefix;
      state.mirrorPrefixAt = at;
      mirrorProbeCooldownUntil = 0;
      writeMirrorPrefixCache(best.prefix, at);
      // 链接是渲染时算出来的：探测完把管理器下载和当前模块列表原地换一遍。
      syncManagerLinks();
      refreshDownloadLinks();
      if (parseHash().name === "index") renderIndex();
    } finally {
      mirrorProbeInFlight = null;
    }
  })();
  return mirrorProbeInFlight;
}

/** 把 GitHub 下载地址换成镜像地址；不适用（开关关、前缀空、非 GitHub、已是镜像）就原样返回。 */
function mirrorDownloadUrl(href) {
  const clean = safeUrl(href);
  if (!clean) return "";
  const prefix = mirrorPrefix();
  if (!state.mirror || !prefix || mirrorPrefixes().some((p) => clean.startsWith(p))) return clean;
  let u;
  try {
    u = new URL(clean);
  } catch {
    return clean;
  }
  if (u.protocol !== "https:" && u.protocol !== "http:") return clean;
  if (!GITHUB_ASSET_HOSTS.has(u.hostname.toLowerCase())) return clean;
  return safeUrl(prefix + clean) || clean;
}

/** 全站统一的返回胶囊：带左箭头，和详情页「返回模块商店」保持同一套视觉。 */
function backPill(href, text) {
  const a = node("a", "detail__back");
  a.href = href;
  a.append(icon("arrowLeft"), node("span", null, text));
  return a;
}

/** 统一创建模块下载按钮，并记录原始地址，切换镜像开关时原地换 href。 */
function downloadAnchor(rawHref, text, cls = "mod__dl") {
  const link = safeUrl(rawHref);
  if (!link) return null;
  const a = node("a", cls, text);
  a.dataset.rawHref = link;
  a.href = mirrorDownloadUrl(link);
  a.target = "_blank";
  a.rel = "noopener noreferrer";
  return a;
}

function refreshDownloadLinks(root = document) {
  for (const a of root.querySelectorAll("a.mod__dl[data-raw-href]")) {
    const raw = a.dataset.rawHref;
    if (!raw) continue;
    const next = mirrorDownloadUrl(raw);
    if (next) a.href = next;
  }
}

function setMirrorEnabled(enabled) {
  state.mirror = Boolean(enabled);
  writeMirrorEnabled(state.mirror);
  for (const box of document.querySelectorAll("input[data-mirror-toggle]")) {
    if (box.checked !== state.mirror) box.checked = state.mirror;
  }
  if (state.mirror) refreshMirrorPrefix();
  syncManagerLinks();
  refreshDownloadLinks();
  if (parseHash().name === "index") renderIndex();
}

/**
 * 列表行的两个身份（契约 §6 第 3 条）：「作者：<name>」与「上传者：<name>」并排，名字有主页就可点。
 *
 * 两侧的链接都不是索引里现成的一串：作者那侧来自上传者填的声明（所以标「未验证」），
 * 上传者那侧由 `coolapkUid` 现拼（契约 §2：这一格不落库）。哪一侧真没东西就不画那一侧 ——
 * 空壳会让人以为「这个人的主页丢了」。
 */
function whoRow(m) {
  const raw = String(m.author || "").trim();
  const coolUrl = safeUrl(normalizeCoolapkUserUrl(m.authorCoolapkUrl));
  const ghUrl = safeUrl(normalizeGithubUserUrl(m.authorGithubUrl));
  // 作者那一格从「酷安@xx/GitHub@xx」里拆出两边的昵称：索引里就是这一串，
  // 拆开才能让两边各自指向各自的主页，而不是整串粘在一个链接上。
  let coolName = "";
  let ghName = "";
  const plain = [];
  for (const seg of raw.split(/[\/／]/)) {
    const t = seg.trim();
    if (!t) continue;
    let mt = t.match(/^酷安\s*@\s*(.+)$/);
    if (mt) {
      coolName = mt[1].trim();
      continue;
    }
    mt = t.match(/^(?:GitHub|GH)\s*@\s*(.+)$/i);
    if (mt) {
      ghName = mt[1].trim();
      continue;
    }
    plain.push(t);
  }
  // 只登记了主页、没写昵称时，用链接末段当名字 —— 总比「查看主页」更认得出来是谁。
  if (!coolName && coolUrl) coolName = decodeURIComponent(coolUrl.replace(/\/+$/, "").split("/").pop());
  if (!ghName && ghUrl) ghName = ghUrl.replace(/\/+$/, "").split("/").pop();

  const uploaderName = String(m.uploader || "").trim();
  const uploaderLink = safeUrl(uploaderCoolapkUrl(m.coolapkUid));
  if (!raw && !coolName && !ghName && !uploaderName && !uploaderLink) return null;

  const row = node("div", "mod__who");
  // name 与 link 是两件事：有链接没名字时，链接文字说明它指向哪；有名字没链接时就是纯文本。
  const side = (label, name, link) => {
    if (!name && !link) return null;
    const item = node("span", "mod__who-item");
    item.append(node("span", "mod__who-k", `${label}：`));
    const text = name || "查看主页";
    if (link) {
      const a = node("a", "mod__who-a", text);
      a.href = link;
      a.target = "_blank";
      a.rel = "noopener noreferrer";
      item.append(a);
    } else {
      item.append(node("span", "mod__who-v", text));
    }
    return item;
  };

  // 作者：酷安 / GitHub 各成一条链接，平台前缀写在名字里。
  const parts = [];
  const linkPart = (label, href) => {
    const el = href ? node("a", "mod__who-a", label) : node("span", "mod__who-v", label);
    if (href) {
      el.href = href;
      el.target = "_blank";
      el.rel = "noopener noreferrer";
    }
    return el;
  };
  if (coolName) parts.push(linkPart(`酷安@${coolName}`, coolUrl));
  if (ghName) parts.push(linkPart(`GitHub@${ghName}`, ghUrl));
  if (!parts.length && plain.length) {
    // 没写平台前缀的老格式：当成一个整体，能用登记的主页就链过去。
    parts.push(linkPart(plain.join(" / "), safeUrl(authorHomepage(m))));
  }
  if (parts.length) {
    const authorItem = node("span", "mod__who-item");
    authorItem.append(node("span", "mod__who-k", "作者："));
    parts.forEach((el, i) => {
      if (i) authorItem.append(node("span", "mod__who-sep", "/"));
      authorItem.append(el);
    });
    // 链接是上传者代填的声明，不是本站核实过的身份 —— 只要有链接就带这枚免责标签。
    if ((coolName && coolUrl) || (ghName && ghUrl)) {
      const badge = node("span", "mod__who-tag", "未核实");
      badge.title = "作者主页由上传者代填，本站未核实";
      authorItem.append(badge);
    }
    row.append(authorItem);
  }
  const uploaderItem = side("上传者", uploaderName, uploaderLink);
  if (uploaderItem) row.append(uploaderItem);
  return row;
}

function modRow(m, q) {
  const li = node("li", "mod");
  const latest = m.latest;
  const hd = node("div", "mod__hd");
  // 名称与 ID 留在左侧，状态标签统一收到右侧，标题行更整齐。
  const ttl = node("div", "mod__ttl");
  const nm = node("a", "mod__nm mod__nm--link", m.name);
  nm.href = moduleDetailHash(m.id);
  ttl.append(nm);
  const idEl = node("span", "mod__id");
  highlight(idEl, m.id, q);
  ttl.append(idEl);
  hd.append(ttl);
  const chips = node("div", "mod__chips");
  if (latest && latest.prerelease === true) {
    const pre = node("span", "chip chip--pre", "预发布");
    pre.title = "最新版来自仓库的预发布版本（Pre-release），可能不如正式版稳定";
    chips.append(pre);
  }
  if (m.verified) chips.append(node("span", "chip chip--ok", "已核实"));
  const rchip = repoChip(m);
  if (rchip) chips.append(rchip);
  const achip = autoCheckChip(m);
  if (achip) chips.append(achip);
  if (chips.childNodes.length) hd.append(chips);
  li.append(hd);

  if (m.description) {
    // 简介同样可点进详情页：与标题用同一条链接目标，整行（含右侧空白）都是热区。
    const ds = node("a", "mod__ds mod__ds--link");
    ds.href = moduleDetailHash(m.id);
    highlight(ds, m.description, q);
    li.append(ds);
  }

  // 署名那一行独立于读数那一行：作者与上传者是两个身份（契约 §1），塞进 mod__ft 的
  // 那串等宽读数里会读成「又一个数字」，而这两个名字是有链接、可以点过去核的。
  const who = whoRow(m);
  if (who) li.append(who);

  const ft = node("div", "mod__ft");
  // 读数折成两行：第一行版本与大小，第二行日期。桌面档 .mod__meta 是 display:contents，
  // 这三段仍平铺进 .mod__ft，观感与以前完全一致；手机档才变成两行、去和下载按钮上下边对齐。
  const meta = node("span", "mod__meta");
  const metaRow = node("span", "mod__meta-r");
  const bits = [];
  if (latest) bits.push(`v${String(latest.version || "?").replace(/^v/i, "")}`);
  const size = Number(latest && latest.size);
  if (latest && latest.size !== "" && Number.isFinite(size) && size > 0) bits.push(fmtBytes(size));
  for (const text of bits) metaRow.append(node("span", null, text));
  meta.append(metaRow);
  if (latest && latest.time) meta.append(node("span", "mod__meta-date", fmtDate(Number(latest.time))));
  ft.append(meta);

  // 点赞、评论只放在详情页：列表卡片不再铺读数与按钮，只保留下载这个主操作。
  // 组容器保留 .sp（margin-left:auto）让下载按钮仍然靠右对齐。
  const act = node("div", "mod__act sp");
  const link = latest && safeUrl(latest.zipUrl);
  if (link) {
    const a = downloadAnchor(link, "下载 ZIP");
    if (a) act.append(a);
  }
  ft.append(act);
  li.append(ft);
  // 源码信息与举报收进右上角「更多」：卡片只留主操作，核对类的内容点开才出现。
  li.append(modMenu(m, latest));
  return li;
}

/** 卡片右上角的「更多」：只放查看详情与举报；自动检查内容改由「自动检查」标签浮层展示。 */
function modMenu(m, latest) {
  const canReport = Boolean(latest && SHA256_HEX_RE.test(String(latest.sha256 || "")));
  const det = node("details", "mod__more");
  // 打开时给整张卡片抬一层：卡片的 hover transform 会形成独立层叠上下文，
  // 否则浮层里的 z-index 只在卡片内部生效，会被后面的卡片盖住。
  det.addEventListener("toggle", () => {
    const card = det.closest(".mod");
    if (card) card.classList.toggle("mod--menu-open", det.open);
  });
  const sum = node("summary", "mod__more-sum");
  sum.setAttribute("aria-label", "更多");
  sum.title = "查看模块详情与举报";
  det.append(sum);
  const panel = node("div", "mod__menu");
  // 详情入口：资料共建（完善资料 / 修订记录 / 投票）已收进详情页，卡片菜单只留跳转。
  const detail = node("a", "mod__menu-detail", "查看模块详情");
  detail.href = moduleDetailHash(m.id, "info");
  panel.append(detail);
  if (canReport) {
    // 举报带着 id 与 versionCode 过去：签名的两个来源就不用用户手打。
    const rep = node("a", "mod__menu-rep", "举报该模块");
    rep.href = `#/moderation?tab=report&id=${encodeURIComponent(m.id)}&vc=${encodeURIComponent(latest.versionCode)}`;
    panel.append(rep);
  }
  det.append(panel);
  return det;
}

/* 点开「更多」、自动检查标签或酷安来源浮层后，点页面别处就收起来：原生 details 不会自己关。 */
document.addEventListener("click", (e) => {
  for (const d of document.querySelectorAll("details.mod__more[open], details.mod__ac[open], details.cp__src[open]")) {
    if (!d.contains(e.target)) d.open = false;
  }
});

/* Esc 也要能收起这些浮层（原生 details 不会自己关），收起后焦点还给触发它的 summary。 */
document.addEventListener("keydown", (e) => {
  if (e.key !== "Escape" || e.defaultPrevented) return;
  const open = document.querySelector("details.mod__more[open], details.mod__ac[open], details.cp__src[open]");
  if (!open) return;
  e.preventDefault();
  open.open = false;
  const sum = open.querySelector("summary");
  if (sum) sum.focus();
});

/* ------------------------------------------------------ 模块详情页（自述 / 信息 / 版本 / 评论 / 共建） */

/**
 * 详情页地址：tab 在前、id 在后（与 canonicalHash 的稳定顺序一致），
 * 刷新、收藏、贴给别人都能精确落到同一分段。
 */
function moduleDetailHash(id, tab) {
  const params = new URLSearchParams();
  params.set("tab", DETAIL_TABS.includes(tab) ? tab : "readme");
  params.set("id", String(id || ""));
  return canonicalHash("module", params);
}

// README 与 Releases 按模块缓存在内存里：同一次会话里来回切 tab 不重复抓。
// 真正的数据由 GitHub Actions 定时生成到 /data/readmes 与 /data/releases，详情页只读静态 JSON。
const detailView = {
  id: "",
  tab: "",
  missId: "",
  readme: Object.create(null),
  releases: Object.create(null),
  feed: Object.create(null),
};

/** 读 Cloudflare Pages 上的站点静态 JSON；不存在、超时或形状不对就返回 null，不抛错。 */
async function fetchStaticJson(relPath, timeoutMs = 6000) {
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), timeoutMs);
  try {
    const target = new URL(relPath, import.meta.url).href;
    // 不在请求里强制 no-cache：/data/readmes、/data/releases 由 _headers 声明的
    // max-age=300 控制新鲜度，5 分钟内再次打开详情页可省掉一次协商请求。
    const res = await fetch(target, {
      headers: { Accept: "application/json" },
      signal: ctrl.signal,
    });
    if (!res.ok) return null;
    const body = await res.json();
    return body && typeof body === "object" ? body : null;
  } catch {
    return null;
  } finally {
    clearTimeout(timer);
  }
}

/** 版本条目对应的 GitHub Release 标签；checksums.txt@<branch> 不是 Release。 */
function releaseTagOfVersion(v) {
  const tag = String((v && v.repoTag) || "").trim();
  if (!tag || /^checksums\.txt@/i.test(tag)) return "";
  return tag;
}

function moduleHasGithubReleases(m) {
  if (!detailRepoOwnerRepo(m)) return false;
  const list = Array.isArray(m && m.versions) ? m.versions : [];
  return list.some((v) => Boolean(releaseTagOfVersion(v)));
}

/** 读静态 Releases（最新 Release + 历史归档快照），浏览器不直接请求 GitHub API。 */
async function fetchModuleReleases(m) {
  const id = String((m && m.id) || "").trim();
  if (!id) return null;
  const body = await fetchStaticJson(`../data/releases/${encodeURIComponent(id)}.json`);
  if (!body || body.ok !== true || !Array.isArray(body.releases)) return null;
  return body.releases.filter((r) => r && typeof r === "object" && typeof r.tag_name === "string" && r.tag_name.trim());
}

/** 从 source 里认出酷安帖子链接（/feed/<数字>）；主页链接、网盘链接都不算。 */
function coolapkFeedUrlOf(source) {
  const norm = normalizeCoolapkUrl(String(source || "").trim());
  if (!norm) return "";
  try {
    const u = new URL(norm);
    return /\/feed\/\d{4,12}(?:[/?#]|$)/.test(u.pathname) ? norm : "";
  } catch {
    return "";
  }
}

/** 详情页自述 / 原帖通用的简介兜底卡片。 */
function paintSummaryCard(panel, m, note) {
  const { card, body } = detailCard("模块简介", true);
  if (note) body.append(node("p", "detail-note", note));
  body.append(node("p", "detail-desc", (m.description || "").trim() || "这个模块还没有填写简介。"));
  const hint = node("p", "detail-note");
  hint.append("简介可以帮其他人快速了解模块用途；如果它不够完整，可以到 ");
  const go = node("a", "detail-inline-link", "「共建」");
  go.href = moduleDetailHash(m.id, "coedit");
  hint.append(go, " 里补充描述、作者或源码仓库。");
  body.append(hint);
  panel.append(card);
}

/**
 * 酷安正文富文本：把纯文本里的 http(s) 链接变成可点外链，并把酷安表情短码（如 [耶]）
 * 换成站点内置的 WebP 表情（随站点打包，不请求酷安图床，也不受 VPN 影响）。
 * 全部走 textContent / 受控节点，不拼 innerHTML。
 */
function appendLinkified(parent, text) {
  const src = String(text || "");
  const re = /(https?:\/\/[A-Za-z0-9._~:/?#@!$&'()*+,;=%-]+)|\[([^\[\]\n]{1,24})\]/g;
  let last = 0;
  let m;
  while ((m = re.exec(src))) {
    if (m.index > last) parent.append(src.slice(last, m.index));
    if (m[1]) {
      const raw = m[1];
      const trimmed = raw.replace(/[),.;:!?]+$/, "");
      if (trimmed) parent.append(detailExtLink(trimmed, trimmed));
      if (trimmed.length < raw.length) parent.append(raw.slice(trimmed.length));
    } else {
      const name = m[2];
      const asset = coolapkEmojiAsset(name);
      if (asset) {
        const img = node("img", "cp-emoji");
        img.src = asset;
        img.alt = `[${name}]`;
        img.title = name;
        img.loading = "lazy";
        img.decoding = "async";
        img.draggable = false;
        parent.append(img);
      } else {
        parent.append(m[0]);
      }
    }
    last = m.index + m[0].length;
  }
  if (last < src.length) parent.append(src.slice(last));
}

/**
 * 只渲染酷安表情短码（用于链接文字、标题等已经处在 <a> 里的内容，避免嵌套链接）。
 */
function appendEmojiText(parent, text) {
  const src = String(text || "");
  const re = /\[([^\[\]\n]{1,24})\]/g;
  let last = 0;
  let m;
  while ((m = re.exec(src))) {
    if (m.index > last) parent.append(src.slice(last, m.index));
    const name = m[1];
    const asset = coolapkEmojiAsset(name);
    if (asset) {
      const img = node("img", "cp-emoji");
      img.src = asset;
      img.alt = `[${name}]`;
      img.title = name;
      img.loading = "lazy";
      img.decoding = "async";
      img.draggable = false;
      parent.append(img);
    } else {
      parent.append(m[0]);
    }
    last = m.index + m[0].length;
  }
  if (last < src.length) parent.append(src.slice(last));
}

/** 渲染酷安正文的结构化行内片段：链接/话题、粗体斜体下划线删除线、行内代码、上下标、表情。 */
function appendCoolapkRuns(parent, block) {
  const runs = Array.isArray(block.runs) ? block.runs : null;
  if (!runs || !runs.length) {
    appendLinkified(parent, block.text || "");
    return;
  }
  for (const run of runs) {
    if (!run || typeof run.text !== "string" || !run.text) continue;
    const cls = ["cp-run"];
    if (run.bold) cls.push("cp-b");
    if (run.italic) cls.push("cp-i");
    if (run.underline) cls.push("cp-u");
    if (run.strike) cls.push("cp-s");
    if (run.code) cls.push("cp-code");
    if (run.sub) cls.push("cp-sub");
    if (run.sup) cls.push("cp-sup");
    if (run.href) {
      const href = safeUrl(run.href);
      if (href) {
        cls.push("cp-run--link");
        if (run.kind === "topic") cls.push("cp-run--topic");
        else if (run.kind === "mention") cls.push("cp-run--mention");
        const a = node("a", cls.join(" "));
        a.href = href;
        a.target = "_blank";
        a.rel = "noopener noreferrer";
        appendEmojiText(a, run.text);
        parent.append(a);
        continue;
      }
    }
    if (cls.length > 1) {
      const span = node("span", cls.join(" "));
      appendLinkified(span, run.text);
      parent.append(span);
    } else {
      appendLinkified(parent, run.text);
    }
  }
}

/**
 * 自述 tab 的第二条来源：模块只填了酷安帖子链接、没有 GitHub 仓库时，
 * 像 APP 端一样把酷安原帖的标题、作者、正文与配图渲染出来。
 * 数据是 GitHub Actions 定时抓取生成的站点静态 JSON，不经过 Cloudflare Worker。
 */
/* 酷安原帖配图懒加载：有 IntersectionObserver 就共用一个观察者（rootMargin 240px 提前量），
   长帖滚动时由浏览器算相交，不必用 scroll/resize 监听逐张 getBoundingClientRect；
   老浏览器没有 IntersectionObserver 时才退回 scroll/resize 监听登记表。
   面板一旦重画 / 切走，旧图脱离文档，观察与监听也必须一起停掉。 */
const coolapkFeedWatchers = new Set();
let coolapkFeedObserver = null;
function coolapkFeedObserverFor() {
  if (coolapkFeedObserver || typeof IntersectionObserver === "undefined") return coolapkFeedObserver;
  coolapkFeedObserver = new IntersectionObserver(
    (entries) => {
      for (const entry of entries) {
        if (!entry.isIntersecting) continue;
        const near = entry.target && entry.target.__cpNear;
        if (typeof near === "function") near();
      }
    },
    { rootMargin: "240px 0px" }
  );
  return coolapkFeedObserver;
}
function stopCoolapkFeedWatchers() {
  for (const stop of [...coolapkFeedWatchers]) stop();
  if (coolapkFeedObserver) {
    coolapkFeedObserver.disconnect();
    coolapkFeedObserver = null;
  }
}

function paintCoolapkFeedTab(panel, m, feedSrc) {
  const cached = detailView.feed[m.id];
  const entry = cached && cached.src === feedSrc ? cached : null;

  if (!entry || entry.status === "loading") {
    panel.append(node("div", "detail-loading", "正在读取酷安原帖内容…"));
    if (!entry) {
      detailView.feed[m.id] = { src: feedSrc, status: "loading" };
      fetchCoolapkFeed(feedSrc)
        .then((res) => {
          detailView.feed[m.id] = res.ok
            ? { src: feedSrc, status: "ok", data: res.data }
            : { src: feedSrc, status: "empty", error: res.error || "暂时读不到这篇酷安帖子", code: res.code || "" };
        })
        .catch(() => {
          detailView.feed[m.id] = { src: feedSrc, status: "empty", error: "读取酷安原帖时网络异常" };
        })
        .finally(() => {
          const now = parseHash();
          if (now.name === "module" && now.params.get("id") === m.id && now.tab === "readme") {
            const p = $("#detail-panel");
            // 用当下的模块对象重画（索引可能已刷新，闭包里的 m 可能是旧的）。
            const mm = indexModuleFor(m.id);
            if (p && mm) paintDetailTab(mm, "readme", p);
          }
        });
    }
    return;
  }

  if (entry.status === "empty") {
    paintSummaryCard(
      panel,
      m,
      `未能读取酷安原帖内容（${entry.error || "酷安暂时没有应答"}），先展示收录时填写的简介。可以点下方链接到酷安原帖查看，或在「共建」里补充说明。`
    );
    const src = safeUrl(feedSrc) || safeUrl(m.source);
    if (src) {
      const more = node("div", "cp__more");
      more.append(detailExtLink(src, "在酷安查看原帖 →"));
      panel.append(more);
    }
    return;
  }

  const post = entry.data;
  const wrap = node("div", "cp-wrap");
  // 优先用索引里登记的原始出处（可能带 `?s=` 分享凭证，网页直开才不会被酷安拦去扫码）
  const canonical = safeUrl(feedSrc) || safeUrl(post.sourceUrl);
  const art = node("article", "cp");
  const nearChecks = [];
  // 出处收进标题右侧的「i」浮层：不再在正文上方单占一块出处区，版面更干净。
  if (post.title || canonical) {
    const titleRow = node("div", "cp__title-row");
    if (post.title) {
      const titleEl = node("h2", "cp__title");
      appendLinkified(titleEl, post.title);
      titleRow.append(titleEl);
    }
    if (canonical) {
      const src = node("details", "cp__src");
      const sum = node("summary", "cp__src-btn");
      sum.setAttribute("aria-label", "查看来源说明");
      sum.title = "来源说明";
      const icon = node("span", "cp__src-i", "i");
      icon.setAttribute("aria-hidden", "true");
      sum.append(icon);
      const pop = node("div", "cp__src-pop");
      const link = node("a", "cp__src-link", "来自酷安原帖");
      link.href = canonical;
      link.target = "_blank";
      link.rel = "noopener noreferrer";
      pop.append(link);
      src.append(sum, pop);
      titleRow.append(src);
    }
    art.append(titleRow);
  }
  const meta = node("div", "cp__meta");
  if (post.author && (post.author.nickname || post.author.uid)) {
    const who = node("span", "cp__author");
    who.append("作者 ");
    const uid = String(post.author.uid || "");
    if (isCoolapkUid(uid)) who.append(detailExtLink(`https://www.coolapk.com/u/${uid}`, post.author.nickname || `UID ${uid}`));
    else who.append(post.author.nickname || uid);
    meta.append(who);
  }
  if (post.publishedAt > 0) meta.append(node("span", null, fmtDate(post.publishedAt)));
  if (meta.childNodes.length) art.append(meta);
  if (Array.isArray(post.tags) && post.tags.length) {
    const tags = node("div", "cp__tags");
    for (const t of post.tags) {
      const link = node("a", "cp__tag", `#${t}#`);
      link.href = `https://www.coolapk.com/t/${encodeURIComponent(t)}?type=12`;
      link.target = "_blank";
      link.rel = "noopener noreferrer";
      tags.append(link);
    }
    art.append(tags);
  }
  const appendImage = (block, parent) => {
    // 图片由浏览器直接请求酷安图床 image.coolapk.com，不经过 Cloudflare Worker：
    // Service Worker 在浏览器本地把图片 Accept 改成 */* 并去掉 Referer，避免酷安返回 567。
    // 接近视口才开始加载，长帖里离得远的图不会抢跑浪费用户流量。
    const fig = node("figure", "cp__fig");
    const img = node("img", "cp__img");
    img.alt = block.caption || "原帖配图";
    img.decoding = "async";
    img.referrerPolicy = "no-referrer";
    const errBox = node("div", "cp__img-err");
    errBox.hidden = true;
    errBox.append(node("span", null, "图片加载失败，可尝试关闭 VPN 后重试，或到酷安原帖查看。"));
    const retryBtn = node("button", "cp__retry", "重试");
    retryBtn.type = "button";
    errBox.append(retryBtn);
    let started = false;
    let attempt = 0;
    let removed = false;
    let onScroll = () => {};
    let observedBy = null;
    const stopWatching = () => {
      if (removed) return;
      removed = true;
      window.removeEventListener("scroll", onScroll, true);
      window.removeEventListener("resize", onScroll);
      if (observedBy) {
        observedBy.unobserve(fig);
        observedBy = null;
      }
      delete fig.__cpNear;
      coolapkFeedWatchers.delete(stopWatching);
    };
    const loadImage = () => {
      if (started) return;
      started = true;
      attempt += 1;
      let url = block.url;
      if (attempt > 1) {
        try {
          const u = new URL(block.url);
          u.searchParams.set("_cp_retry", String(attempt));
          url = u.href;
        } catch {
          // 保留原地址
        }
      }
      errBox.hidden = true;
      img.hidden = false;
      img.src = url;
    };
    img.addEventListener("load", () => {
      img.hidden = false;
      errBox.hidden = true;
    });
    img.addEventListener("error", () => {
      if (!img.getAttribute("src")) return;
      img.hidden = true;
      errBox.hidden = false;
    });
    retryBtn.addEventListener("click", () => {
      started = false;
      loadImage();
    });
    const nearViewport = () => {
      if (started) return;
      if (!img.isConnected) {
        stopWatching();
        return;
      }
      const r = img.getBoundingClientRect();
      const visible = (r.width > 0 || r.height > 0) && r.top <= window.innerHeight + 240 && r.bottom >= -240;
      if (!visible) return;
      stopWatching();
      // 先等 Service Worker 接管（最多 1.5s），让直连请求带上正确的 Accept 头。
      Promise.race([coolapkImageSwReady, new Promise((r2) => setTimeout(r2, 1500))]).then(() => {
        if (img.isConnected) loadImage();
      });
    };
    // 有 IntersectionObserver 就交给它（浏览器自己算相交，长帖滚动不再每帧对每张图
    // 量 getBoundingClientRect）；没有才退回 scroll/resize 监听。
    const io = coolapkFeedObserverFor();
    if (io) {
      fig.__cpNear = nearViewport;
      observedBy = io;
      io.observe(fig);
    } else {
      onScroll = () => nearViewport();
      window.addEventListener("scroll", onScroll, { passive: true, capture: true });
      window.addEventListener("resize", onScroll, { passive: true });
      nearChecks.push(nearViewport);
    }
    coolapkFeedWatchers.add(stopWatching);
    fig.append(img, errBox);
    if (block.caption) {
      const cap = node("figcaption", "cp__cap");
      appendLinkified(cap, block.caption);
      fig.append(cap);
    }
    parent.append(fig);
  };
  const renderBlock = (block, parent) => {
    if (!block || typeof block !== "object") return;
    if (block.type === "text") {
      const p = node("p", "cp__p");
      appendCoolapkRuns(p, block);
      parent.append(p);
      return;
    }
    if (block.type === "image") {
      appendImage(block, parent);
      return;
    }
    if (block.type === "heading") {
      const level = Math.min(6, Math.max(1, Number(block.level) || 2));
      const h = node(`h${level}`, `cp__h cp__h--${level}`);
      appendCoolapkRuns(h, block);
      parent.append(h);
      return;
    }
    if (block.type === "quote") {
      const q = node("blockquote", "cp__quote");
      const inner = Array.isArray(block.blocks) ? block.blocks : [];
      for (const b of inner) renderBlock(b, q);
      if (!q.childNodes.length) appendCoolapkRuns(q, block);
      parent.append(q);
      return;
    }
    if (block.type === "list") {
      const list = node("div", "cp__list");
      for (const item of block.items || []) {
        if (!item) continue;
        const depth = Math.min(3, Math.max(0, Number(item.depth) || 0));
        const line = node("div", `cp__li cp__li--d${depth}`);
        line.append(node("span", "cp__li-m", String(item.marker || "•").slice(0, 8)));
        const txt = node("span", "cp__li-t");
        appendCoolapkRuns(txt, item);
        line.append(txt);
        list.append(line);
      }
      parent.append(list);
      return;
    }
    if (block.type === "code") {
      const pre = node("pre", "cp__code");
      const code = node("code");
      code.textContent = String(block.text || "");
      pre.append(code);
      parent.append(pre);
      return;
    }
    if (block.type === "hr") {
      parent.append(node("hr", "cp__hr"));
      return;
    }
    if (block.type === "linkcard") {
      const href = safeUrl(block.url);
      if (!href) return;
      const a = node("a", "cp__linkcard");
      a.href = href;
      a.target = "_blank";
      a.rel = "noopener noreferrer";
      a.append(node("strong", "cp__linkcard-t", block.title || href));
      if (block.subtitle) a.append(node("span", "cp__linkcard-s", block.subtitle));
      a.append(node("span", "cp__linkcard-u", block.urlText || href));
      parent.append(a);
      return;
    }
    if (block.text) {
      const p = node("p", "cp__p");
      appendLinkified(p, block.text);
      parent.append(p);
    }
  };
  for (const block of post.blocks) renderBlock(block, art);
  if (!post.title && !post.blocks.length && !(post.tags && post.tags.length)) {
    art.append(node("p", "cp__empty", "这篇酷安帖子里没有读出正文内容，可以点下方链接到酷安查看原帖。"));
  }
  if (post.truncated) art.append(node("p", "cp__note", "原帖内容较长，这里只展示了前面一部分，完整内容请到酷安原帖查看。"));
  wrap.append(art);
  if (canonical) {
    const more = node("div", "cp__more");
    more.append(detailExtLink(canonical, "在酷安查看原帖 →"));
    wrap.append(more);
  }
  panel.append(wrap);
  // 必须等整棵内容挂进文档后再量：否则 img.isConnected 为 false，懒加载会直接放弃。
  for (const check of nearChecks) check();
}

/* Markdown 渲染器已抽到 markdown.js：纯字符串函数，无 DOM 依赖，便于 Node 单测做输出级 XSS 回归。 */

function renderMarkdown(md, baseUrl, linkBaseUrl) {
  const art = node("article", "md");
  const lines = String(md || "")
    .replace(/\r\n?/g, "\n")
    .replace(/<!--[\s\S]*?-->/g, "")
    .split("\n");
  // 渲染器只在详情页「自述 / 版本说明」真的出现 Markdown 时才用得上：按需加载，
  // 不为它拖慢首屏；容器先挂上去，模块到了再填内容（失败时退回纯文本，不留白板）。
  loadMarkdownModule()
    .then(({ renderMdBlocks }) => {
      art.innerHTML = renderMdBlocks(lines, baseUrl, linkBaseUrl);
      // 外链统一新窗口打开（innerHTML 里的 a 已带 target，这里只兜底补齐 rel）。
      for (const a of art.querySelectorAll("a[href]")) {
        a.target = "_blank";
        a.rel = "noopener noreferrer";
      }
    })
    .catch(() => {
      art.textContent = lines.join("\n");
    });
  return art;
}

let markdownModulePromise = null;
function loadMarkdownModule() {
  if (!markdownModulePromise) {
    markdownModulePromise = import("./markdown.js").catch((err) => {
      markdownModulePromise = null;
      throw err;
    });
  }
  return markdownModulePromise;
}

/** 把仓库地址拆成 owner/repo：只认 normalizeRepoUrl 归一后的 GitHub 地址。 */
function detailRepoOwnerRepo(m) {
  const norm = normalizeRepoUrl(m && m.repoUrl);
  if (!norm) return "";
  try {
    return new URL(norm).pathname.replace(/^\/+|\/+$/g, "").replace(/\.git$/i, "");
  } catch {
    return "";
  }
}

async function fetchReadmeOne(url, timeoutMs) {
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), timeoutMs);
  try {
    const res = await fetch(url, { signal: ctrl.signal, cache: "no-store" });
    if (!res.ok) throw new Error("readme http " + res.status);
    const text = await res.text();
    if (!text.trim() || /^404:\s*Not Found/i.test(text.trim())) throw new Error("readme empty");
    return text.length > 200000 ? text.slice(0, 200000) : text;
  } finally {
    clearTimeout(timer);
  }
}

/**
 * 读模块的 README：
 *   1. 先读 GitHub Actions 定时生成的静态文件 /data/readmes/<id>.json（Cloudflare Pages 托管，
 *      不经过 Worker，不消耗访问者的 GitHub 额度；跟酷安原帖正文走同一套静态同步思路）；
 *   2. 静态文件还没生成（比如刚收录的新模块）时，才直连 raw.githubusercontent.com 兜底：
 *      索引里给了 readmeUrl 就用它，否则按 HEAD → main → master 顺序试，
 *      每条地址同时试直连与当前最快的国内镜像，谁先回来用谁。
 * 失败不报错：详情页改用索引里的简介兜底，并提示可以去「共建」补充。
 */
async function fetchModuleReadme(m) {
  // 整个 README 加载（静态快照 + 显式地址 + 仓库分支 + 镜像）共享 15 秒预算，
  // 避免每一层各自超时叠加成半分钟以上的“正在读取 README…”。
  const deadline = Date.now() + 15000;
  const remainingBudget = () => deadline - Date.now();
  const id = String((m && m.id) || "").trim();
  if (id && remainingBudget() > 0) {
    const snap = await fetchStaticJson(
      `../data/readmes/${encodeURIComponent(id)}.json`,
      Math.min(6000, Math.max(1, remainingBudget())),
    );
    if (snap && snap.ok === true && typeof snap.text === "string" && snap.text.trim()) {
      const ownerRepo = detailRepoOwnerRepo(m);
      const baseUrl =
        safeUrl(typeof snap.baseUrl === "string" ? snap.baseUrl : "") ||
        (ownerRepo ? `https://raw.githubusercontent.com/${ownerRepo}/HEAD/` : "");
      const pageBase =
        safeUrl(typeof snap.pageBase === "string" ? snap.pageBase : "") ||
        (ownerRepo ? `https://github.com/${ownerRepo}/blob/HEAD/` : "");
      return { text: snap.text, baseUrl, pageBase };
    }
  }
  // 只有开启「国内下载加速」时才把回退的 raw 请求交给镜像；关闭就只走 GitHub 官方地址。
  const addReadmeTask = (tasks, url, baseUrl, pageBase) => {
    const budget = remainingBudget();
    if (budget <= 0) return;
    const timeout = Math.min(8000, budget);
    tasks.push(fetchReadmeOne(url, timeout).then((text) => ({ text, baseUrl, pageBase })));
    if (!state.mirror) return;
    const proxied = mirrorDownloadUrl(url);
    if (proxied && proxied !== url) {
      tasks.push(fetchReadmeOne(proxied, timeout).then((text) => ({ text, baseUrl, pageBase })));
    }
  };
  const race = (ownerRepo, branch) => {
    const tasks = [];
    const base = `https://raw.githubusercontent.com/${ownerRepo}/${branch}/`;
    addReadmeTask(tasks, `${base}README.md`, base, `https://github.com/${ownerRepo}/blob/${branch}/`);
    if (!tasks.length) return Promise.reject(new Error("readme budget exhausted"));
    return Promise.any(tasks);
  };
  const explicit = safeUrl(m.readmeUrl);
  if (explicit && remainingBudget() > 0) {
    const dir = explicit.replace(/[^/]*$/, "");
    const tasks = [];
    addReadmeTask(tasks, explicit, dir, dir);
    if (tasks.length) {
      try {
        return await Promise.any(tasks);
      } catch {
        // 索引登记的 README 地址可能过期；失败后继续用源码仓库根目录的 README 兜底。
      }
    }
  }
  const ownerRepo = detailRepoOwnerRepo(m);
  if (!ownerRepo) throw new Error("no repo");
  // HEAD 会落到仓库真正的默认分支（例如 LSPosed/LSPosed 的默认分支是 docs）；
  // 只有它读不到时才回退到旧口径 main / master。
  for (const branch of ["HEAD", "main", "master"]) {
    if (remainingBudget() <= 0) break;
    try {
      return await race(ownerRepo, branch);
    } catch {
      // 这一支没有可读的 README，继续试下一支
    }
  }
  throw new Error("no readme source");
}

function detailCard(title, wide, action) {
  const card = node("section", `dcard${wide ? " dcard--wide" : ""}`);
  if (title || action) {
    const head = node("div", "dcard__hd");
    if (title) head.append(node("h2", "dcard__t", title));
    if (action) head.append(action);
    card.append(head);
  }
  const body = node("div", "dcard__body");
  card.append(body);
  return { card, body };
}

function detailFact(key, value) {
  const row = node("div", "dfact");
  row.append(node("span", "dfact__k", key));
  const v = node("span", "dfact__v");
  if (value instanceof Node) v.append(value);
  else v.textContent = value == null || value === "" ? "未填写" : String(value);
  row.append(v);
  return row;
}

function detailExtLink(href, text) {
  const a = node("a", "detail-link", text || href);
  // 纵深防御：调用方都已清洗过，但这里再统一过一道闸 —— 只放行 http/https 与站内 hash 路由；
  // 相对路径不合法就退化成纯文本（不写 href），绝不把 javascript: / data: 写进 a.href。
  const safe = safeUrl(href);
  if (safe) a.href = safe;
  else if (typeof href === "string" && /^#\//.test(href.trim())) a.href = href.trim();
  else a.removeAttribute("href");
  a.target = "_blank";
  a.rel = "noopener noreferrer";
  return a;
}

function paintDetailCommentCount(id) {
  const el = document.getElementById("detail-tab-n-comments");
  if (!el) return;
  const c = state.commentCache && state.commentCache[id] ? state.commentCache[id] : null;
  const n = c && c.total !== null && c.total !== undefined ? c.total : engageOf({ id }).commentCount;
  el.textContent = n > 0 ? String(n) : "";
  el.hidden = !(n > 0);
}

/** 自述 tab：README（Markdown）优先；没仓库 / 没抓到 / 还在抓时分别给准确说明与简介兜底。 */
function paintReadmeTab(panel, m) {
  const repoLink = normalizeRepoUrl(m.repoUrl);
  const hasRepo = Boolean(repoLink || safeUrl(m.readmeUrl));
  const feedSrc = coolapkFeedUrlOf(m.source);
  const entry = detailView.readme[m.id];

  if (!hasRepo) {
    // 没填 GitHub 仓库：只填了酷安帖子链接的，按 APP 端口径展示酷安原帖内容；两者都没有才退回简介。
    if (feedSrc) {
      paintCoolapkFeedTab(panel, m, feedSrc);
      return;
    }
    paintSummaryCard(panel, m, "这个模块还没有登记公开源码仓库，也没有填写酷安帖子链接，下面先展示收录时填写的简介。");
    return;
  }
  if (!entry || entry.status === "loading") {
    panel.append(node("div", "detail-loading", "正在读取 README…"));
    if (!entry) {
      detailView.readme[m.id] = { status: "loading" };
      fetchModuleReadme(m)
        .then((hit) => {
          detailView.readme[m.id] = { status: "ok", ...hit };
        })
        .catch(() => {
          detailView.readme[m.id] = { status: "empty" };
        })
        .finally(() => {
          const now = parseHash();
          if (now.name === "module" && now.params.get("id") === m.id && now.tab === "readme") {
            const p = $("#detail-panel");
            const mm = indexModuleFor(m.id);
            if (p && mm) paintDetailTab(mm, "readme", p);
          }
        });
    }
    return;
  }
  if (entry.status === "empty") {
    // README 读不到但索引里登记了酷安原帖：改展示原帖内容，别只剩一句简介。
    if (feedSrc) {
      paintCoolapkFeedTab(panel, m, feedSrc);
      return;
    }
    paintSummaryCard(
      panel,
      m,
      "未能从源码仓库读取到 README，先展示收录时填写的简介。若你知道正确的仓库或文档位置，可以在「共建」里补充。"
    );
    return;
  }
  // 成功读到 README
  const head = node("div", "detail-readme-hd");
  head.append(node("span", "detail-readme-src", "来自 GitHub 仓库 README"));
  if (repoLink) head.append(detailExtLink(repoLink, repoLink.replace(/^https:\/\//, "")));
  panel.append(head);
  panel.append(renderMarkdown(entry.text, entry.baseUrl, entry.pageBase));
}

/** 信息 tab：把 APP 端信息页的字段按网页卡片重排，宽屏两列。 */
function paintInfoTab(panel, m) {
  const cards = node("div", "detail-cards");

  // 1. 基本资料
  {
    const { card, body } = detailCard("基本资料");
    body.append(detailFact("模块名称", (m.name || "").trim() || "未命名"));
    body.append(detailFact("模块 ID", node("code", "detail-code", m.id)));
    const desc = (m.description || "").trim() || "尚未填写简介";
    body.append(detailFact("简介", desc));
    const comp = completenessOf(m);
    const compRow = node("div", "dfact");
    compRow.append(node("span", "dfact__k", "资料完整度"));
    const cv = node("span", "dfact__v detail-comp");
    cv.append(node("b", null, `${comp.filled} / ${comp.total}`));
    const missing = comp.items.filter((it) => !it.ok);
    if (missing.length) {
      const chips = node("span", "detail-miss");
      // 每枚「xxx 待完善」都能点：跳到本模块的共建 tab，并把对应字段滚到视野里、聚焦出来。
      for (const it of missing) {
        const chip = node("button", "detail-miss__chip", `${it.label} 待完善`);
        chip.type = "button";
        chip.title = `去「共建」补充${it.label}`;
        chip.addEventListener("click", () => {
          editJumpTarget = { id: m.id, field: it.key };
          location.hash = moduleDetailHash(m.id, "coedit");
        });
        chips.append(chip);
      }
      cv.append(chips);
    } else {
      cv.append(node("span", "detail-ok", "资料完整"));
    }
    compRow.append(cv);
    body.append(compRow);
    cards.append(card);
  }

  // 2. 作者与上传者
  {
    const { card, body } = detailCard("作者与上传者");
    const who = whoRow(m);
    if (who) body.append(who);
    else body.append(node("p", "detail-note", "作者与上传者都还没有登记署名。"));
    if (!String(m.author || "").trim()) {
      body.append(node("p", "detail-note", "模块作者尚未填写；知道的用户可以在「共建」里补充。"));
    }
    body.append(
      node(
        "p",
        "detail-note",
        "作者主页由上传者或社区填写，本站未逐一核实；上传者来自酷安身份核实，点击昵称可打开其酷安主页。"
      )
    );
    cards.append(card);
  }

  // 3. 出处与仓库
  {
    const { card, body } = detailCard("出处与源码");
    const engagedLikes = engageOf(m).likeCount;
    const src = safeUrl(m.source);
    body.append(detailFact("酷安原帖", src ? detailExtLink(src, src) : "未填写"));
    const repo = normalizeRepoUrl(m.repoUrl);
    if (repo) body.append(detailFact("源码仓库", detailExtLink(repo, repo.replace(/^https:\/\//, ""))));
    else body.append(detailFact("源码仓库", m.repoUrl ? m.repoUrl : "未提供公开源码"));
    if (m.repoLicense) body.append(detailFact("开源许可证", m.repoLicense));
    if (Number(m.stars) > 0) body.append(detailFact("GitHub 星标", String(Math.floor(Number(m.stars)))));
    if (engagedLikes > 0) body.append(detailFact("站内点赞", String(engagedLikes)));
    if (Number(m.comments) > 0) body.append(detailFact("站内评论", String(Math.floor(Number(m.comments)))));
    if (m.submittedAt) body.append(detailFact("收录时间", fmtDate(Number(m.submittedAt))));
    const upd = safeUrl(m.updateJson);
    if (upd) body.append(detailFact("更新检查地址", detailExtLink(upd, upd)));
    if (m.repoUrl) body.append(repoEvidence(m));
    cards.append(card);
  }

  // 4. 自动检查：风险结论放卡片标题行右侧，正文只保留能力清单与说明，避免「自动检查」出现两次
  {
    const ac = m.autoCheck;
    const risk = ac && AUTO_CHECK_RISK[ac.risk];
    const block = autoCheckBlock(m, { showHead: false });
    if (block && risk) {
      const badge = node("span", `mod__auto-badge mod__auto-badge--${ac.risk}`, risk.label);
      block.classList.add("mod__auto--detail");
      const { card, body } = detailCard("自动检查", false, badge);
      body.append(block);
      cards.append(card);
    }
  }

  // 5. 资料共建入口
  {
    const { card, body } = detailCard("模块资料共建");
    const comp = completenessOf(m);
    body.append(
      node(
        "p",
        "detail-desc",
        `当前资料完整度 ${comp.filled} / ${comp.total}。欢迎一起补充遗漏或订正不准确的地方，让这个模块更容易被大家了解。`
      )
    );
    const rules = node("ul", "edit-rules detail-rules");
    for (const text of [
      "熟悉这个模块？欢迎把你了解的信息分享出来。",
      "补充空缺或修正明显错误，提交后会立即更新；调整已有内容会由社区伙伴一起确认。",
      "不用追求一次写全，真实、准确最重要，先从你有把握的地方开始就好。",
    ]) {
      rules.append(node("li", null, text));
    }
    body.append(rules);
    const row = node("div", "detail-actions");
    const go = node("a", "btn btn--go btn--sm", "一起完善资料");
    go.href = moduleDetailHash(m.id, "coedit");
    row.append(go);
    body.append(row);
    cards.append(card);
  }

  panel.append(cards);
}

function releaseTagKey(tag) {
  return String(tag || "").trim().toLowerCase();
}

function releaseLooseKey(tag) {
  return releaseTagKey(tag).replace(/^v/, "");
}

/** GitHub 的「最新正式版」：优先正式版，只有仓库全是预发布时才退回预发布；已归档快照不参与选最新。 */
function pickLatestRelease(releases) {
  const usable = (Array.isArray(releases) ? releases : []).filter(
    (r) => r && !r.draft && r.archived !== true && typeof r.tag_name === "string" && r.tag_name.trim()
  );
  if (!usable.length) return null;
  const stable = usable.filter((r) => r.prerelease !== true);
  const pool = stable.length ? stable : usable;
  let best = null;
  let bestAt = -1;
  for (const rel of pool) {
    const at = Date.parse(rel.published_at || rel.created_at || "") || 0;
    if (!best || at > bestAt) {
      best = rel;
      bestAt = at;
    }
  }
  return best;
}

function buildReleaseMaps(releases) {
  const exact = new Map();
  const loose = new Map();
  for (const rel of Array.isArray(releases) ? releases : []) {
    if (!rel || typeof rel.tag_name !== "string" || !rel.tag_name.trim()) continue;
    const exactKey = releaseTagKey(rel.tag_name);
    if (!exact.has(exactKey)) exact.set(exactKey, rel);
    const looseKey = releaseLooseKey(rel.tag_name);
    if (looseKey && !loose.has(looseKey)) loose.set(looseKey, rel);
  }
  return { exact, loose };
}

function releaseForVersion(v, maps) {
  const tag = releaseTagOfVersion(v);
  if (!tag) return null;
  return maps.exact.get(releaseTagKey(tag)) || maps.loose.get(releaseLooseKey(tag)) || null;
}

function releaseWebUrl(rel, m) {
  const raw = safeUrl(rel && rel.html_url);
  if (raw && /^https:\/\/github\.com\//i.test(raw)) return raw;
  const tag = String((rel && rel.tag_name) || "").trim();
  const repo = normalizeRepoUrl(m && m.repoUrl);
  if (!repo || !tag) return "";
  return `${repo.replace(/\/$/, "")}/releases/tag/${encodeURIComponent(tag)}`;
}

/**
 * 版本标题的 GitHub Release 链接：只认仍在 GitHub 上存在的真实 Release。
 * 作者清理掉旧 Release 后，静态数据会把旧快照标成 archived，不再拼一个 404 地址；
 * 此时标题显示为普通文字，卡片改由右下角「已归档」绑带和说明兜底。
 */
function versionReleaseUrl(rel, m) {
  if (!rel || rel.archived === true) return "";
  return releaseWebUrl(rel, m);
}

/** 版本 tab：按 versionCode 降序列出每版，有 GitHub Release 时补上标签、更新日志与 Release 链接。 */
function paintVersionsTab(panel, m) {
  panel.textContent = "";
  const list = Array.isArray(m.versions) ? [...m.versions] : [];
  if (!list.length) {
    panel.append(node("div", "detail-note", "这个模块还没有收录任何版本。"));
    return;
  }
  list.sort((a, b) => {
    const d = Number(b && b.versionCode) - Number(a && a.versionCode);
    if (Number.isFinite(d) && d) return d;
    return Number(b && (b.publishedAt || b.time) || 0) - Number(a && (a.publishedAt || a.time) || 0);
  });

  const relEntry = detailView.releases[m.id];
  const releases = relEntry && relEntry.status === "ok" && Array.isArray(relEntry.data) ? relEntry.data : null;
  const releaseMaps = buildReleaseMaps(releases);
  const latestRelease = pickLatestRelease(releases);
  const infos = list.map((v) => {
    const rel = releases ? releaseForVersion(v, releaseMaps) : null;
    const isPre = rel ? rel.prerelease === true : v && v.prerelease === true;
    // 两种情况都算「已归档」：静态同步保留的旧 Release 快照（archived: true），
    // 或旧数据里完全没有 Release 记录、但上游确实已清理的版本。
    const releaseCleaned =
      !rel && Boolean(releases && releases.length) && Boolean(releaseTagOfVersion(v)) && Boolean(normalizeRepoUrl(m.repoUrl));
    const isArchived = Boolean(rel && rel.archived === true) || releaseCleaned;
    return { v, rel, isPre, isArchived };
  });

  // 最新版：优先认 GitHub Release 的正式版；还没拿到 Release 数据时按索引的 m.latest（正式版优先）。
  let latestInfo = null;
  if (latestRelease) {
    latestInfo =
      infos.find((info) => info.rel && releaseTagKey(info.rel.tag_name) === releaseTagKey(latestRelease.tag_name)) || null;
  }
  if (!latestInfo) {
    const selectable = infos.filter((info) => !info.isArchived);
    latestInfo =
      selectable.find((info) => info.v === m.latest && !info.isPre) ||
      selectable.find((info) => !info.isPre) ||
      selectable.find((info) => info.v === m.latest) ||
      selectable[0] ||
      null;
  }

  const wrap = node("div", "detail-vers");
  for (const info of infos) {
    const { v, rel, isPre, isArchived } = info;
    const isLatest = info === latestInfo;
    const card = node("article", "ver");
    if (isLatest) card.classList.add("ver--latest");
    if (isPre) card.classList.add("ver--pre");
    if (isArchived) card.classList.add("ver--archived");
    const link = safeUrl(v.zipUrl);
    const hd = node("div", "ver__hd");
    const hdMain = node("div", "ver__hd-main");
    const nm = node("h3", "ver__nm");
    const nmText = `v${String(v.version || "?").replace(/^v/i, "")}`;
    const ghUrl = versionReleaseUrl(rel, m);
    if (isArchived) nm.classList.add("ver__nm--archived");
    if (ghUrl) {
      const a = node("a", "ver__nm-link", nmText);
      a.href = ghUrl;
      a.target = "_blank";
      a.rel = "noopener noreferrer";
      a.title = "在 GitHub 查看这个版本的 Release";
      nm.append(a);
    } else {
      nm.append(nmText);
    }
    hdMain.append(nm);
    if (isLatest) hdMain.append(node("span", "chip chip--ok", "最新版"));
    if (isPre) {
      const pre = node("span", "chip chip--pre", "预发布");
      pre.title = "预发布版本，可能不如正式版稳定";
      hdMain.append(pre);
    }
    hd.append(hdMain);
    if (link) {
      const dl = downloadAnchor(link, "下载 ZIP", "mod__dl ver__dl");
      if (dl) hd.append(dl);
    }
    card.append(hd);

    const metaMain = [];
    if (v.versionCode !== undefined && v.versionCode !== null && v.versionCode !== "") metaMain.push(`versionCode ${v.versionCode}`);
    const relStamp = rel ? Date.parse(rel.published_at || rel.created_at || "") : NaN;
    const stamp = Number(v.publishedAt || v.time) || (Number.isFinite(relStamp) ? relStamp : 0);
    if (Number.isFinite(stamp) && stamp > 0) metaMain.push(`发布于 ${fmtDate(stamp)}`);
    const size = Number(v.size);
    const sizeText = v.size !== "" && Number.isFinite(size) && size > 0 ? fmtBytes(size) : "";
    const repoTagText = v.repoTag ? `Release ${v.repoTag}` : "";
    if (metaMain.length || sizeText || repoTagText) {
      const meta = node("div", "ver__meta");
      if (metaMain.length) meta.append(node("span", "ver__meta-main", metaMain.join(" · ")));
      if (metaMain.length && (sizeText || repoTagText)) {
        meta.append(node("span", "ver__meta-dot ver__meta-dot--split", "·"));
      }
      if (sizeText || repoTagText) {
        const sub = node("span", "ver__meta-sub");
        if (sizeText) sub.append(node("span", "ver__meta-size", sizeText));
        if (sizeText && repoTagText) sub.append(node("span", "ver__meta-dot", "·"));
        if (repoTagText) sub.append(node("span", "ver__meta-rel", repoTagText));
        meta.append(sub);
      }
      card.append(meta);
    }

    if (rel) {
      const relBox = node("div", "ver__rel");
      const bodyText = String(rel.body || "").trim();
      const isArchivedRel = rel.archived === true;
      // 更新日志里的相对图片按 raw.githubusercontent.com/<owner>/<repo>/HEAD/ 解析（以前与链接共用
      // github.com/<owner>/<repo>/，<img> 指过去拿到的是 HTML 页，图裂）；相对链接仍走仓库网页 blob/HEAD。
      const ownerRepo = detailRepoOwnerRepo(m);
      const imgBase = ownerRepo ? `https://raw.githubusercontent.com/${ownerRepo}/HEAD/` : "";
      const linkBase = ownerRepo ? `https://github.com/${ownerRepo}/blob/HEAD/` : "";
      if (bodyText) {
        const det = node("details", "ver__notes");
        det.open = isLatest && !isArchivedRel;
        det.append(node("summary", "ver__notes-sum", "更新日志"));
        const notesBody = node("div", "ver__notes-body");
        notesBody.append(renderMarkdown(bodyText, imgBase, linkBase));
        if (ghUrl) {
          const foot = node("div", "ver__notes-foot");
          const a = node("a", "ver__rel-link", "在 GitHub 查看这条 Release →");
          a.href = ghUrl;
          a.target = "_blank";
          a.rel = "noopener noreferrer";
          foot.append(a);
          notesBody.append(foot);
        }
        det.append(notesBody);
        relBox.append(det);
      } else {
        const row = node("div", "ver__rel-empty");
        row.append(
          node("span", "ver__rel-empty-t", isArchivedRel ? "这个 Release 当时没有填写更新日志" : "这个 Release 没有填写更新日志")
        );
        if (ghUrl) {
          const a = node("a", "ver__rel-link", "在 GitHub 查看 →");
          a.href = ghUrl;
          a.target = "_blank";
          a.rel = "noopener noreferrer";
          row.append(a);
        }
        relBox.append(row);
      }
      if (isArchivedRel) {
        const note = node("div", "ver__rel-archived");
        let text = "原 GitHub Release 已清理";
        if (bodyText) text += "，更新日志为清理前保存";
        text += link ? "；ZIP 由本站归档，仍可下载" : "";
        note.append(node("span", null, text));
        relBox.append(note);
      }
      card.append(relBox);
    } else if (isArchived) {
      const row = node("div", "ver__rel-archived");
      row.append(
        node(
          "span",
          null,
          link ? "原 GitHub Release 已清理，ZIP 由本站归档，仍可下载" : "原 GitHub Release 已清理"
        )
      );
      card.append(row);
    }

    const hex = String(v.sha256 || "").replace(/^sha256:/i, "");
    if (SHA256_HEX_RE.test(hex)) {
      const row = node("div", "ver__sha");
      row.append(node("span", "ver__sha-k", "sha256"));
      row.append(node("code", null, hex));
      card.append(row);
    }
    if (isArchived) card.append(node("span", "ver__ribbon", "已归档"));
    wrap.append(card);
  }
  panel.append(wrap);

  const shouldSync = moduleHasGithubReleases(m);
  if (shouldSync && !relEntry) {
    detailView.releases[m.id] = { status: "loading" };
    fetchModuleReleases(m)
      .then((data) => {
        detailView.releases[m.id] = { status: data ? "ok" : "empty", data: data || [] };
      })
      .catch(() => {
        detailView.releases[m.id] = { status: "empty", data: [] };
      })
      .finally(() => {
        const now = parseHash();
        if (now.name === "module" && now.params.get("id") === m.id && now.tab === "versions") {
          const p = $("#detail-panel");
          const mm = indexModuleFor(m.id);
          if (p && mm) paintDetailTab(mm, "versions", p);
        }
      });
    panel.append(node("p", "ver__rel-state detail-note", "正在读取 GitHub Release 更新日志…"));
  } else if (shouldSync && relEntry && relEntry.status === "loading") {
    panel.append(node("p", "ver__rel-state detail-note", "正在读取 GitHub Release 更新日志…"));
  } else if (shouldSync && relEntry && relEntry.status === "empty") {
    panel.append(node("p", "ver__rel-state detail-note", "暂时没有同步到 GitHub Release 更新日志，下次同步后可见。"));
  }
}

/** 评论 tab：直接复用列表卡里的评论面板（同一套接口、缓存与登录态）。 */
function paintCommentsTab(panel, m) {
  const cmt = commentPanel(m);
  cmt.classList.add("cmt--detail");
  panel.append(cmt);
  paintDetailCommentCount(m.id);
}

/** 共建 tab：复用现有的「完善资料」表单与修订记录 / 投票界面，挂进详情页内。 */
function paintCoeditTab(panel, m) {
  const mount = node("div", "edit-mount");
  mount.id = "detail-edit-mount";
  panel.append(mount);
  openEditView(m.id);
}

function paintDetailTab(m, tab, panel) {
  // 重画前先摘掉上一批酷安配图的懒加载监听（它们监听的图马上要脱离文档）。
  stopCoolapkFeedWatchers();
  panel.textContent = "";
  if (tab === "readme") paintReadmeTab(panel, m);
  else if (tab === "info") paintInfoTab(panel, m);
  else if (tab === "versions") paintVersionsTab(panel, m);
  else if (tab === "comments") paintCommentsTab(panel, m);
  else if (tab === "coedit") paintCoeditTab(panel, m);
}

function paintModuleDetailShell(m, tab) {
  const root = $("#module-detail");
  if (!root) return;
  root.textContent = "";
  detailView.id = m.id;
  detailView.tab = tab;

  const topbar = node("div", "detail__topbar");
  const back = node("a", "detail__back");
  back.href = "#/index";
  back.append(icon("arrowLeft"), node("span", null, "返回模块商店"));
  topbar.append(back);
  // 国内镜像开关：和列表页同一个状态，放在返回行右侧，版本卡里不再逐条重复提示。
  const mirror = node("label", "mirror detail__mirror");
  mirror.htmlFor = "detail-ck-mirror";
  mirror.title = "GitHub 直连在国内不稳定；打开「国内下载加速」后下载走国内加速镜像（自动选当前最快的线路）";
  const mirrorBox = node("input");
  mirrorBox.type = "checkbox";
  mirrorBox.id = "detail-ck-mirror";
  mirrorBox.dataset.mirrorToggle = "1";
  mirrorBox.checked = Boolean(state.mirror);
  mirrorBox.addEventListener("change", () => setMirrorEnabled(mirrorBox.checked));
  mirror.append(
    mirrorBox,
    node("span", "mirror__track"),
    node("span", "mirror__txt", "国内下载加速")
  );
  topbar.append(mirror);
  root.append(topbar);

  // 头部概览
  const head = node("header", "detail-head");
  const titleRow = node("div", "detail-head__row");
  const h1 = node("h1", "detail-head__nm", m.name || m.id);
  h1.id = "h-module";
  titleRow.append(h1, node("span", "mod__id detail-head__id", m.id));
  const chips = node("div", "detail-head__chips");
  if (m.verified) chips.append(node("span", "chip chip--ok", "已核实"));
  const rc = repoChip(m);
  if (rc) chips.append(rc);
  const ac = autoCheckChip(m);
  if (ac) chips.append(ac);
  if (m.latest && m.latest.prerelease === true) {
    const pre = node("span", "chip chip--pre", "预发布");
    pre.title = "最新版来自仓库的预发布版本（Pre-release），可能不如正式版稳定";
    chips.append(pre);
  }
  if (chips.childNodes.length) titleRow.append(chips);
  head.append(titleRow);

  const descText = (m.description || "").trim();
  if (descText) head.append(node("p", "detail-head__ds", descText));

  const actions = node("div", "detail-head__act");
  // 点赞只在详情页出现（列表卡片不再放点赞 / 评论）：按钮文案随点赞态与数量一起变。
  const likeBtn = node("button", "detail-like");
  likeBtn.type = "button";
  const likeIco = icon("heart");
  const likeTxt = node("span", "detail-like__n");
  likeBtn.append(likeIco, likeTxt);
  const paintLike = () => {
    const e = engageOf(m);
    const on = e.liked;
    likeBtn.classList.toggle("is-on", on);
    likeBtn.setAttribute("aria-pressed", on ? "true" : "false");
    likeBtn.disabled = e.pending;
    likeTxt.textContent = e.likeCount > 0 ? `${on ? "已赞" : "点赞"} · ${e.likeCount}` : on ? "已赞" : "点赞";
    likeBtn.setAttribute(
      "aria-label",
      e.likeCount > 0 ? `${on ? "取消点赞" : "点赞"}，当前 ${e.likeCount} 个赞` : on ? "取消点赞" : "点赞"
    );
  };
  likeBtn.addEventListener("click", () => toggleLike(m, paintLike));
  engagePainters.set(m.id, paintLike);
  paintLike();
  actions.append(likeBtn);
  const latestLink = m.latest && safeUrl(m.latest.zipUrl);
  if (latestLink) {
    const dl = downloadAnchor(latestLink, "下载最新 ZIP");
    if (dl) actions.append(dl);
  }
  head.append(actions);
  root.append(head);
  // 进详情页时按模块问一次真实点赞数（列表不再做批量回填）。
  // 未登录访客没有「我赞过没有」要问：点赞数索引里已经带了（静态同步的 Worker 合并快照），
  // 只有登录访客才需要向 Worker 确认自己的 liked 状态，别再让访客白花一次请求额度。
  if (state.auth === "in" && state.session && state.session.token) backfillLikes([m]);

  // tab 条：四枚主 tab + 共建；箭头键按 APG 约定切换。
  const tabs = node("div", "dtabs");
  tabs.setAttribute("role", "tablist");
  tabs.setAttribute("aria-label", "模块详情分段");
  const tabBtns = [];
  for (const key of DETAIL_TABS) {
    const b = node("button", "dtabs__btn");
    b.type = "button";
    b.setAttribute("role", "tab");
    b.dataset.tab = key;
    const on = key === tab;
    b.setAttribute("aria-selected", on ? "true" : "false");
    b.tabIndex = on ? 0 : -1;
    b.classList.toggle("is-on", on);
    b.append(node("span", null, DETAIL_TAB_LABELS[key]));
    if (key === "versions") {
      const n = Array.isArray(m.versions) ? m.versions.length : 0;
      if (n > 0) {
        const c = node("span", "dtabs__n", String(n));
        b.append(c);
      }
    }
    if (key === "comments") {
      const c = node("span", "dtabs__n");
      c.id = "detail-tab-n-comments";
      const cache = state.commentCache && state.commentCache[m.id];
      const n = cache && cache.total !== null && cache.total !== undefined ? cache.total : engageOf(m).commentCount;
      c.textContent = n > 0 ? String(n) : "";
      c.hidden = !(n > 0);
      b.append(c);
    }
    b.addEventListener("click", () => {
      if (parseHash().tab === key) return;
      location.hash = moduleDetailHash(m.id, key).slice(1);
    });
    b.addEventListener("keydown", (e) => {
      const idx = DETAIL_TABS.indexOf(key);
      let next = null;
      if (e.key === "ArrowRight") next = DETAIL_TABS[(idx + 1) % DETAIL_TABS.length];
      else if (e.key === "ArrowLeft") next = DETAIL_TABS[(idx - 1 + DETAIL_TABS.length) % DETAIL_TABS.length];
      else if (e.key === "Home") next = DETAIL_TABS[0];
      else if (e.key === "End") next = DETAIL_TABS[DETAIL_TABS.length - 1];
      if (!next) return;
      e.preventDefault();
      const target = tabBtns.find((x) => x.dataset.tab === next);
      if (target) target.focus();
      if (next !== parseHash().tab) location.hash = moduleDetailHash(m.id, next).slice(1);
    });
    tabBtns.push(b);
    tabs.append(b);
  }
  root.append(tabs);

  const panel = node("div", "detail-panel");
  panel.id = "detail-panel";
  panel.setAttribute("role", "tabpanel");
  panel.setAttribute("aria-label", `${m.name || m.id} · ${DETAIL_TAB_LABELS[tab]}`);
  root.append(panel);
  paintDetailTab(m, tab, panel);
}

function openModuleDetail(params) {
  const root = $("#module-detail");
  if (!root) return;
  const id = String(params.get("id") || "").trim();
  const asked = params.get("tab");
  const tab = DETAIL_TABS.includes(asked) ? asked : "readme";

  if (!id) {
    root.textContent = "";
    const card = node("div", "edit-card");
    card.append(node("div", "edit-card__ttl", "缺少模块 ID"));
    const p = node("p", "edit-empty", "请从模块商店点开某个模块；或检查地址里的 id 参数是否完整。 ");
    p.append(backPill("#/index", "返回模块商店"));
    card.append(p);
    root.append(card);
    return;
  }

  if (!state.index && !state.indexError) {
    root.textContent = "";
    root.append(node("div", "edit-card detail-loading", "正在读取模块商店…"));
    loadIndex().then(() => {
      const now = parseHash();
      if (now.name === "module" && now.params.get("id") === id) openModuleDetail(now.params);
    });
    return;
  }
  const m = indexModuleFor(id);
  if (!m) {
    // 本地缓存的索引可能比线上旧一拍（刚收录的模块还不在里面）：第一次没找到时先绕过缓存重拉一次，
    // 拉回来仍没有才下「不存在」的结论 —— 否则新模块的详情页会被旧缓存误判成已下架。
    if (detailView.missId !== id) {
      detailView.missId = id;
      root.textContent = "";
      root.append(node("div", "edit-card detail-loading", "正在重新读取模块商店…"));
      loadIndex().then(() => {
        const now = parseHash();
        if (now.name === "module" && now.params.get("id") === id) openModuleDetail(now.params);
      });
      return;
    }
    root.textContent = "";
    const card = node("div", "edit-card");
    card.append(node("div", "edit-card__ttl", state.indexError ? "暂时读不到模块商店" : "模块商店里没有找到这个模块"));
    const p = node(
      "p",
      "edit-empty",
      state.indexError
        ? `${state.indexError} 点下面的按钮再试一次，或者稍后再来。 `
        : `id = ${id} 不在当前模块商店中，可能尚未收录、拼写有误或已被下架。 `
    );
    p.append(backPill("#/index", "返回模块商店"));
    card.append(p);
    root.append(card);
    return;
  }
  detailView.missId = "";
  paintModuleDetailShell(m, tab);
}

/* ------------------------------------------------------ 模块资料共建（完善资料） */

/**
 * 可编辑的七个字段（顺序即表单顺序）。
 * 「补空直接生效、改旧要审核」的分级判据在 Worker（edits.ts）里，不在这里重写一遍：
 * 页面只负责把当前值与修改理由送上去，并把后端回的 status 如实展示。
 */
const EDIT_FIELDS = [
  { key: "description", label: "模块描述", multiline: true, max: 500, placeholder: "用一两句话说明模块的用途、主要功能或适用场景" },
  { key: "author", label: "模块作者", max: 80, placeholder: "原作者的署名或酷安昵称" },
  { key: "authorCoolapkUrl", label: "作者酷安主页", max: 200, placeholder: "https://www.coolapk.com/u/123456" },
  { key: "authorGithubUrl", label: "作者 GitHub 主页", max: 200, placeholder: "https://github.com/username" },
  { key: "name", label: "模块名称", max: 80, placeholder: "模块在模块商店里的显示名称" },
  // URL 四格与 Worker edits.ts 的 200 字上限对齐（以前前端写 300，长 URL 到后端才被拒）。
  { key: "source", label: "酷安帖子链接", max: 200, placeholder: "https://www.coolapk.com/feed/65432100" },
  { key: "repoUrl", label: "源码仓库（GitHub）", max: 200, placeholder: "https://github.com/owner/repo" },
];
const EDIT_FIELD_LABELS = Object.fromEntries(EDIT_FIELDS.map((f) => [f.key, f.label]));
const EDIT_STATUS_LABELS = { applied: "已生效", pending: "待评议", rejected: "已拒绝", reverted: "已撤销" };

/** 身份核实成功后要回到哪里：从「完善资料」页点去验证的，验证完回到那一枚模块的编辑页。 */
function identityReturnHash() {
  try {
    const [, search] = location.hash.replace(/^#\/?/, "").split("?");
    const params = new URLSearchParams(search || "");
    if (params.get("next") === "edit") {
      const id = String(params.get("id") || "").trim();
      if (id) return `#/edit?id=${encodeURIComponent(id)}`;
    }
    // 从详情页点去核实身份的：核实完回到原模块（共建入口回共建 tab；评论 / 点赞入口带 tab 参数）。
    if (params.get("next") === "module") {
      const id = String(params.get("id") || "").trim();
      const tab = String(params.get("tab") || "").trim();
      if (id) return moduleDetailHash(id, DETAIL_TABS.includes(tab) ? tab : "coedit");
    }
  } catch {
    /* 地址解析失败就回默认上传页 */
  }
  return "";
}

const editView = { id: "", data: null, error: "", msg: "", tone: "", busy: false, seq: 0 };

/**
 * 信息 tab 的「xxx 待完善」胶囊跳过来时要定位的那一格（一次性）：{ id, field }。
 * 表单要等索引 / 修订记录读完才画出来，所以先记在这里，由 paintEditView 在表单真出现时消费。
 */
let editJumpTarget = null;

/** 消费 editJumpTarget：把对应字段行滚到视野中间、聚焦输入框，并短暂描边提示。 */
function applyEditJumpFocus(root, id) {
  const target = editJumpTarget;
  if (!target) return;
  if (target.id !== id) {
    editJumpTarget = null;
    return;
  }
  const row = root.querySelector(`.edit-row[data-field="${CSS.escape(target.field)}"]`);
  if (!row) return; // 表单还没画出来（资料还在读取 / 未核实身份）：留着，下一次绘制再试
  editJumpTarget = null;
  const input = row.querySelector("[data-edit-input]");
  // 等这一帧布局与 renderRoute 末尾的「回到顶部」都落定，再滚过去，免得被它抢走。
  requestAnimationFrame(() => {
    if (!row.isConnected) return;
    row.scrollIntoView({ block: "center", behavior: "smooth" });
    row.classList.add("is-jump");
    window.setTimeout(() => row.classList.remove("is-jump"), 2000);
    if (input) {
      try {
        input.focus({ preventScroll: true });
      } catch {
        input.focus();
      }
    }
  });
}

/** 共建表单有两个挂载点：独立的 #/edit 页，以及模块详情页的「共建」tab（#/module?tab=coedit&id=）。 */
function detailEditActive() {
  const now = parseHash();
  return now.name === "module" && now.tab === "coedit";
}
function editMountRoot() {
  return detailEditActive() ? $("#detail-edit-mount") : $("#edit-body");
}
/** 从模块详情（评论 / 点赞）去核实身份时的返回地址：核实完回到原模块的原 tab。 */
function identityBackHref(id, tab) {
  const t = tab && DETAIL_TABS.includes(tab) ? `&tab=${encodeURIComponent(tab)}` : "";
  return `#/identity?next=module&id=${encodeURIComponent(id)}${t}`;
}

function editIdentityHref(id) {
  const next = detailEditActive() ? "module" : "edit";
  return `#/identity?next=${next}&id=${encodeURIComponent(id)}`;
}

function editToken() {
  return state.auth === "in" && state.session && state.session.token ? state.session.token : "";
}

/**
 * 本地有令牌、且服务端也认这串会话，才算「真的登录着」。
 * GET /edits 回 viewer_ok=false 说明这把令牌在服务端已经查不到了：此时页面按未登录渲染授权卡，
 * 但不擅自清 localStorage（可能只是一次读会话的抖动，下一次请求或评论流程会确认）。
 */
function editSessionUsable() {
  const token = editToken();
  if (!token) return false;
  const d = editView.data;
  if (d && typeof d.viewer_ok === "boolean" && d.viewer_ok === false) return false;
  return true;
}

/**
 * 把共建接口回的「当前生效值」合并进内存里的模块索引：
 * 静态 index.json 要等 GitHub Actions 同步部署（最长十几分钟），刚生效的修改在这期间
 * 只存在于 Worker 的叠加层里；不合并的话，共建 tab 显示新值、同页的头部和信息 tab 还是旧值。
 *
 * 合并口径与 Worker 的叠加层一致：只盖「相对 base 被社区改过」的字段；如果索引里的基础值
 * 已经不再是接口回的 base（上游已更新），让新事实胜出，不拿旧叠加压回去。
 */
const editEffectiveByModule = new Map();

function applyOneEditOverlay(id) {
  const rec = editEffectiveByModule.get(id);
  const m = indexModuleFor(id);
  if (!rec || !m) return;
  const { current, base, repo } = rec;
  // 叠加口径与 Worker 的 applyMetaOverlayToModule 对齐（纯逻辑在 coedit-model.js，Node 单测可覆盖）：
  // 文本七字段全部参与（含 repoUrl）；若接口另给了更细的 repo 叠加（repoVerified / repoLicense /
  // 版本 repoTag / repoDigest / repoCoversLatest），repoUrl 交给 planRepoOverlay 一起带上，
  // 避免「链接换新了但校验标/许可证还是旧值」的半套状态。
  const keys = EDIT_FIELDS.map((f) => f.key).filter((k) => !(repo && k === "repoUrl"));
  const plan = planTextOverlay({ current, base, moduleValues: m, keys });
  let touched = Object.keys(plan).length > 0;
  for (const [key, val] of Object.entries(plan)) m[key] = val;
  if (repo) {
    if (planRepoOverlay({ repo, base, module: m }).length) touched = true;
  }
  if (touched) {
    // 详情页内存里缓存的 README / Releases / 酷安原帖是按旧资料抓的：作废，下次切到对应 tab 重抓。
    delete detailView.readme[id];
    delete detailView.releases[id];
    delete detailView.feed[id];
    syncDetailSummary(id);
  }
}

/** 索引重新拉取后，把各模块最新拿到的生效值再叠一遍（等待静态索引追上来的兜底）。 */
function reapplyEditOverlays() {
  for (const id of editEffectiveByModule.keys()) applyOneEditOverlay(id);
}

function applyEditCurrentToIndex(id, data) {
  if (!id || !data || !data.current || typeof data.current !== "object") return;
  const base = data.base && typeof data.base === "object" && !Array.isArray(data.base) ? data.base : null;
  // repo 叠加由 api.js 的 normalizeEditsView 归一（无 repoUrl 时为 null）。
  const repo = data.repo && typeof data.repo === "object" && typeof data.repo.repoUrl === "string" ? data.repo : null;
  editEffectiveByModule.set(id, { current: data.current, base, repo });
  applyOneEditOverlay(id);
}

/** 详情页头部摘要（标题 / 描述）跟着合并后的模块值走，不必整页重画。 */
function syncDetailSummary(id) {
  const now = parseHash();
  if (now.name !== "module" || detailView.id !== id) return;
  const m = indexModuleFor(id);
  const root = $("#module-detail");
  if (!m || !root) return;
  const h1 = root.querySelector("#h-module");
  if (h1) h1.textContent = m.name || m.id;
  const head = root.querySelector(".detail-head");
  if (!head) return;
  const act = head.querySelector(".detail-head__act");
  let ds = head.querySelector(".detail-head__ds");
  const descText = (m.description || "").trim();
  if (descText) {
    if (!ds) {
      ds = node("p", "detail-head__ds", descText);
      head.insertBefore(ds, act || null);
    } else {
      ds.textContent = descText;
    }
  } else if (ds) {
    ds.remove();
  }
}

/** 提交 / 投票 / 处理时服务端回 401：清掉本地失效会话，并提示重新核实身份。 */
function handleEditAuthLost() {
  editView.msg = "身份凭据已失效，请重新核实酷安身份。";
  editView.tone = "bad";
  sessionLost();
  paintEditView();
}

function formatEditTime(ms) {
  const n = Number(ms);
  if (!Number.isFinite(n) || n <= 0) return "";
  const d = new Date(n);
  const p = (x) => String(x).padStart(2, "0");
  return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())} ${p(d.getHours())}:${p(d.getMinutes())}`;
}

/** 当前给表单用的七个字段值：优先取 /edits 回的生效值，接口不可用时退回模块商店里的值。 */
function editCurrentValues(m) {
  const base = {
    name: (m && m.name) || "",
    author: (m && m.author) || "",
    authorCoolapkUrl: (m && m.authorCoolapkUrl) || "",
    authorGithubUrl: (m && m.authorGithubUrl) || "",
    description: (m && m.description) || "",
    source: (m && m.source) || "",
    repoUrl: (m && m.repoUrl) || "",
  };
  if (editView.data && editView.data.current && typeof editView.data.current === "object") {
    return { ...base, ...editView.data.current };
  }
  return base;
}

function openEditView(rawId) {
  const root = editMountRoot();
  if (!root) return;
  const id = String(rawId || "").trim();
  if (!id) {
    editView.id = "";
    editView.data = null;
    root.textContent = "";
    const card = node("div", "edit-card");
    card.append(node("div", "edit-card__ttl", "缺少模块 ID"));
    const p = node("p", "edit-empty", "请从模块商店点开某个模块，在详情页的「共建」里完善资料。 ");
    const a = node("a", "mod__who-a", "去模块商店");
    a.href = "#/index";
    p.append(a);
    card.append(p);
    root.append(card);
    return;
  }
  const idChanged = editView.id !== id;
  if (idChanged) {
    editView.id = id;
    editView.data = null;
    editView.error = "";
    editView.msg = "";
    editView.tone = "";
  }
  if (!state.index && !state.indexError) {
    root.textContent = "";
    root.append(node("div", "edit-card", "正在读取模块商店…"));
    loadIndex().then(() => {
      const now = parseHash();
      if (now.name === "edit" && now.params.get("id") === id) openEditView(id);
      if (now.name === "module" && now.tab === "coedit" && now.params.get("id") === id) openEditView(id);
    });
    return;
  }
  // 缓存是按「上次请求带没带令牌」拿的：本地现在有令牌、缓存却写着 viewer_ok=false，
  // 说明这份缓存比令牌旧（刚核实完回到共建 tab 就是这一格）—— 重拉一次，而不是拿旧结论锁住表单。
  const staleAuth = Boolean(editToken()) && Boolean(editView.data) && editView.data.viewer_ok === false;
  if (idChanged || !editView.data || staleAuth) loadEditRecord(id);
  paintEditView();
}

async function loadEditRecord(id) {
  const seq = ++editView.seq;
  const res = await fetchModuleEdits(id, editToken());
  if (seq !== editView.seq || editView.id !== id) return;
  // 这次请求发出时带没带令牌：没带的话 viewer_ok=false 是正常匿名态，不能提示凭据失效。
  const sentToken = Boolean(editToken());
  if (res.ok) {
    editView.data = res.data;
    editView.error = "";
    if (sentToken && res.data && res.data.viewer_ok === false) {
      // 服务端没认出这串会话：清掉上一次的成功提示，授权卡会直接写明凭据已失效。
      editView.msg = "";
      editView.tone = "";
    }
    // 把服务端算好的当前生效值合进内存索引（静态索引同步前，同页各 tab 不再新老割裂）。
    applyEditCurrentToIndex(id, res.data);
  } else {
    editView.error = res.message || "资料记录读取失败，请稍后重试。";
    // Task G A9：viewer=1 明确回 401（令牌缺失/失效）时，公共静态快照不会掩盖这一结论，
    // 走与写操作相同的会话失效流程（清本地会话 + 提示重新核实身份）。
    if (res.status === 401 || res.code === "session_missing" || res.code === "session_invalid") {
      handleEditAuthLost();
      return;
    }
  }
  const now = parseHash();
  if (now.name === "edit" || (now.name === "module" && now.tab === "coedit")) paintEditView();
}

/** 去掉首尾空白、统一换行后再比，避免「只多了个空格/换行」被当成一次修改。 */
function normalizeEditCompare(v) {
  return String(v == null ? "" : v).replace(/\r\n?/g, "\n").trim();
}

function paintEditView() {
  const root = editMountRoot();
  const id = editView.id;
  if (!root || !id) return;
  root.textContent = "";
  const m = indexModuleFor(id);
  if (!m) {
    const card = node("div", "edit-card");
    card.append(node("div", "edit-card__ttl", "模块商店里没有找到这个模块"));
    const p = node("p", "edit-empty", `id = ${id} 不在当前模块商店中，可能尚未收录或已下架。 `);
    const a = backPill("#/index", "返回模块商店");
    p.append(a);
    card.append(p);
    root.append(card);
    return;
  }

  const token = editToken();
  const authUsable = editSessionUsable();
  const head = node("div", "edit-card");
  const hd = node("div", "edit-card__hd");
  hd.append(node("div", "edit-card__ttl", `为「${m.name || m.id}」完善资料`));
  hd.append(node("code", "edit-card__id", `id: ${m.id}`));
  head.append(hd);
  const rules = node("ul", "edit-rules");
  for (const text of [
    "欢迎一起完善这份模块资料！你了解的每一条信息，都能帮更多人更准确地了解和使用它。",
    "补充空缺或修正填写有误的地方，改好后提交即可；补充空缺会立即生效，调整已有内容会交给社区伙伴一起确认。",
    "提交前尽量确认信息真实、有依据就好。",
  ]) {
    rules.append(node("li", null, text));
  }
  head.append(rules);

  if (!authUsable) {
    // 未核实身份（或本地令牌已被服务端判定失效）时不再单开第二张卡，把入口收进同一张说明卡里。
    if (editView.msg) {
      head.append(node("div", `edit-msg ${editView.tone === "ok" ? "is-ok" : editView.tone === "bad" ? "is-bad" : ""}`, editView.msg));
    }
    const auth = node("div", "edit-auth");
    const authTxt = token
      ? "身份凭据已失效，请重新核实酷安身份后再补充和修订资料。"
      : "核实酷安身份后，就可以在这里补充和修订资料了。";
    auth.append(node("span", "edit-auth__txt", authTxt));
    const a = node("a", "btn btn--go btn--sm", "核实身份");
    a.href = editIdentityHref(id);
    auth.append(a);
    head.append(auth);
    root.append(head);
    // 未登录也能看修订记录（只读）。
    if (editView.data) root.append(buildEditHistoryCard(m));
    return;
  }
  root.append(head);

  if (!editView.data && !editView.error) {
    root.append(node("div", "edit-card", "正在读取资料记录…"));
    return;
  }
  if (!editView.data && editView.error) {
    const warn = node("div", "edit-msg is-bad", `${editView.error} 已按模块商店里的当前值展示表单，提交时仍会由服务端复核。`);
    head.append(warn);
  }

  const current = editCurrentValues(m);
  const canReview = authUsable && Boolean(editView.data && editView.data.can_review);
  // 「空位 / 索引兜底占位」的判定只住在 Worker（blank_fields），页面不自己猜——否则占位字段
  // 会被页面说成「进入社区评议」、后端却按补空缺直接放行，两边对不上。
  const blankFields =
    editView.data && editView.data.blank_fields && typeof editView.data.blank_fields === "object"
      ? editView.data.blank_fields
      : null;
  const form = node("div", "edit-card");
  form.append(node("div", "edit-card__ttl", "修改资料"));
  if (editView.msg) {
    form.append(node("div", `edit-msg ${editView.tone === "ok" ? "is-ok" : editView.tone === "bad" ? "is-bad" : ""}`, editView.msg));
  }

  for (const f of EDIT_FIELDS) {
    const cur = String(current[f.key] || "");
    const row = node("div", "edit-row");
    row.dataset.field = f.key;
    row.dataset.from = cur;
    const top = node("div", "edit-row__top");
    const lab = node("label", "edit-row__lab", f.label);
    const inputId = `edit-f-${f.key}`;
    lab.htmlFor = inputId;
    top.append(lab);
    let stateText;
    let stateCls;
    if (canReview) {
      stateText = "你是上传者 · 修改直接生效";
      stateCls = "is-add";
    } else {
      const isBlank =
        blankFields && typeof blankFields[f.key] === "boolean" ? blankFields[f.key] : !cur.trim();
      if (isBlank) {
        stateText = "补充空缺 · 提交后直接生效";
        stateCls = "is-add";
      } else {
        stateText = "修改已有内容 · 进入社区评议（票数达标自动生效）";
        stateCls = "is-change";
      }
    }
    top.append(node("span", `edit-row__state ${stateCls}`, stateText));
    row.append(top);

    const curLine = node("div", "edit-row__cur");
    curLine.append("当前：");
    if (cur) curLine.append(node("code", null, cur));
    else curLine.append("未填写");
    row.append(curLine);

    const input = f.multiline ? document.createElement("textarea") : document.createElement("input");
    if (!f.multiline) input.type = "text";
    input.id = inputId;
    input.value = cur;
    input.placeholder = f.placeholder || "";
    input.maxLength = f.max || 500;
    input.dataset.editInput = "1";
    input.autocomplete = "off";
    input.spellcheck = false;
    row.append(input);
    form.append(row);
  }

  const reasonRow = node("div", "edit-row");
  const reasonLab = node("label", "edit-row__lab", "修改理由（必填）");
  reasonLab.htmlFor = "edit-reason";
  reasonRow.append(reasonLab);
  reasonRow.append(node("div", "edit-row__cur", "写清依据或来源（例如「作者在酷安帖里公布了自己的 GitHub」），方便上传者和其他人判断。"));
  const reasonInput = document.createElement("input");
  reasonInput.type = "text";
  reasonInput.id = "edit-reason";
  reasonInput.maxLength = 200;
  reasonInput.placeholder = "2–200 字，例如：原帖已删除，这是作者新的发布帖";
  reasonInput.autocomplete = "off";
  reasonRow.append(reasonInput);
  form.append(reasonRow);

  const actions = node("div", "edit-actions");
  const submitBtn = node("button", "btn btn--go", "提交修改");
  submitBtn.type = "button";
  actions.append(submitBtn);
  // 共建 tab 本来就嵌在模块详情页里，不再重复放「返回模块详情」；只有独立的 #/edit 页才需要返回入口。
  if (parseHash().name !== "module") {
    const back = backPill("#/index", "返回模块商店");
    back.classList.add("edit-actions__back");
    actions.append(back);
  }
  form.append(actions);

  submitBtn.addEventListener("click", async () => {
    if (editView.busy) return;
    const changes = {};
    for (const f of EDIT_FIELDS) {
      const row = form.querySelector(`.edit-row[data-field="${CSS.escape(f.key)}"]`);
      if (!row) continue;
      const input = row.querySelector("[data-edit-input]");
      const from = row.dataset.from || "";
      const to = input ? input.value : "";
      if (normalizeEditCompare(to) === normalizeEditCompare(from)) continue;
      changes[f.key] = { from, to };
    }
    if (!Object.keys(changes).length) {
      editView.msg = "还没有改动任何内容。";
      editView.tone = "bad";
      const box = form.querySelector(".edit-msg");
      if (box) {
        box.className = "edit-msg is-bad";
        box.textContent = editView.msg;
      } else {
        paintEditView();
      }
      return;
    }
    const reason = reasonInput.value.trim();
    if (codePointLength(reason) < 2) {
      editView.msg = "请填写修改理由（2–200 字），方便上传者和其他人理解这次修改。";
      editView.tone = "bad";
      const box = form.querySelector(".edit-msg");
      if (box) {
        box.className = "edit-msg is-bad";
        box.textContent = editView.msg;
      } else {
        paintEditView();
      }
      reasonInput.focus();
      return;
    }
    editView.busy = true;
    submitBtn.disabled = true;
    submitBtn.textContent = "正在提交…";
    const res = await submitModuleEdit({ token: editToken(), moduleId: id, changes, reason });
    editView.busy = false;
    if (!res.ok) {
      editView.msg = res.message + (res.code === "stale" ? "（已刷新最新资料，请重新确认后再提交）" : "");
      editView.tone = "bad";
      if (res.code === "stale") {
        await loadEditRecord(id);
        return;
      }
      if (res.code === "auth") {
        handleEditAuthLost();
        return;
      }
      submitBtn.disabled = false;
      submitBtn.textContent = "提交修改";
      const box = form.querySelector(".edit-msg");
      if (box) {
        box.className = "edit-msg is-bad";
        box.textContent = editView.msg;
      } else {
        form.insertBefore(node("div", "edit-msg is-bad", editView.msg), form.children[1] || null);
      }
      return;
    }
    editView.msg = res.data.message || "修改已提交。";
    editView.tone = "ok";
    await loadEditRecord(id);
    refreshIndexAfterEdit();
  });

  root.append(form);
  root.append(buildEditHistoryCard(m));
  applyEditJumpFocus(root, id);
}

/** 修改生效后把模块商店刷新一遍（下一次列表渲染就是最新资料；详情页在场时顺手重画当前内容）。 */
function refreshIndexAfterEdit() {
  loadIndex()
    .then(() => {
      const now = parseHash();
      if (now.name === "module" && now.params.get("id") === detailView.id) {
        openModuleDetail(now.params);
      } else if (now.name === "index") {
        renderIndex();
      }
    })
    .catch(() => {});
}

function buildEditHistoryCard(m) {
  const card = node("div", "edit-card");
  const edits = (editView.data && Array.isArray(editView.data.edits) && editView.data.edits) || [];
  const token = editToken();
  const authUsable = editSessionUsable();
  const canReview = authUsable && Boolean(editView.data && editView.data.can_review);
  const canVoteBase =
    editView.data && typeof editView.data.can_vote_base === "boolean" ? editView.data.can_vote_base : authUsable;
  const rule = normalizeVoteRule(editView.data && editView.data.vote_rule);
  const totalRaw = Number(editView.data && editView.data.total);
  const total = Number.isFinite(totalRaw) && totalRaw > edits.length ? totalRaw : edits.length;
  const hd = node("div", "edit-card__hd");
  const title =
    total > edits.length
      ? `修订记录（共 ${total} 条，仅显示最近 ${edits.length} 条）`
      : `修订记录（${edits.length}）`;
  hd.append(node("div", "edit-card__ttl", title));
  if (canReview) {
    hd.append(node("span", "edit-row__state is-add", "你是上传者：可直接采纳 / 拒绝 / 撤销"));
  } else if (authUsable && canVoteBase) {
    hd.append(node("span", "edit-row__state", "社区共建：可对「待评议」的修改投认可 / 反对"));
  } else if (authUsable) {
    hd.append(node("span", "edit-row__state", "社区共建：酷安等级 Lv2 及以上可参与评议"));
  } else {
    hd.append(
      node("span", "edit-row__state", token ? "身份凭据已失效，请重新核实后参与评议" : "核实酷安身份后可参与评议")
    );
  }
  card.append(hd);
  if (!edits.length) {
    card.append(node("div", "edit-empty", editView.data ? "还没有人修改过这个模块的资料。" : editView.error || "正在读取修订记录…"));
    return card;
  }
  const list = node("div", "edit-history");
  for (const e of edits) {
    // 卡片按状态上色（底色 + 左沿色条），状态胶囊也按状态着色：待审 / 已生效 / 已拒绝 / 已撤销一眼可辨。
    const item = node("div", `edit-hist${EDIT_STATUS_LABELS[e.status] ? ` is-${e.status}` : ""}`);
    const top = node("div", "edit-hist__hd");
    const who = node("span", "edit-hist__who", `${e.editor_nickname || "社区用户"}（UID ${e.editor_uid}）`);
    const when = node("span", "edit-hist__when", formatEditTime(e.created_at));
    top.append(who, when);
    item.append(top);
    const diff = node("div", "edit-hist__diff");
    const label = EDIT_FIELD_LABELS[e.field] || e.field;
    diff.append(`${label}：`);
    if (e.old_value) diff.append(node("del", null, e.old_value));
    else diff.append(node("del", null, "（未填写）"));
    diff.append(" → ");
    diff.append(node("ins", null, e.new_value || "（空）"));
    // 社区自动裁决的结果（decided_by=community / community:expired / community:stale）也让人一眼看明白。
    const note = decidedNote(e);
    const status = node("span", `edit-hist__status is-${e.status}`, `${editStatusLabel(e.status)}${note}`);
    diff.append(status);
    item.append(diff);
    item.append(node("div", "edit-hist__reason", `理由：${e.reason || "（未填写）"}`));

    const votes = e.votes && typeof e.votes === "object" ? e.votes : { yes: 0, no: 0 };
    const yes = Math.max(0, Number(votes.yes) || 0);
    const no = Math.max(0, Number(votes.no) || 0);
    if (e.status === "pending" || yes + no > 0) {
      const voteLine = node("div", "edit-hist__votes");
      const mine = e.my_vote === "yes" ? " · 你已认可" : e.my_vote === "no" ? " · 你已反对" : "";
      let tail = "";
      if (e.status === "pending") {
        tail = ` · ${voteRuleSentence(rule)}`;
      }
      voteLine.append(`社区评议：认可 ${yes} · 反对 ${no}${mine}${tail}`);
      item.append(voteLine);
    }

    const btns = node("div", "edit-hist__btns");
    // 社区投票：自己的提案不能投；pending 才可投；可改票（再点另一项即改票），
    // 已选中的那一项再点一次 = 撤回投票（vote=clear）。
    // 分流判据与文案全部走 coedit-model（与 Worker 的 can_vote / vote_block 同一份口径，有 Node 单测）。
    const voteBlock = voteBlockReason({ authUsable, canReview, edit: e });
    if (voteBlock === "") {
      const addVoteBtn = (text, vote) => {
        const on = e.my_vote === vote;
        const b = node("button", `edit-hist__btn edit-hist__btn--${vote}${on ? " is-on" : ""}`, text);
        b.type = "button";
        b.setAttribute("aria-pressed", on ? "true" : "false");
        b.addEventListener("click", async () => {
          if (editView.busy) return;
          editView.busy = true;
          const canceling = e.my_vote === vote;
          if (canceling) vote = "clear";
          const res = await voteModuleEdit({ token: editToken(), id: e.id, vote });
          editView.busy = false;
          if (!res.ok) {
            if (res.code === "auth") {
              handleEditAuthLost();
              return;
            }
            editView.msg = res.message || "投票失败";
            editView.tone = "bad";
            await loadEditRecord(editView.id);
            return;
          }
          editView.msg = res.data.message || "投票已记录";
          editView.tone =
            res.data.status === "rejected" || (canceling && res.data.status === "pending") ? "" : "ok";
          await loadEditRecord(editView.id);
          if (res.data.status === "applied") refreshIndexAfterEdit();
        });
        btns.append(b);
      };
      addVoteBtn(e.my_vote === "yes" ? "已认可（再点取消）" : "认可", "yes");
      addVoteBtn(e.my_vote === "no" ? "已反对（再点取消）" : "反对", "no");
    } else if (voteBlock === "auth") {
      const loginHint = node("a", "edit-hist__btn", token ? "重新核实身份后参与评议" : "核实身份后参与评议");
      loginHint.href = editIdentityHref(editView.id);
      btns.append(loginHint);
    } else {
      const hint = voteBlockText(voteBlock);
      if (hint) btns.append(node("span", "edit-hist__voteblock", hint));
    }

    // 上传者直通：采纳 / 拒绝 / 撤销，不必等社区票数。
    if (canReview) {
      const addDecideBtn = (text, action, danger) => {
        const b = node(
          "button",
          `edit-hist__btn${action === "approve" ? " edit-hist__btn--approve" : ""}${danger ? " is-danger" : ""}`,
          text
        );
        b.type = "button";
        b.addEventListener("click", async () => {
          if (editView.busy) return;
          editView.busy = true;
          const res = await decideModuleEdit({ token: editToken(), id: e.id, action });
          editView.busy = false;
          if (!res.ok) {
            if (res.code === "auth") {
              handleEditAuthLost();
              return;
            }
            editView.msg = res.message || "处理失败";
            editView.tone = "bad";
            paintEditView();
            return;
          }
          editView.msg =
            action === "approve"
              ? "已采纳，修改已生效。"
              : action === "reject"
                ? "已拒绝这条修改。"
                : "已撤销，资料已回退到上一条生效值。";
          editView.tone = "ok";
          await loadEditRecord(editView.id);
          refreshIndexAfterEdit();
        });
        btns.append(b);
      };
      if (e.status === "pending") {
        addDecideBtn("上传者采纳", "approve", false);
        addDecideBtn("上传者拒绝", "reject", true);
      } else if (e.status === "applied") {
        addDecideBtn("撤销", "revert", true);
      }
    }
    if (btns.childNodes.length) item.append(btns);
    list.append(item);
  }
  card.append(list);
  return card;
}

/* ------------------------------------------------------ 模块卡上的赞与评论 */

/* 一页拉几条。与后端的默认值同档：一屏够看，翻页的念头不会来得太早。 */
const COMMENT_PAGE = 20;

/**
 * 一张卡上的互动读数（赞数 / 评论数 / 我赞没赞）。
 *
 * 不挂在模块对象上、也不写回 state.index：索引是 10 分钟缓存，每次刷新整份换掉；读数挂在
 * 它身上的话，一次静默刷新就会把刚点出来的赞抹回去。这张表按模块 ID 独立存在，索引换了、
 * 列表重画了，读数还在。
 *
 *   likeCount / commentCount —— 契约里这两个字段可能整格没有。**0 一律不显示**：把「没有」
 *                               画成「0 个赞」是在替服务端编数据，而 0 与「不知道」在屏幕上
 *                               长得一模一样。
 *   liked                     —— 只认两处：本地缓存的一闪、以及服务端真相（批量 GET /my-likes，回落到 GET /likes）。
 *   fresh                     —— 这个数是不是服务端刚说的。false 时它只是索引里的旧值。
 */
const engageData = new Map();

/* 每张卡上那一组按钮的「重画」入口，以及每个展开面板的「重画」入口。
   列表整体重画时两张表一起清空重建（见 renderIndex）—— 行都换新的了，旧闭包再画也是画在
   已经被丢掉的那些节点上。 */
const engagePainters = new Map();
/* 面板那一张表存的是**当前挂在文档里的那一块**的重画函数：列表重画会把面板整个换掉，只认创建
   时那个闭包的话，请求回来时画的是已经被丢掉的节点 —— 新面板会永远停在「正在读取评论…」。
   所以取值一律走 paintCommentPanel(id)：它先按 data-mid 现查 DOM，再决定画不画。 */
const commentPainters = new Map();

/** 面板元素的 id：aria-controls 与 DOM 现查共用一处拼法。 */
function commentPanelId(id) {
  return `cmt-${String(id)}`;
}

/**
 * 按模块 ID 现查文档里的那一块面板并重画。
 *
 * 元素已经不在文档里（列表重画没带上这一块、或面板已被收起）就丢掉结果、返回 false ——
 * 请求还在飞的时候用户换了搜索词，最正常的结局就是这一次结果没人要了。
 */
function paintCommentPanel(id) {
  const paint = commentPainters.get(id);
  if (!paint) return false;
  // 评论面板既可能挂在列表卡的 <li> 里，也可能挂在详情页的评论 tab 里，按 data-mid 全局现查。
  // data-mid 里的模块 ID 来自外部索引：先 CSS.escape 再拼选择器，别让一个引号拆掉整条选择器。
  const el = document.querySelector(`.cmt[data-mid="${CSS.escape(String(id))}"]`);
  if (!el || !el.isConnected) {
    commentPainters.delete(id);
    return false;
  }
  paint();
  return true;
}

/* 本地缓存的那一格「我赞过」只用来**先亮起来**：服务端还没回话时，按钮不该显示成没赞
   （那会让人以为上次点赞丢了，于是再点一下，正好取消了它）。它是闪现，不是真相 ——
   GET /my-likes（或回落的 GET /likes）回来就盖掉；也只活 7 天。 */
const LIKE_FLASH_KEY = "sukisu-likes";
const LIKE_FLASH_TTL = 7 * 24 * 60 * 60 * 1000;

function readLikeFlash() {
  const out = Object.create(null);
  try {
    const raw = JSON.parse(localStorage.getItem(LIKE_FLASH_KEY) || "{}");
    if (!raw || typeof raw !== "object" || Array.isArray(raw)) return out;
    const now = Date.now();
    for (const [id, v] of Object.entries(raw)) {
      if (v && v.liked === true && Number(v.at) > now - LIKE_FLASH_TTL) out[id] = true;
    }
  } catch {
    // 读不出来就当没有：这一格只是让按钮早亮一下，丢了什么也不影响事实。
  }
  return out;
}

let likeFlash = readLikeFlash();

function rememberLike(id, liked) {
  if (!id) return;
  if (liked) likeFlash[id] = true;
  else delete likeFlash[id];
  const out = {};
  const now = Date.now();
  for (const key of Object.keys(likeFlash)) out[key] = { liked: true, at: now };
  try {
    localStorage.setItem(LIKE_FLASH_KEY, JSON.stringify(out));
  } catch {
    // 写不进去就算了：缓存不是数据，真相在服务端。
  }
}

/* 互动读数的短缓存（sessionStorage，5 分钟）：详情页来来回回点开同一枚模块时，
   不必每次都再打一次 GET /likes。缓存按「令牌尾部」分桶，未登录与不同账号互不串用；
   点赞成功后同步写回，失败/换账号不会读到旧值。 */
const LIKE_SNAPSHOT_KEY = "sukisu-like-snapshots";
const LIKE_SNAPSHOT_TTL = 5 * 60 * 1000;

function likeOwner(token) {
  return token ? `u:${String(token).slice(-12)}` : "guest";
}

function readLikeSnapshotMap() {
  try {
    const raw = JSON.parse(sessionStorage.getItem(LIKE_SNAPSHOT_KEY) || "{}");
    if (!raw || typeof raw !== "object" || Array.isArray(raw)) return {};
    return raw;
  } catch {
    return {};
  }
}

function readLikeSnapshot(id, owner) {
  const map = readLikeSnapshotMap();
  const hit = map[`${id}|${owner}`];
  if (!hit) return null;
  const at = Number(hit.at) || 0;
  if (!Number.isFinite(at) || Date.now() - at > LIKE_SNAPSHOT_TTL) return null;
  return {
    liked: hit.liked === true,
    likeCount: Math.max(0, Math.floor(Number(hit.likeCount) || 0)),
  };
}

function writeLikeSnapshot(id, owner, likeCount, liked) {
  if (!id) return;
  try {
    const now = Date.now();
    const map = {};
    for (const [key, val] of Object.entries(readLikeSnapshotMap())) {
      const at = Number(val && val.at) || 0;
      if (Number.isFinite(at) && now - at <= LIKE_SNAPSHOT_TTL) map[key] = val;
    }
    map[`${id}|${owner}`] = {
      at: now,
      liked: liked === true,
      likeCount: Math.max(0, Math.floor(Number(likeCount) || 0)),
    };
    sessionStorage.setItem(LIKE_SNAPSHOT_KEY, JSON.stringify(map));
  } catch {
    // 缓存写不进去只影响下次省一次请求，不影响点赞结果。
  }
}

/* 「我赞过的模块」集合缓存（sessionStorage，Task G A5 起 TTL 30 分钟）：登录用户进详情页时
   不再逐枚问 GET /likes，而是一次 GET /my-likes 拿回整份集合，同一会话内多个模块共用。按
   likeOwner(token) 分桶，换账号/退出后不会读到上一个账号的集合；点赞/取消后本地 patch 已同步，
   所以延长 TTL 不会让当前页的点赞态变旧。 */
const MY_LIKES_KEY = "sukisu-my-likes-v1";
const MY_LIKES_TTL = 30 * 60 * 1000;
let myLikesJob = null; // { owner, promise }

function readMyLikesCache(owner) {
  if (!owner || owner === "guest") return null;
  try {
    const raw = JSON.parse(sessionStorage.getItem(MY_LIKES_KEY) || "null");
    if (!raw || typeof raw !== "object" || raw.owner !== owner || !Array.isArray(raw.ids)) return null;
    const at = Number(raw.at) || 0;
    if (!Number.isFinite(at) || Date.now() - at > MY_LIKES_TTL) return null;
    return raw.ids.filter((id) => typeof id === "string" && id);
  } catch {
    return null;
  }
}

function writeMyLikesCache(owner, ids) {
  if (!owner || owner === "guest") return;
  try {
    sessionStorage.setItem(MY_LIKES_KEY, JSON.stringify({ owner, at: Date.now(), ids: [...ids] }));
  } catch {
    // 写不进去只影响下次多问一次，不影响点赞态。
  }
}

/** 点赞/取消成功后同步更新集合缓存（缓存不存在就不创建，下次进来自然会拉新的）。 */
function patchMyLikesCache(owner, id, liked) {
  if (!id) return;
  const cached = readMyLikesCache(owner);
  if (!cached) return;
  const next = cached.filter((x) => x !== id);
  if (liked) next.unshift(id);
  writeMyLikesCache(owner, next);
}

function loadMyLikes(token, owner) {
  const cached = readMyLikesCache(owner);
  if (cached) return Promise.resolve({ ok: true, ids: new Set(cached) });
  if (myLikesJob && myLikesJob.owner === owner) return myLikesJob.promise;
  const promise = fetchMyLikes(token)
    .then((res) => {
      if (res.ok) writeMyLikesCache(owner, res.ids);
      return res.ok ? { ok: true, ids: new Set(res.ids) } : res;
    })
    .finally(() => {
      if (myLikesJob && myLikesJob.owner === owner && myLikesJob.promise === promise) myLikesJob = null;
    });
  myLikesJob = { owner, promise };
  return promise;
}

function engageOf(m) {
  let e = engageData.get(m.id);
  if (!e) {
    e = {
      id: m.id,
      likeCount: Math.max(0, Math.floor(Number(m.likes) || 0)),
      commentCount: Math.max(0, Math.floor(Number(m.comments) || 0)),
      liked: likeFlash[m.id] === true,
      pending: false,
      fresh: false,
      loading: false,
    };
    engageData.set(m.id, e);
  }
  return e;
}

function paintEngage(id) {
  const paint = engagePainters.get(id);
  if (paint) paint();
}

/* 两个手画的图标（24 的视框、15 的实际尺寸）。不引图标字体、不引 CDN：为了两枚图标多压一个
   请求，在这个「零依赖手写站」里不划算，形状本身几十个字节就画完了。 */
const SVG_NS = "http://www.w3.org/2000/svg";

const ICON_PATHS = {
  // 心。赞过时由 CSS 把描边换成实心 —— 同一组路径，不用第二枚图标。
  heart: "M12 20.4 4.9 13.3a4.9 4.9 0 0 1 0-7 4.7 4.7 0 0 1 6.7 0l.4.4.4-.4a4.7 4.7 0 0 1 6.7 0 4.9 4.9 0 0 1 0 7Z",
  // 对话框。点它展开评论。
  comment: "M4.2 5.6h15.6v9.8h-9.1L4.2 20Z",
  // 返回箭头（现代线条风，和「返回模块商店」胶囊按钮配套）。
  arrowLeft: "M14.5 5.5 8 12l6.5 6.5",
};

function icon(name) {
  const svg = document.createElementNS(SVG_NS, "svg");
  svg.setAttribute("viewBox", "0 0 24 24");
  svg.setAttribute("width", "15");
  svg.setAttribute("height", "15");
  svg.setAttribute("aria-hidden", "true");
  svg.setAttribute("focusable", "false");
  svg.setAttribute("class", "ic");
  const path = document.createElementNS(SVG_NS, "path");
  path.setAttribute("d", ICON_PATHS[name] || "");
  path.setAttribute("fill", "none");
  path.setAttribute("stroke", "currentColor");
  path.setAttribute("stroke-width", "1.7");
  path.setAttribute("stroke-linecap", "round");
  path.setAttribute("stroke-linejoin", "round");
  svg.append(path);
  return svg;
}

/**
 * 一句轻提示：底部浮一条，2.6 秒自己走。
 *
 * 为什么不把错误写在卡片里：点赞没成、评论被限速这类事是「这一下没成」，不是「这一页坏了」。
 * 在卡片上留一块红字等于把一次重试能解决的事记成永久故障；下次进来它还在那儿。
 */
let flashTimer = 0;
let flashBox = null;

function flash(text) {
  const msg = String(text || "").trim();
  if (!msg) return;
  if (!flashBox) {
    flashBox = node("div", "flashbox");
    flashBox.setAttribute("role", "status");
    flashBox.setAttribute("aria-live", "polite");
    document.body.append(flashBox);
  }
  flashBox.textContent = msg;
  flashBox.classList.add("is-on");
  clearTimeout(flashTimer);
  flashTimer = setTimeout(() => flashBox.classList.remove("is-on"), 2600);
}

/**
 * 卡片页脚上那一组：赞、评论、下载。
 *
 * 数字只在「真有一个数」时出现（0 与「没有这个字段」都不画），所以今天现网这份索引里
 * 不会冒出「0 赞 0 评论」。返回的容器带 .sp，靠右对齐与原下载按钮的位置一致。
 */
function engageBar(m) {
  const bar = node("div", "mod__act sp");

  const like = node("button", "mod__ic mod__ic--like");
  like.type = "button";
  like.append(icon("heart"));
  const likeN = node("span", "mod__ic-n");
  like.append(likeN);

  const cmt = node("button", "mod__ic mod__ic--cmt");
  cmt.type = "button";
  // 不写 title：下面 aria-label 说的就是同一句话，两个一起存在会被读屏念两遍。
  cmt.append(icon("comment"));
  const cmtN = node("span", "mod__ic-n");
  cmt.append(cmtN);

  const paint = () => {
    const e = engageOf(m);
    const on = e.liked;
    like.classList.toggle("is-on", on);
    like.setAttribute("aria-pressed", on ? "true" : "false");
    like.disabled = e.pending;
    likeN.textContent = e.likeCount > 0 ? String(e.likeCount) : "";
    likeN.hidden = !(e.likeCount > 0);
    // 数字为 0 时界面上不显示这个数，读屏也别替它说「0 个赞」。
    like.setAttribute(
      "aria-label",
      e.likeCount > 0 ? `${on ? "取消点赞" : "点赞"}，当前 ${e.likeCount} 个赞` : on ? "取消点赞" : "点赞"
    );

    const open = state.commentOpen === m.id;
    cmt.classList.toggle("is-on", open);
    cmt.setAttribute("aria-expanded", open ? "true" : "false");
    // aria-controls 只在面板真的在文档里时写：指一个不存在的 id 比不写更糟。
    const controls = open && document.getElementById(commentPanelId(m.id)) ? commentPanelId(m.id) : "";
    for (const btn of [like, cmt]) {
      if (controls) btn.setAttribute("aria-controls", controls);
      else btn.removeAttribute("aria-controls");
    }
    cmtN.textContent = e.commentCount > 0 ? String(e.commentCount) : "";
    cmtN.hidden = !(e.commentCount > 0);
    cmt.setAttribute("aria-label", e.commentCount > 0 ? `评论，共 ${e.commentCount} 条` : "查看评论");
  };

  like.addEventListener("click", () => toggleLike(m, paint));
  // 面板要挂回这一枚自己的 <li>：按钮在页脚里，从它往上找，不要拿全局第一枚开刀。
  cmt.addEventListener("click", () => toggleComments(m, bar.closest("li.mod"), paint));

  engagePainters.set(m.id, paint);
  paint();
  bar.append(like, cmt);
  return bar;
}

async function toggleLike(m, repaint) {
  const e = engageOf(m);
  if (e.pending) return; // 连点：请求没回来之前第二下不算数，否则两次 POST 会在服务端打架。
  const token = state.session && state.auth === "in" ? state.session.token : "";
  if (!token) {
    flash("验证酷安身份后可点赞");
    location.hash = identityBackHref(m.id, "readme");
    return;
  }
  const before = { liked: e.liked, count: e.likeCount };
  const next = !before.liked;
  // 乐观更新：点下去立刻变，失败再按 before 回滚。从 0 开始点时显示 1，正是该有的反馈。
  e.liked = next;
  e.likeCount = Math.max(0, before.count + (next ? 1 : -1));
  e.pending = true;
  repaint();
  const res = await setLike(m.id, next, token);
  e.pending = false;
  if (res.ok) {
    // 以服务端算的为准：同时点赞的别人也在改这个数，本地的加减只是过渡。
    e.liked = res.liked;
    e.likeCount = res.likeCount;
    e.fresh = true;
    const owner = likeOwner(token);
    rememberLike(m.id, res.liked);
    writeLikeSnapshot(m.id, owner, res.likeCount, res.liked);
    patchMyLikesCache(owner, m.id, res.liked);
    repaint();
    return;
  }
  e.liked = before.liked;
  e.likeCount = before.count;
  repaint();
  if (res.code === "auth") {
    sessionLost();
    flash("身份已失效，重新验证后可点赞");
    return;
  }
  if (res.code === "off") {
    flash("点赞功能还没上线");
    return;
  }
  if (res.code === "notfound") {
    flash("这个模块还没收录，暂时点不了赞");
    return;
  }
  flash(res.message || "点赞没成功，稍后再试");
}

/**
 * 冷启动回填：卡片画出来之后补上「我赞过没有」与服务端计数。
 *
 * 为什么非问不可：索引里的 likes 是上游快照（还可能是几分钟前的），而「我赞过没有」索引里
 * 根本没有。不补这一趟，刚点过的赞一进站就显示成没点。做法是先拿索引的数把页面画出来，
 * 服务端一回就覆盖 —— 首屏不等网络，真相也不靠猜。
 *
 * 登录用户现在只打一次 `GET /my-likes` 拿回「所有赞过的模块 ID」，30 分钟内复用（Task G A5），
 * 不再为每个详情页单独打 `GET /likes?module_id=`（每个详情页一次，次数随点开模块数线性增长）。
 * 计数继续沿用索引快照；只有点赞/取消写成功时用服务端返回的 like_count 校正。
 * `/my-likes` 不可用（旧后端/网络抖动）时自动回落到原来的逐枚 `GET /likes`，功能不降级。
 */
const LIKE_BACKFILL_CONCURRENCY = 4;

/* 「这个端点还不存在」整页只判一次：否则每画一次列表都要为一个不存在的接口白打一轮。 */
let likeBackfillDown = false;

/** 重新允许回填：登录成功、身份失效、换路由之后，上一轮「端点没部署」的判断不一定还成立。 */
function armLikeBackfill() {
  likeBackfillDown = false;
}

async function backfillLikes(list) {
  if (!IS_API_CONFIGURED || likeBackfillDown) return;
  const token = state.session && state.auth === "in" ? state.session.token : "";
  const owner = likeOwner(token);
  const queue = [];
  for (const m of list) {
    const e = engageOf(m);
    if (e.fresh || e.loading) continue;
    const snap = readLikeSnapshot(e.id, owner);
    if (snap) {
      e.liked = snap.liked;
      e.likeCount = snap.likeCount;
      e.fresh = true;
      paintEngage(e.id);
      continue;
    }
    queue.push(e);
  }
  if (!queue.length) return;
  // 登录用户：先一次性拿「我赞过的模块 ID」集合，命中就直接把队列全部补完。
  // 失败时（旧 Worker 没有该端点 / 网络抖动）继续走下面的逐枚 /likes 回落。
  if (token) {
    const mine = await loadMyLikes(token, owner);
    if (mine.ok) {
      for (const e of queue) {
        e.liked = mine.ids.has(e.id);
        e.fresh = true;
        rememberLike(e.id, e.liked);
        paintEngage(e.id);
      }
      return;
    }
  }
  let cursor = 0;
  // 本轮有没有失手。只有一次都没失手时才会去清那面「端点没部署」的旗子（见收尾那一段）。
  let trouble = false;
  const run = async () => {
    while (cursor < queue.length && !likeBackfillDown) {
      const e = queue[cursor];
      cursor += 1;
      e.loading = true;
      const res = await fetchLikes(e.id, token);
      e.loading = false;
      if (!res.ok) {
        // 只有 `off`（网关兜底那句「接口不存在」）才是「这一批都问不到」：记住它，本轮不再重试。
        // 计数按索引留着 —— 不打红条，一个后端还没上的功能不该像坏了一样叫。
        if (res.code === "off") {
          likeBackfillDown = true;
          return;
        }
        // `notfound` 只说明这一条模块没收录，别的卡照问；network / server 同理，都是这一张的事。
        trouble = true;
        continue;
      }
      e.liked = res.liked;
      e.likeCount = res.likeCount;
      e.fresh = true;
      rememberLike(e.id, res.liked);
      writeLikeSnapshot(e.id, owner, res.likeCount, res.liked);
      paintEngage(e.id);
    }
  };
  const lanes = Math.min(LIKE_BACKFILL_CONCURRENCY, queue.length);
  await Promise.all(Array.from({ length: lanes }, run));
  // 整轮一次都没失手 = 端点确实在：把可能残留的那面旗子放下来（上一次也许只是还没预热完）。
  if (!trouble) likeBackfillDown = false;
}

/**
 * 服务端明确说这串会话不认了（401）。与 refreshSession 同一条口径：只有服务端拒了才清本地，
 * 网络抖一下不算。清完把顶栏、身份闸、以及展开着的评论区一起按「没会话」重画 ——
 * 面板里的发表格当场退回只读，而不是等用户打完字再告诉他发不出去。
 */
function sessionLost() {
  clearSession();
  state.auth = "out";
  // 身份一换，上一轮「端点没部署」的判断不该继续拦着回填。
  armLikeBackfill();
  paintSession();
  paintAuth();
  for (const paint of engagePainters.values()) paint();
  // 面板一律按 id 现查再画：列表重画过的面板早就不是这一圈闭包里的那块了。
  for (const id of [...commentPainters.keys()]) paintCommentPanel(id);
}

/**
 * 展开 / 收起这一行下面的评论区。
 *
 * 同一时刻只开一枚：两枚同时开着，页面像有两个「当前位置」，也看不出刚收起的是哪一块。
 * 面板挂在这一枚自己的 <li> 里，所以列表重画（搜索、排序、换视图）时它跟着这一行走；
 * 挂在 body 上的浮层过一会儿就会对着别人家的卡片。
 */
function toggleComments(m, li, repaint) {
  if (!li) return;
  const wasOpen = state.commentOpen === m.id;
  closeComments();
  if (!wasOpen) {
    state.commentOpen = m.id;
    const panel = commentPanel(m);
    li.append(panel);
    // 刚展开的内容不一定在视野里（卡片贴着屏幕下沿时尤其明显）：滚到最近处，再把焦点放进去。
    // preventScroll 是因为滚动已经做了，焦点不该按自己的规矩再跳一次。
    panel.scrollIntoView({ block: "nearest" });
    panel.focus({ preventScroll: true });
  }
  repaint();
}

/** 收起当前展开的那一枚。面板自己记着模块 ID，不用再猜是谁的。 */
function closeComments() {
  const panel = document.querySelector("#mods > li.mod > .cmt");
  state.commentOpen = "";
  if (!panel) return;
  const id = panel.dataset.mid || "";
  panel.remove();
  // 面板没了，它的重画入口也跟着作废：留着只会在下一次请求回来时指向一个游离节点。
  if (id) commentPainters.delete(id);
  if (id) paintEngage(id);
}

function commentCacheOf(id) {
  let c = state.commentCache[id];
  if (!c) {
    // 两处错误分开存：首页失败整块换成错误行，翻页失败只在列表尾部加一行（V5）。
    // total 缺失时是 null（头部回落本页条数），0 是服务端真说的 0 —— 两者不能混。
    c = {
      items: [],
      nextCursor: null,
      loaded: false,
      loading: false,
      error: "",
      moreError: "",
      total: null,
      busy: false,
    };
    state.commentCache[id] = c;
  }
  return c;
}

/**
 * 一张卡下面的评论面板。
 *
 * 三件事都在这里是本地状态、不发请求：已加载的页、下一页的游标、有没有在加载。
 * 反复展开同一枚时直接拿缓存重画，不再打一次 GET —— 评论是别人才会改的东西，
 * 一秒内展开两次不该看见两份不一样的内容。
 */
function commentPanel(m) {
  const e = engageOf(m);
  const c = commentCacheOf(m.id);
  const panel = node("section", "cmt");
  panel.dataset.mid = m.id;
  panel.id = commentPanelId(m.id);
  // -1 只让它可聚焦（展开后焦点落进来），不占 Tab 序。
  panel.tabIndex = -1;
  panel.setAttribute("aria-label", `${m.name || m.id} 的评论`);

  const head = node("div", "cmt__hd");
  const headN = node("span", "cmt__n");
  // 「回复请在 App 内进行」写在这里而不是每条下面：楼内回复只读是这一版的边界，
  // 每个回复旁边都写一遍会把说明变成噪音。
  head.append(node("span", "cmt__t", "评论"), headN, node("span", "cmt__tip", "回复请在 App 内进行"));
  panel.append(head);

  // 发表格与未登录提示是同两个节点轮流显示，不整块重建 —— 重建会把已经打了一半的字清掉，
  // 那正是用户最不想丢的东西。
  const composer = node("div", "cmt__composer");
  const box = node("div", "cmt__box");
  const ta = node("textarea", "cmt__ta");
  ta.placeholder = `说点什么…（${COMMENT_LIMITS.maxChars} 字以内）`;
  // 不设 maxLength：浏览器按 UTF-16 码元截断，含 emoji 时比后端（按码点）少算一半；
  // 上限统一由 syncComposer / submit 用 codePointLength 校验（与后端 [...str].length 同口径）。
  ta.rows = 3;
  ta.setAttribute("aria-label", "评论内容");
  const bar = node("div", "cmt__bar");
  const cnt = node("span", "cmt__cnt");
  const send = node("button", "btn btn--go btn--sm", "发布");
  send.type = "button";
  bar.append(cnt, send);
  box.append(ta, bar);

  const guest = node("div", "cmt__guest");
  guest.append(node("span", "cmt__guest-txt", "核实酷安身份后，就可以在这里参与评论了。"));
  const guestGo = node("a", "btn btn--go btn--sm cmt__guest-go", "核实身份");
  // 核实完回到这一枚模块（详情页点开评论的回到评论 tab，列表里点开的回到自述 tab），不落回上传页。
  guestGo.href = identityBackHref(
    m.id,
    parseHash().name === "module" && detailView.id === m.id ? "comments" : "readme"
  );
  guest.append(guestGo);
  composer.append(box, guest);
  panel.append(composer);

  const list = node("div", "cmt__list");
  panel.append(list);

  // 播报只挂在一条独立的状态行上（视觉上隐藏）：整块列表带 aria-live，翻一页会把十几条一起重读一遍。
  const status = node("div", "cmt__state sr-only");
  status.setAttribute("role", "status");
  status.setAttribute("aria-live", "polite");
  panel.append(status);

  const more = node("button", "btn btn--ghost btn--sm cmt__more", "加载更多");
  more.type = "button";
  panel.append(more);

  const hasSession = () => Boolean(state.auth === "in" && state.session && state.session.token);

  const paintHead = () => {
    // 这个数优先用接口给的 total（deleted=0 的总数）；e.commentCount 只是索引里那份快照，
    // 而 items.length 是「翻到哪儿了」。两样都没有才回落到本页条数。
    const n = c.total === null ? c.items.length : c.total;
    headN.textContent = n > 0 ? `${n} 条` : "";
    headN.hidden = !(n > 0);
    // 详情页的「评论」tab 上也有一个计数，跟着同一份 total 同步。
    paintDetailCommentCount(m.id);
  };

  const syncComposer = () => {
    const on = hasSession();
    box.hidden = !on;
    guest.hidden = on;
    const max = COMMENT_LIMITS.maxChars;
    const n = codePointLength(ta.value);
    cnt.textContent = `${n} / ${max}`;
    cnt.classList.toggle("is-near", n >= max * 0.9 && n < max);
    cnt.classList.toggle("is-full", n >= max);
    send.disabled = c.busy || !ta.value.trim() || n > max;
    send.textContent = c.busy ? "发布中…" : "发布";
  };

  const paintList = () => {
    const announce = (text) => {
      // 文本真变了才写：aria-live 只在变化时播报，重复赋值只会让读屏听到两遍。
      if (status.textContent !== text) status.textContent = text;
    };
    if (c.loading && !c.items.length) {
      list.replaceChildren(node("div", "cmt__state", "正在读取评论…"));
      more.hidden = true;
      announce("正在读取评论…");
      return;
    }
    if (c.error && !c.items.length) {
      const state = node("div", "cmt__state is-bad");
      state.append(node("span", null, c.error));
      const retry = node("button", "btn btn--ghost btn--sm", "重试");
      retry.type = "button";
      retry.addEventListener("click", () => loadComments(m, "reset"));
      state.append(retry);
      list.replaceChildren(state);
      more.hidden = true;
      announce(c.error);
      return;
    }
    if (!c.items.length) {
      const empty = hasSession() ? "还没有评论，来说第一句吧。" : "还没有评论。";
      list.replaceChildren(node("div", "cmt__state", empty));
      more.hidden = true;
      announce(empty);
      return;
    }
    const frag = document.createDocumentFragment();
    for (const it of c.items) frag.append(commentItem(it, false));
    // 翻页失败单独一行：下面的按钮不会变红、上面那些已经读到的也不该整块消失，
    // 这一行是唯一说得出「这一页丢了、可以再试一次」的地方。
    if (c.moreError) {
      const tail = node("div", "cmt__state is-bad cmt__more-err");
      tail.append(node("span", null, c.moreError));
      const retry = node("button", "btn btn--ghost btn--sm", "重试这一页");
      retry.type = "button";
      retry.addEventListener("click", () => loadComments(m, "more"));
      tail.append(retry);
      frag.append(tail);
    }
    list.replaceChildren(frag);
    // 有翻页错误时那枚「加载更多」让位给上面那一行：两个按钮说的是同一件事。
    more.hidden = !c.nextCursor || Boolean(c.moreError);
    more.disabled = c.loading;
    more.textContent = c.loading ? "加载中…" : "加载更多";
    announce(c.moreError || `已加载 ${c.items.length} 条评论。`);
  };

  const submit = async () => {
    if (c.busy) return;
    const text = ta.value.trim();
    if (!text) return;
    if (codePointLength(text) > COMMENT_LIMITS.maxChars) {
      flash(`评论最多 ${COMMENT_LIMITS.maxChars} 字`);
      return;
    }
    const token = state.session && state.auth === "in" ? state.session.token : "";
    if (!token) {
      syncComposer();
      return;
    }
    c.busy = true;
    syncComposer();
    const res = await postComment(m.id, text, token);
    c.busy = false;
    if (!res.ok) {
      syncComposer();
      if (res.code === "auth") {
        sessionLost();
        syncComposer();
        flash("身份已失效，重新验证后可评论");
        return;
      }
      flash(res.message || "评论没发出去，稍后再试");
      return;
    }
    // 成功：插到顶上，并把这一枚的评论数 +1。面板里多了一条而卡片上还是旧数，
    // 下一次有人看见的就是同一个谎。
    // 带去重：请求超时但服务端其实已落库时，重试成功回来的可能是同一条（按 id 判），
    // 已经在了就不再插一遍、也不再多加一次总数。
    const existed = c.items.some((it) => it.id === res.comment.id);
    if (!existed) {
      c.items.unshift(res.comment);
      // 头部那个总数是服务端给的：这里多了一条，本地跟着 +1（缺失时保持 null，头部回落本页条数）。
      if (c.total !== null) c.total += 1;
      e.commentCount += 1;
    }
    c.loaded = true;
    c.error = "";
    c.moreError = "";
    ta.value = "";
    syncComposer();
    paintHead();
    paintList();
    paintEngage(m.id);
    flash("评论已发布");
  };

  ta.addEventListener("input", syncComposer);
  send.addEventListener("click", submit);
  // Ctrl/⌘ + Enter 发送：评论框里回车是换行，发送得另给一条不别扭的键。
  ta.addEventListener("keydown", (ev) => {
    if ((ev.metaKey || ev.ctrlKey) && ev.key === "Enter") {
      ev.preventDefault();
      submit();
    }
  });
  more.addEventListener("click", () => loadComments(m, "more"));

  panel.paint = () => {
    paintHead();
    syncComposer();
    paintList();
  };
  commentPainters.set(m.id, panel.paint);
  panel.paint();
  if (!c.loaded) loadComments(m, "reset");
  return panel;
}

/**
 * 读一页评论 / 续一页。
 *
 * mode = "reset" 时从头（不带游标）；"more" 时按缓存里的 next_cursor 追加，按 id 去重 ——
 * 翻页期间有人发了新评论，游标分页会把边界那条重复给我们一次，不去重就会看见两条一样的。
 */
async function loadComments(m, mode) {
  const c = commentCacheOf(m.id);
  if (c.loading) return;
  const cursor = mode === "more" ? c.nextCursor : null;
  if (mode === "more" && !cursor) return;
  c.loading = true;
  c.error = "";
  if (mode !== "more") c.moreError = "";
  // 画的是「现在挂在文档里的那一块」：请求在飞的时候列表可能已经重画过一轮了。
  paintCommentPanel(m.id);
  try {
    const res = await fetchComments(m.id, { limit: COMMENT_PAGE, cursor });
    if (!res.ok) {
      // 第一页失败整块换成错误行；翻页失败只在列表尾部加一行 —— 已经读到的那些不该跟着消失。
      if (mode === "more") c.moreError = res.message || "这一页没读出来，再试一次。";
      else c.error = res.message || "评论加载失败，稍后再试。";
      return;
    }
    if (mode !== "more") c.items = [];
    const seen = new Set(c.items.map((it) => it.id));
    for (const it of res.comments) {
      if (seen.has(it.id)) continue;
      seen.add(it.id);
      c.items.push(it);
    }
    c.nextCursor = res.nextCursor;
    c.total = res.total === undefined ? null : res.total;
    c.moreError = "";
    c.loaded = true;
  } finally {
    // 无论成败都收尾：loading 不复位，面板就永远停在「正在读取评论…」，「加载更多」也永远 disabled。
    c.loading = false;
    paintCommentPanel(m.id);
  }
}

/**
 * 一条评论。服务端的昵称、正文、时间**只用 textContent / 属性**写进去，一律不拼 HTML ——
 * 这段文本来自任何能发评论的人，把它当 HTML 用就是把这个站交给他们。头像同理：
 * 只认 http/https（normalizeComment 已经过过一道闸，这里再用 secureAvatarUrl 抬一次 https），
 * 加载失败就退回首字占位，不把破图标留在版面上。
 */
function commentItem(c, reply) {
  const art = reply ? node("article", "cmt__it cmt__it--rep") : node("article", "cmt__it");
  // 已删评论：服务端只回 { deleted: true, content: "" }，正文与作者都没了。画一行占位就够，
  // 既不对着空串撑一个盒子，也不给一条已经不存在的评论挂作者信息。
  if (c.deleted) {
    art.classList.add("cmt__it--del");
    const body = node("div", "cmt__body");
    body.append(node("p", "cmt__text cmt__text--del", "该评论已删除"));
    art.append(body);
    return art;
  }
  art.append(commentAvatar(c));

  const body = node("div", "cmt__body");
  const meta = node("div", "cmt__meta");
  meta.append(node("span", "cmt__nick", (c.nickname || "").trim() || "酷安用户"));
  // 楼中楼：后端给了回复对象就标出来（网页端只读展示；发回复仍在 App 内进行）。
  const replyTo = c.replyToNickname || c.replyToUid;
  if (replyTo) meta.append(node("span", "cmt__reply-to", `回复 @${replyTo}`));
  if (c.createdAt > 0) {
    const t = node("time", "cmt__time", fmtDate(c.createdAt));
    const iso = new Date(c.createdAt);
    if (Number.isFinite(iso.getTime())) t.dateTime = iso.toISOString();
    meta.append(t);
  }
  body.append(meta);

  const p = node("p", "cmt__text");
  // 酷安表情短码（[xxx]）渲染成内置表情图：仍走节点拼装（appendEmojiText 只追加文本节点与 <img>），
  // 不解析任何 HTML 字符串，保持「不可信文本一律不进标记」这条底线。
  appendEmojiText(p, c.content);
  body.append(p);

  if (Array.isArray(c.replies) && c.replies.length) {
    const reps = node("div", "cmt__reps");
    for (const r of c.replies) reps.append(commentItem(r, true));
    body.append(reps);
  }
  art.append(body);
  return art;
}

function commentAvatar(c) {
  const src = secureAvatarUrl(c.avatar || "");
  if (!src || !avatarOnWhitelist(src)) return avatarFallback(c.nickname);
  const img = node("img", "cmt__av");
  img.src = src;
  // 昵称就在旁边，头像不再重复播报一次；referrerpolicy 不给图片站点留来源。
  img.alt = "";
  img.loading = "lazy";
  img.decoding = "async";
  img.referrerPolicy = "no-referrer";
  img.addEventListener("error", () => img.replaceWith(avatarFallback(c.nickname)), { once: true });
  return img;
}

/**
 * 评论头像的域名白名单：与身份页那一条同源（SECURE_AVATAR_HOSTS）。
 *
 * 这枚地址来自任何能发评论的人。不在名单里就退回首字占位 —— 否则等于替发评论的人
 * 向他的域名发一次请求，把每个访客的 IP 都送过去。
 */
function avatarOnWhitelist(src) {
  try {
    const u = new URL(src);
    if (u.protocol !== "https:") return false;
    const host = u.hostname.toLowerCase();
    return SECURE_AVATAR_HOSTS.some((h) => host === h || host.endsWith("." + h));
  } catch {
    return false;
  }
}

/** 头像缺席时的占位：昵称首字。它也是「头像地址不合法」的终点，所以样式与 <img> 同一枚。 */
function avatarFallback(nickname) {
  const ch = String(nickname || "").trim().slice(0, 1).toUpperCase() || "?";
  return node("span", "cmt__av cmt__av--ph", ch);
}

/** 索引缓存：模块商店一天也改不了几次，同一份 JSON 不必每次进站都重下一遍。
    缓存只负责「先画出来」，随后仍会静默刷新；10 分钟内不再重复请求。 */
const INDEX_CACHE_KEY = "sukisu-index";
const INDEX_CACHE_TTL = 10 * 60 * 1000;
/** 同一时刻只允许一趟请求：先前 renderIndex 与路由切换会各调一次 loadIndex，
    两次并发把同一份 index.json 下两遍（线上实测 2 次）。 */
let indexLoad = null;

function readIndexCache() {
  try {
    const raw = JSON.parse(localStorage.getItem(INDEX_CACHE_KEY) || "null");
    if (!raw || !raw.data || !Array.isArray(raw.data.modules)) return null;
    return { data: raw.data, at: Number(raw.at) || 0 };
  } catch (e) {
    return null;
  }
}

function writeIndexCache(data) {
  try {
    localStorage.setItem(INDEX_CACHE_KEY, JSON.stringify({ at: Date.now(), data }));
  } catch (e) {
    /* 本地存储满了或被禁用：缓存只是加速，失败不影响功能。 */
  }
}

/**
 * 启动时按配置地址预取索引。地址只认 CONFIG.INDEX_URL 这一处来源（不再在 HTML 里抄第二份）；
 * 本地 10 分钟内有缓存就不预取，判据与 loadIndex 读缓存同一套 TTL。
 */
function preloadIndex() {
  if (!IS_INDEX_CONFIGURED) return;
  // 只有真的要读索引的几屏才预取：上传页、公示、说明、记录页都不需要 index.json，
  // 在那些入口插 preload 等于让每个访客白花一次 Worker 额度。
  const { name, tab } = parseHash();
  const needsIndex =
    name === "index" || name === "module" || name === "edit" || (name === "moderation" && tab === "report");
  if (!needsIndex) return;
  try {
    const raw = JSON.parse(localStorage.getItem(INDEX_CACHE_KEY) || "null");
    if (raw && Date.now() - (Number(raw.at) || 0) < INDEX_CACHE_TTL) return;
  } catch (e) {
    /* 读不到缓存照常预取。 */
  }
  const href = safeUrl(CONFIG.INDEX_URL);
  if (!href) return;
  const link = document.createElement("link");
  link.rel = "preload";
  link.as = "fetch";
  link.crossOrigin = "anonymous";
  link.href = href;
  document.head.appendChild(link);
}

async function loadIndex() {
  if (indexLoad) return indexLoad;
  const cached = state.index ? null : readIndexCache();
  if (cached) {
    state.index = cached.data;
    reapplyEditOverlays();
    renderIndex();
    if (Date.now() - cached.at < INDEX_CACHE_TTL) return;
  }
  indexLoad = (async () => {
  const shell = $("#index-state");
  shell.hidden = true;
  if (!state.index) $("#index-readout").textContent = "正在读模块商店…";
  $("#index-readout").classList.remove("bad");
  state.indexError = null;
  try {
    state.index = await fetchIndex();
    writeIndexCache(state.index);
    reapplyEditOverlays();
  } catch (err) {
    state.indexError =
      err instanceof BackendError ? err.message : "无法读取模块商店，可能是网络问题。";
  }
  // 索引晚到也算数：当前那张卡若已经填了 ID，空着的来源 / 源码仓库 / 作者主页这时补上，
  // 「留空将沿用」那两句提示也才有依据（它们读的就是 state.index）。
  const active = activeCard();
  if (active) {
    inheritOrigin(active);
    paintRepoHint(active);
    paintAuthorHint(active);
  }
  renderIndex();
  // 索引是签名的来源之一：它晚到一步，04 那一屏上「算不出签名」那句就得当场改口。
  if (currentModTab() === "report") refreshReportForm();
  })();
  try {
    await indexLoad;
  } finally {
    indexLoad = null;
  }
}

/* ------------------------------------------- 举报那一半（报已上架的模块）
   这条路的硬门槛只有一句：实名 + 在包里逐字定位到。判据全在服务端（worker 的 handleReport），
   页面只做两件谁都不肯替它做的事：把「实名」那一串签名算出来给人抄进签名，以及把两种相反的
   失败分开说 —— 「你引用的那段不在包里」（要他改材料）与「这个包我们读不出来」（要我们补能力）。
   一次成功的举报会烧掉签名里那一串签名（用过即废），所以签名的三个来源任何一动都必须重算。 */

const report = {
  nonce: "",
  evidence: [""],
  busy: false,
  result: null,
  /** 服务端那一次的原文（过码表之后）。它活到下一次提交为止 —— 否则重画一次就把人刚看到的那句擦了。 */
  error: "",
};

/** 被举报的那一枚：签名绑 (id, 索引里那一版的 sha256)，这一格算不出来就没有可提交的签名。 */
function reportTarget() {
  const id = $("#rp-id").value.trim();
  if (!id) return { ok: false, why: "尚未填写模块 ID：签名绑定该 ID 与安装包校验值。" };
  if (!state.index) {
    return { ok: false, why: "模块商店尚未读取完成。签名所需的校验值仅来自模块商店，无法读取时无法计算签名。" };
  }
  const m = state.index.modules.find((x) => x.id === id);
  if (!m) {
    return {
      ok: false,
      why: `模块商店中没有 id=${id} 的模块。举报仅适用于已收录模块，请从模块商店页面复制该行，不要手动输入。`,
    };
  }
  const rawVc = $("#rp-vc").value.trim();
  let version = null;
  if (rawVc) {
    version = m.versions.find((v) => Number(v.versionCode) === Number(rawVc)) || null;
    if (!version) {
      const known = m.versions.map((v) => v.versionCode).sort((a, b) => a - b).join(", ");
      return { ok: false, why: `该版本不在模块商店中；该模块现有 versionCode=${known}。请填写其中一个，或留空以最新版本为准。` };
    }
  } else {
    version = m.latest || m.versions[0] || null;
  }
  if (!version) return { ok: false, why: "模块商店中该模块没有任何版本记录，需要本站处理。" };
  if (!SHA256_HEX_RE.test(String(version.sha256 || ""))) {
    return { ok: false, why: "模块商店中该版本缺少完整校验值，无法计算签名。需要本站处理，你无需修改任何内容。" };
  }
  return { ok: true, module: m, version, id, sha: String(version.sha256).toLowerCase(), assumed: !rawVc };
}

function reportEvidenceLimits() {
  // 数字只在服务端自报时才有：没自报就什么都不说，绝不在这儿抄一份默认值当第二本账。
  const r = state.limits && state.limits.report;
  return r && r.maxEvidenceItems ? r : null;
}

function paintEvidence() {
  const box = $("#rp-ev-list");
  const lim = reportEvidenceLimits();
  box.textContent = "";
  report.evidence.forEach((quote, i) => {
    const row = node("div", "field");
    const ta = node("textarea", "mono");
    ta.rows = 2;
    ta.id = `rp-ev-${i}`;
    ta.value = quote;
    ta.placeholder = i === 0 ? "从安装包中逐字复制的一行，例如 curl … | sh" : "再添加一条（同样需逐字复制）";
    ta.addEventListener("input", () => {
      report.evidence[i] = ta.value;
      refreshReportForm();
    });
    row.append(ta);
    if (report.evidence.length > 1) {
      const rm = node("button", "btn btn--ghost btn--sm", "移除此条");
      rm.type = "button";
      rm.addEventListener("click", () => {
        report.evidence.splice(i, 1);
        paintEvidence();
        refreshReportForm();
      });
      row.append(rm);
    }
    box.append(row);
  });
  const count = $("#rp-ev-count");
  count.textContent = lim
    ? `${report.evidence.length} / ${lim.maxEvidenceItems} 条 · 每条至少 ${lim.minQuoteBytes} 字节`
    : `${report.evidence.length} 条`;
  const add = $("#rp-ev-add");
  add.disabled = Boolean(lim && report.evidence.length >= lim.maxEvidenceItems);
}

function refreshReportForm() {
  const target = reportTarget();
  const uid = $("#rp-uid").value.trim();
  const nick = $("#rp-nick").value.trim();
  const reason = $("#rp-reason").value.trim();
  const quotes = report.evidence.map((q) => q.replace(/\r/g, "")).filter((q) => q.trim());
  const lim = reportEvidenceLimits();
  const shortQuote = lim ? quotes.some((q) => new TextEncoder().encode(q).length < lim.minQuoteBytes) : false;
  // 单条引用字数上限（后端按码点 [...quote].length 判）：超了同样在本地标出来并禁用提交，
  // 不让用户写完一整段才在提交那一秒被后端打回。
  const longQuote = lim && lim.maxQuoteChars ? quotes.some((q) => codePointLength(q) > lim.maxQuoteChars) : false;
  const longReason = lim && lim.maxReasonChars ? [...reason].length > lim.maxReasonChars : false;
  const ok =
    target.ok &&
    isCoolapkUid(uid) &&
    Boolean(nick) &&
    Boolean(reason) &&
    quotes.length > 0 &&
    !shortQuote &&
    !longQuote &&
    !longReason &&
    !report.busy;
  $("#rp-submit").disabled = !ok;
  $("#rp-vc-help").textContent = target.ok
    ? `以此版本判定：versionCode=${target.version.versionCode}${target.assumed ? "（模块商店中的最新版本，留空时的默认值）" : ""} · 校验值 ${target.sha.slice(0, 12)}…`
    : "通常安装的是最新版本，因此留空即以最新版本为准；如需指向旧版本，请填写其 versionCode。";
  paintProof(target);
  const err = $("#rp-error");
  // 三种话只能显示一种，且都不许被无条件 hidden 掉：
  //   ① 本地能判的形状问题（引用太短）② 签名来源不齐（索引给不出那一枚）③ 服务端那一次的原文。
  // ②只在用户已经打了 id 之后才说 —— 空表单上追着人喊「索引里没有 id=」是噪音，不是提示。
  const local = shortQuote
    ? `有一条引用短于 ${lim.minQuoteBytes} 字节：过短的字符串在任何安装包中都能匹配，该限制将失去意义。请复制完整的一行。`
    : longQuote
      ? `有一条引用超过单条上限（${lim.maxQuoteChars} 字）：请只复制最关键的完整一行，或把它拆成两条引用。`
      : !target.ok && $("#rp-id").value.trim()
        ? target.why
        : "";
  const shown = local || report.error;
  err.hidden = !shown;
  err.textContent = shown;
  return ok;
}

/** 签名那一串：派生值，每次渲染现算 —— id / 那一版 / 换过的 nonce 任一动，串就换。 */
function paintProof(target) {
  const list = $("#rp-proof-list");
  list.textContent = "";
  const help = $("#rp-proof-help");
  if (!target.ok) {
    help.textContent = "无法生成签名：上方提示已说明缺少的内容。";
    return;
  }
  const row = node("div", "proof");
  const code = node("code", "mono proof__txt", "正在计算签名…");
  row.append(code);
  list.append(row);
  const expected = `${target.id}|${target.sha}|${report.nonce}`;
  buildProofString(target.id, target.sha, report.nonce).then(
    (text) => {
      // 异步回来时来源可能已经动了（改 id / 换版 / 换 nonce）—— 只认还在绑那一套的那份结果。
      const now = reportTarget();
      if (!now.ok || `${now.id}|${now.sha}|${report.nonce}` !== expected) return;
      code.textContent = text;
      const copy = node("button", "btn btn--ghost btn--sm proof__copy", "复制");
      copy.type = "button";
      copy.addEventListener("click", async () => {
        try {
          await navigator.clipboard.writeText(text);
          copy.textContent = "已复制";
        } catch {
          copy.textContent = "无法自动复制，请手动选择";
        }
        setTimeout(() => (copy.textContent = "复制"), 1500);
      });
      row.append(copy);
      help.textContent = `此签名绑定 id=${target.id}、versionCode=${target.version.versionCode} 的安装包校验值（${target.sha.slice(0, 16)}…）。`;
    },
    () => {
      code.textContent = "无法计算签名（当前浏览器不支持）";
    }
  );
}

function paintReportResult() {
  const box = $("#rp-result");
  const r = report.result;
  box.hidden = !r;
  box.textContent = "";
  // 结果区是动态插出来的：挂上 status 让读屏在结果出现时当场播报（无需用户四处找）。
  box.setAttribute("role", "status");
  if (!r) return;
  const hd = node("h3", null, r.established ? "举报成立，已记录待处理" : "举报不成立");
  box.append(hd);
  const kv = node("ul", "mono");
  const add = (k, v) => {
    const li = node("li");
    li.append(node("span", "mod__id", k), " ", v);
    kv.append(li);
  };
  add("判定", String(r.verdict || "（服务端未提供）"));
  add("责任方", r.owner === "us" ? "本站（需要本站处理，你无需修改任何内容）" : r.owner === "you" ? "你（请按下方提示修改举报材料）" : String(r.owner || "（未提供）"));
  const pa = String(r.publicAction || ""); add("公开处置", pa ? pa + (pa === "none" ? "（模块商店未做任何改动）" : "") : "（未提供）");
  if (r.reportId) add("记录号", r.reportId);
  box.append(kv);
  box.append(node("p", "field__help", String(r.nextStep || "服务端未提供下一步说明。此项应由服务端返回，缺失需要本站处理。")));
  // 受理了但留在举报这一半（自动跳过去会让人以为「怎么没有我这条」），
  // 所以给一个自己决定的出口：点它才切到公示那一半看队列读数。
  if (r.established) {
    const jump = node("button", "btn btn--ghost btn--sm", "查看处置公示");
    jump.type = "button";
    jump.addEventListener("click", () => switchModerationTab("ledger"));
    const row = node("div", "act-row");
    row.append(jump);
    box.append(row);
  }
}

async function submitReport() {
  if (report.busy) return;
  const target = reportTarget();
  if (!target.ok) return;
  const quotes = report.evidence.map((q) => q.replace(/\r/g, "")).filter((q) => q.trim());
  // 预校验单条引用字数上限（后端 reportLimits.maxQuoteChars）：超了就在本地拦下并说明，
  // 别等请求绕一圈回来才退。说明写进 report.error，由 refreshReportForm 统一显示
  // （不直接改 #rp-error 节点：那会绕过重画路径，下一条提示会被提前擦掉）。
  const lim = reportEvidenceLimits();
  if (lim && lim.maxQuoteChars && quotes.some((q) => codePointLength(q) > lim.maxQuoteChars)) {
    report.error = `有一条引用超过单条上限（${lim.maxQuoteChars} 字），请只复制最关键的完整一行。`;
    refreshReportForm();
    return;
  }
  report.busy = true;
  report.error = "";
  $("#rp-submit").disabled = true;
  $("#rp-readout").textContent = "正在提交：服务端需读取模块商店、获取归档，并在你提交的签名中核对。";
  try {
    const json = await reportModule({
      id: target.id,
      versionCode: target.version.versionCode,
      reason: $("#rp-reason").value.trim(),
      evidence: quotes,
      coolapkUid: $("#rp-uid").value.trim(),
      uploader: $("#rp-nick").value.trim(),
      nonce: report.nonce,
    });
    report.result = json;
    // 受理之后就换一串：签名用过即废，同一串再发一次只会撞「已用过」那一句。
    report.nonce = makeNonce();
    paintReportResult();
    $("#rp-readout").textContent = json.established
      ? "举报成立，已记录。模块商店当前尚未变更：下架由自动流程批量提交，无人工审批环节。" +
        "排队进度可在「处置公示」页面顶部的队列读数中查看；若未显示数字，表示读数尚未更新，并非未受理。"
      : "举报不成立，但仍会留下处理记录；下方为服务端返回的下一步说明。";
  } catch (err) {
    report.result = null;
    paintReportResult();
    report.error = err instanceof BackendError ? err.message : "提交失败，请稍后重试；持续出现请把这一屏发给站点。";
    // 失败那一支必须说清这串还在：用户此刻看着屏幕上的签名，会以为「又白改了」而去找新的口令。
    // 受理之后才轮换（见上面成功支），所以这里一个 nonce 都不生成。
    $("#rp-readout").textContent =
      "本次举报未被受理，请按下方提示修改后重试；这一次没有成立，它没消耗你的签名，签名串仍然有效。";
  } finally {
    report.busy = false;
    refreshReportForm();
  }
}

function renderReport() {
  if (!report.nonce) report.nonce = makeNonce();
  paintEvidence();
  paintReportResult();
  refreshReportForm();
}

function bindReport() {
  ["#rp-id", "#rp-vc", "#rp-reason", "#rp-uid", "#rp-nick"].forEach((sel) => {
    const el = $(sel);
    const on = () => refreshReportForm();
    el.addEventListener("input", on);
    el.addEventListener("change", on);
  });
  $("#rp-ev-add").addEventListener("click", () => {
    const lim = reportEvidenceLimits();
    if (lim && report.evidence.length >= lim.maxEvidenceItems) return;
    report.evidence.push("");
    paintEvidence();
    refreshReportForm();
  });
  $("#rp-nonce-renew").addEventListener("click", () => {
    report.nonce = makeNonce();
    refreshReportForm();
    $("#rp-proof-help").textContent = "签名已更换：请将上方新签名填入酷安并保存，原签名已作废。";
  });
  $("#rp-submit").addEventListener("click", () => {
    submitReport();
  });
}

function bindSearch() {
  const input = $("#q");
  const apply = debounce(() => {
    state.query = input.value;
    // 搜索词也是地址栏状态的一部分（与筛选/排序同一套参数），原地替换不写后退历史。
    if (parseHash().name === "index") syncIndexHash();
    if (parseHash().name === "index") renderIndex();
  }, 140);
  input.addEventListener("input", apply);
}

function bindMirror() {
  const box = $("#ck-mirror");
  if (!box) return; // 页面里没有这一格（旧缓存或裁剪版）就当开关不存在
  state.mirror = readMirrorEnabled();
  const cachedMirror = readMirrorPrefixCacheEntry();
  state.mirrorPrefix = cachedMirror ? cachedMirror.prefix : "";
  state.mirrorPrefixAt = cachedMirror ? cachedMirror.at : 0;
  box.checked = state.mirror;
  box.dataset.mirrorToggle = "1";
  // 镜像测速改为懒触发：等真正渲染下载链接时由 mirrorPrefix() 调 refreshMirrorPrefix()，
  // 避免打开上传页 / 说明页就先并发探测 6 个代理。
  box.addEventListener("change", () => setMirrorEnabled(box.checked));
}

function bindIncSearch() {
  const input = $("#q-inc");
  const apply = debounce(() => {
    state.incQuery = input.value;
    if (currentModTab() === "ledger") renderIncidents();
  }, 140);
  input.addEventListener("input", apply);
}

/* ----------------------------------------------------- 处置公示那一半 */

// kind / reason / 选择器三张表在 api.js（仓库侧那份的键由 selftest 对），
// 这里只留一条注释说明它们为什么不在这里：公示页和读取层要同一套词。

/** 一条处置命中的主体，拿来当行标题。 */
function incTitle(item) {
  const sel = Object.fromEntries(item.selectors);
  if (sel.id) return sel.id;
  if (sel.coolapkUid) return `酷安 UID ${sel.coolapkUid}`;
  if (sel.sha256) return `${sel.sha256.slice(0, 16)}…`;
  return "（该条未记录命中条件）";
}

function incSelText(item) {
  if (!item.selectors.length) return "未记录命中条件";
  return item.selectors.map(([k, v]) => `${SELECTOR_LABELS[k] || k}=${v}`).join(" · ");
}

function incRow(item, q) {
  const li = node("li", "mod");
  const hd = node("div", "mod__hd");
  hd.append(node("span", "mod__nm", KIND_LABELS[item.kind] || "其他处置"));
  if (!KIND_LABELS[item.kind]) hd.append(node("span", "chip chip--warn", "未知处置类型"));
  const idEl = node("span", "mod__id");
  highlight(idEl, incTitle(item), q);
  hd.append(idEl);
  li.append(hd);

  const ds = node("p", "mod__ds");
  highlight(ds, incSelText(item), q);
  li.append(ds);
  if (item.note) {
    const noteEl = node("p", "mod__ds");
    highlight(noteEl, item.note, q);
    li.append(noteEl);
  }

  // 多带一个 mod__ft--inc：手机档要靠它把这个页脚折成「时间 + 举报并排、证据独占一行」
  // （见 panel.css 末尾那一节）。已收录那一屏的页脚结构不同，用不上，所以是加类而不是改 .mod__ft。
  const ft = node("div", "mod__ft mod__ft--inc");
  ft.append(node("span", null, item.atMs === null ? `时间：${item.at || "未记录"}` : `时间：${fmtDate(item.atMs)}`));
  // 标签与值分开两个节点：highlight 是清空容器再写的，标签和值在同一个节点里会被它抹掉。
  const href = byLink(item.by);
  if (href) {
    const wrap = node("span", "inc__by");
    wrap.append(node("span", "inc__k", "证据："));
    const a = node("a", "inc__proof", href);
    a.href = href;
    a.target = "_blank";
    a.rel = "noopener noreferrer";
    wrap.append(a);
    ft.append(wrap);
  } else {
    ft.append(incLabeled("证据：", item.by || "未记录", q, "inc__by"));
  }
  if (item.verify) ft.append(incLabeled("复核：", item.verify, q, "inc__by"));
  // 这一条是按模块 ID 命中的，就给一个直达举报的入口：id 带过去，versionCode 留空 ——
  // 举报管的默认是「索引里最新那一枚」，正好是这一条要判的那一枚。
  const hitId = (item.selectors || []).find(([k]) => k === "id");
  if (hitId && hitId[1]) {
    const rep = node("a", "mod__rep", "举报");
    rep.href = `#/moderation?tab=report&id=${encodeURIComponent(hitId[1])}`;
    ft.append(rep);
  }
  li.append(ft);
  return li;
}

function incLabeled(label, value, q, cls) {
  const wrap = node("span", cls);
  wrap.append(node("span", "inc__k", label));
  const val = node("span");
  highlight(val, value, q);
  wrap.append(val);
  return wrap;
}

function renderIncAppeal() {
  const host = $("#inc-appeal-where");
  // 和图例一样只填一次：这一段是静态文案，只有地址来自 config。
  if (!host || host.childElementCount) return;
  const u = safeUrl((CONFIG.ISSUES_URL || "").trim());
  host.append(node("span", "inc__k", "申诉渠道："));
  if (!u) {
    // 不假装有一条走不通的路。每条记录自己的「证据」链接仍然点得开，所以不配也不瞎。
    host.append(
      node(
        "span",
        "inc-appeal__unset",
        "本站尚未配置申诉地址。请点击上方记录的「证据」链接，前往对应讨论。"
      )
    );
    return;
  }
  const a = node("a", "inc-appeal__link", u);
  a.href = u;
  a.target = "_blank";
  a.rel = "noopener noreferrer";
  host.append(a);
}

function renderIncLegend() {
  const host = $("#inc-legend");
  if (!host || host.childElementCount) return;
  const rows = [
    ["下架 / 拒收", "下架仅作用于特定内容（按模块 ID、模块 ID 与版本代号，或安装包校验值命中）；拒收会阻止该用户后续上传的任何安装包。"],
    ["命中条件", "同一记录中的多个条件为「且」关系。例如同时填写模块 ID 与 versionCode 时，仅命中该版本。"],
    ["证据（由）", "标明该处置由哪一次自动检查确定。新记录显示自动标记，可直接复核；换代前的旧记录以评论链接展示，点击即可查看。"],
    ["复核（verify）", "存在此项时，任何人均可自行执行以确认该处置成立，无需仅凭页面表述采信。"],
    ["时间", "带时区的具体时刻，而非大致日期。"],
  ];
  for (const [k, v] of rows) {
    const li = node("li");
    li.append(node("span", "nm", k));
    li.append(node("span", "val", v));
    host.append(li);
  }
}

/* =====================================================================
 * 公示页 · 人卡层（spec §6.1 骨架 A「以人为主」/ §6.2 三层证据卡 / §5.4 高仿主页头卡）
 *
 * 第一屏是按人聚的卡墙，按条流水降为第二层 —— 但**一条都不会丢**：聚合成卡的条件是
 * 公示条目带 `subject`，历史条目（v1）没有这个键，它们只出现在按条那一层，
 * 而卡墙末尾那句话会替这一层交代清楚有多少条没聚进卡（§10「不空白不报错」）。
 * ===================================================================== */

/** 把酷安那些时间字段归一到毫秒：实测里秒与毫秒都出现过，差一档就是 1970 年。 */
function msOf(v) {
  const n = Number(v);
  if (!Number.isFinite(n) || n <= 0) return null;
  return n >= 1e12 ? n : n * 1000;
}

function agoText(ms, baseMs) {
  if (ms === null) return "";
  // 人卡里的相对时间要跟快照对齐：拿「现在」去减一份旧快照的时间，会把「快照时刚活跃」
  // 写成「26 天前活跃」。基准可传，默认仍是当前时钟。
  const diff = (baseMs || Date.now()) - ms;
  if (diff < 0) return "刚刚";
  const m = Math.floor(diff / 60000);
  if (m < 1) return "刚刚";
  if (m < 60) return `${m} 分钟前`;
  const h = Math.floor(m / 60);
  if (h < 24) return `${h} 小时前`;
  const d = Math.floor(h / 24);
  if (d < 365) return `${d} 天前`;
  return `${Math.floor(d / 365)} 年前`;
}

function daysSince(ms, baseMs) {
  if (ms === null) return null;
  const d = Math.floor(((baseMs || Date.now()) - ms) / 86400000) + 1;
  return d > 0 ? d : null;
}

/**
 * 按 `subject.coolapkUid` 聚合。键在**前端**造，不新增存储：被处置者集合本来就只有几条。
 * 没带 subject 的条目直接不进这里 —— 它们由按条那一层负责，页面末尾那句计数替它们说话。
 */
function groupPeople(items) {
  const by = new Map();
  let unkeyed = 0;
  for (const it of items) {
    const uid = it.subject && String(it.subject.coolapkUid || "").trim();
    if (!uid) {
      unkeyed += 1;
      continue;
    }
    if (!by.has(uid)) by.set(uid, { uid, username: String(it.subject.username || ""), items: [], lastAtMs: null });
    const p = by.get(uid);
    p.items.push(it);
    if (it.atMs !== null && (p.lastAtMs === null || it.atMs > p.lastAtMs)) p.lastAtMs = it.atMs;
    if (!p.username && it.subject.username) p.username = String(it.subject.username);
  }
  return { people: [...by.values()].sort((a, b) => (b.lastAtMs ?? 0) - (a.lastAtMs ?? 0)), unkeyed };
}

/* 人卡上的头像：真头像只存在于证据文件的身份快照里（identity.userBigAvatar）。
   拿到之前先画首字占位，拿到之后原地换掉；取不到也换回同一个占位，不留裂图。
   缓存里连「拉过但没有」一起记，所以重绘与搜索都不会重复请求同一份证据。 */
function avatarImg(url, initial) {
  const img = document.createElement("img");
  img.className = "pc__av pc__av--pic";
  img.src = url;
  img.alt = "";
  img.loading = "lazy";
  img.referrerPolicy = "no-referrer";
  img.addEventListener("error", () => {
    const ph = node("span", "pc__av", initial || "?");
    ph.dataset.initial = initial || "?";
    img.replaceWith(ph);
  });
  return img;
}

function avatarNode(person) {
  const initial = person.username ? Array.from(person.username)[0] : "?";
  const cached = state.incAvatar[person.uid];
  if (cached) return avatarImg(cached, initial);
  const sp = node("span", "pc__av", initial);
  sp.dataset.initial = initial;
  return sp;
}

async function hydrateAvatars(people) {
  let changed = false;
  for (const p of people) {
    if (p.uid in state.incIdentity) continue;
    const withFile = p.items.find((i) => (i.evidence || []).some((r) => r && r.file));
    if (!withFile) {
      state.incIdentity[p.uid] = null;
      changed = true;
      continue;
    }
    const ref = (withFile.evidence || []).find((r) => r && r.file);
    state.incAvatar[p.uid] = "";
    const res = await fetchEvidence(ref.file);
    const idn = res.ok && res.data && res.data.pending && res.data.pending.record ? res.data.pending.record.identity : null;
    state.incIdentity[p.uid] = idn || null;
    state.incAvatar[p.uid] = idn && idn.userBigAvatar ? secureAvatarUrl(String(idn.userBigAvatar)) : "";
    changed = true;
  }
  return changed;
}

function personCard(person, q) {
  const card = node("article", "pc");
  card.dataset.uid = person.uid;
  // 这张卡就是酷安主页卡：封面方图铺满，头像、昵称、等级、数据、签名、快照时刻与个人主页链接全在卡上。
  // 身份快照还没拉到时先画空壳（“…”），hydrateAvatars 回来后整墙重画一次。
  const known = person.uid in state.incIdentity;
  const idn = known ? state.incIdentity[person.uid] : null;

  const coverUrl = idn && idn.cover ? secureAvatarUrl(String(idn.cover)) : "";
  if (coverUrl) {
    const bg = document.createElement("img");
    bg.className = "pc__bg";
    bg.src = coverUrl;
    bg.alt = "";
    bg.referrerPolicy = "no-referrer";
    bg.loading = "lazy";
    bg.addEventListener("error", () => bg.remove());
    card.append(bg);
  }

  const body = node("div", "pc__body");
  const idrow = node("div", "pc__idrow");
  idrow.append(avatarNode(person));
  const names = node("div", "pc__names");
  const nm = node("div", "pc__nm");
  highlight(nm, (idn && (idn.displayUsername || idn.username)) || person.username || `UID ${person.uid}`, q);
  if (idn && idn.level !== undefined && idn.level !== null) nm.append(node("span", "pc__lv", `Lv.${idn.level}`));
  names.append(nm);
  const uidLine = node("div", "pc__uid");
  highlight(uidLine, `coolapk.com/u/${person.uid}`, q);
  names.append(uidLine);
  idrow.append(names);
  idrow.append(node("span", "pc__badge", person.items.some((i) => i.kind === "deny") ? "已拒收" : "已处置"));
  body.append(idrow);

  const stats = node("div", "ck__stats");
  for (const [label, key] of [["获赞", "be_like_num"], ["关注", "follow"], ["粉丝", "fans"]]) {
    const s = node("span", "ck__stat");
    const v = idn && idn[key] !== undefined && idn[key] !== null ? String(idn[key]) : known ? "未记录" : "…";
    s.append(node("b", null, v));
    s.append(node("i", null, label));
    stats.append(s);
  }
  body.append(stats);

  const loginMs = idn ? msOf(idn.logintime) : null;
  const regMs = idn ? msOf(idn.regdate) : null;
  const capMs = idn ? msOf(idn.capturedAt) : null;
  const pills = node("div", "ck__pills");
  pills.append(node("span", "ck__pill", !known ? "…" : loginMs === null ? "活跃时间未记录" : `快照时 ${agoText(loginMs, capMs)}活跃`));
  const days = daysSince(regMs, capMs);
  pills.append(node("span", "ck__pill", !known ? "…" : days === null ? "注册天数无法计算（未留存注册时间）" : `快照时酷安第 ${days} 天`));
  if (idn && idn.verify_title) pills.append(node("span", "ck__pill ck__pill--v", String(idn.verify_title)));
  body.append(pills);

  const bio = node("div", "ck__bio");
  bio.append(node("span", "ck__bio-k", "个性签名"));
  bio.append(node("span", "ck__bio-v", !known ? "…" : idn && idn.bio ? String(idn.bio) : "未留存个性签名（该处置早于身份快照存档）"));
  body.append(bio);

  const foot = node("div", "ck__foot");
  foot.append(node("span", null, !known ? "注册日期…" : regMs === null ? "注册日期未记录" : `注册 ${fmtDate(regMs)}`));
  foot.append(node("span", null, !known ? "快照…" : idn && idn.capturedAt ? `快照抓取于 ${fmtDate(msOf(idn.capturedAt))}` : "未记录快照抓取时间"));
  const a = node("a", "ck__replay", "酷安个人主页");
  a.title = "在酷安打开 coolapk.com/u/" + person.uid;
  a.href = `https://www.coolapk.com/u/${encodeURIComponent(person.uid)}`;
  a.target = "_blank";
  a.rel = "noopener noreferrer";
  foot.append(a);
  body.append(foot);
  card.append(body);

  const dock = node("div", "pc__dock");
  const meta = node("div", "pc__meta");
  meta.append(node("span", "pc__n", `${person.items.length} 条处置`));
  meta.append(node("span", null, person.lastAtMs === null ? "最近处置时间未记录" : `最近 ${fmtDate(person.lastAtMs)}`));
  const kinds = [...new Set(person.items.map((i) => i.kind || ""))].filter(Boolean);
  for (const k of kinds) meta.append(node("span", "pc__kind", KIND_LABELS[k] || k));
  dock.append(meta);
  const btn = node("button", "btn btn--ghost btn--sm pc__open", state.incOpenUid === person.uid ? "收起" : "展开处置");
  btn.type = "button";
  btn.addEventListener("click", () => togglePerson(person, q));
  dock.append(btn);
  const reasons = [...new Set(person.items.map((i) => REASON_LABELS[i.reason] || i.reason || "未记录理由分类"))];
  const rs = node("div", "pc__reasons");
  for (const r of reasons) rs.append(node("span", "pc__reason", r));
  dock.append(rs);
  card.append(dock);
  return card;
}

function togglePerson(person, q) {
  state.incOpenUid = state.incOpenUid === person.uid ? "" : person.uid;
  renderIncidents();
  // 动态插入的详情区不会自己获得焦点：展开时把焦点送进详情块（tabindex=-1），
  // 读屏才会当场读出「已展开某人的处置」，键盘用户也能顺着往下看。
  const detail = $("#inc-detail");
  if (state.incOpenUid && detail && !detail.hidden) {
    if (!detail.hasAttribute("tabindex")) detail.setAttribute("tabindex", "-1");
    detail.focus({ preventScroll: false });
  }
}

/** 高仿主页头卡：字段全列，缺的**明说没有**，不填 0、不填「—」冒充采到过（§10）。 */
function coolapkHeadCard(subject, identity) {
  const wrap = node("div", "ck");
  const cover = node("div", "ck__cover");
  const row = node("div", "ck__row");
  const idn = identity && typeof identity === "object" ? identity : null;
  // 酷安主页那张封面图：快照里本来就有（identity.cover），之前只用了渐变底。
  // 用 <img> 而不是 CSS background —— 图床对带 Referer 的请求发 WAF 页，只有图片标签能压 referrer。
  const coverUrl = idn && idn.cover ? secureAvatarUrl(String(idn.cover)) : "";
  if (coverUrl) {
    const bg = document.createElement("img");
    bg.className = "ck__bg";
    bg.src = coverUrl;
    bg.alt = "";
    bg.referrerPolicy = "no-referrer";
    bg.loading = "lazy";
    bg.addEventListener("error", () => bg.remove());
    cover.append(bg);
  }
  const avatar = idn && idn.userBigAvatar ? String(idn.userBigAvatar) : "";
  const av = avatar && safeUrl(avatar)
    ? (() => {
        const img = document.createElement("img");
        img.className = "ck__av";
        img.src = safeUrl(avatar);
        img.alt = "";
        img.referrerPolicy = "no-referrer";
        img.loading = "lazy";
        // 头像是一个**外部 CDN 的 URL**，取不到是常态（防盗链、图床改动、离线看）。
        // 裂开的图标比没有图标更坏：它看起来像「我们采到了但坏了」。
        img.addEventListener("error", () => {
          const ph = node("span", "ck__av ck__av--none", "?");
          img.replaceWith(ph);
        });
        return img;
      })()
    : node("span", "ck__av ck__av--none", idn ? "?" : "");
  row.append(av);
  const col = node("div", "ck__col");
  const nmRow = node("div", "ck__nmrow");
  nmRow.append(node("span", "ck__nm", String((idn && (idn.displayUsername || idn.username)) || subject.username || "")));
  nmRow.append(node("span", "ck__lv", idn && idn.level !== undefined ? `Lv.${idn.level}` : "等级未记录"));
  col.append(nmRow);
  const stats = node("div", "ck__stats");
  for (const [label, key] of [["获赞", "be_like_num"], ["关注", "follow"], ["粉丝", "fans"]]) {
    const s = node("span", "ck__stat");
    s.append(node("b", null, idn && idn[key] !== undefined ? String(idn[key]) : "未记录"));
    s.append(node("i", null, label));
    stats.append(s);
  }
  col.append(stats);
  row.append(col);
  cover.append(row);

  const loginMs = idn ? msOf(idn.logintime) : null;
  const regMs = idn ? msOf(idn.regdate) : null;
  // 这一卡是快照，不是实时：相对量（多久没活跃、注册第几天）一律以快照时刻为基准，
  // 否则今天打开会把两个月前的快照算成「今天还在活跃」。
  const capMs = idn ? msOf(idn.capturedAt) : null;
  const pills = node("div", "ck__pills");
  pills.append(node("span", "ck__pill", loginMs === null ? "活跃时间未记录" : `快照时 ${agoText(loginMs, capMs)}活跃`));
  const days = daysSince(regMs, capMs);
  pills.append(node("span", "ck__pill", days === null ? "注册天数无法计算（未留存注册时间）" : `快照时酷安第 ${days} 天`));
  if (idn && idn.verify_title) pills.append(node("span", "ck__pill ck__pill--v", String(idn.verify_title)));
  cover.append(pills);
  wrap.append(cover);

  const bio = node("div", "ck__bio");
  bio.append(node("span", "ck__bio-k", "个性签名"));
  bio.append(node("span", "ck__bio-v", idn && idn.bio ? String(idn.bio) : "未留存个性签名（该处置早于身份快照存档）"));
  wrap.append(bio);

  const foot = node("div", "ck__foot");
  foot.append(node("span", null, regMs === null ? "注册日期未记录" : `注册 ${fmtDate(regMs)}`));
  foot.append(node("span", null, idn && idn.capturedAt ? `快照抓取于 ${fmtDate(msOf(idn.capturedAt))}` : "未记录快照抓取时间"));
  const u = `https://www.coolapk.com/u/${encodeURIComponent(subject.coolapkUid)}`;
  const a = node("a", "ck__replay", "酷安个人主页");
  a.title = "在酷安打开 coolapk.com/u/" + subject.coolapkUid;
  a.href = u;
  a.target = "_blank";
  a.rel = "noopener noreferrer";
  foot.append(a);
  wrap.append(foot);
  return wrap;
}

/** 三层里的一层。kind 决定边框（01 实线 / 02 虚线灰底 / 03 琥珀左杠）——「谁说的」在版面上不许混淆。 */
function layer(cls, num, title, note) {
  const box = node("div", `ec__layer ${cls}`);
  const hd = node("div", "ec__hd");
  hd.append(node("span", "ec__num", num));
  hd.append(node("span", "ec__t", title));
  if (note) hd.append(node("span", "ec__note", note));
  box.append(hd);
  return box;
}

function kvRow(cls, pairs) {
  const dl = node("div", `ec__kv ${cls}`);
  for (const [k, v, href] of pairs) {
    const r = node("div", "ec__r");
    r.append(node("span", "ec__k", k));
    if (href && safeUrl(href)) {
      const a = node("a", "ec__v ec__link", String(v));
      a.href = safeUrl(href);
      a.target = "_blank";
      a.rel = "noopener noreferrer";
      r.append(a);
    } else {
      r.append(node("span", "ec__v", v === null || v === undefined || v === "" ? "未记录" : String(v)));
    }
    dl.append(r);
  }
  return dl;
}

function factsLayer(item, ev) {
  const box = layer("ec__layer--facts", "01", "事实", "任何人都可重新核验");
  const sel = Object.fromEntries(item.selectors);
  const pkg = ev && ev.package ? ev.package : null;
  const pend = ev && ev.pending && ev.pending.record ? ev.pending.record : null;
  const v = pend && Array.isArray(pend.versions) ? pend.versions[0] || {} : {};
  const pairs = [
    ["模块 ID", sel.id || (pkg && pkg.id) || "该处置未按 ID 命中", ""],
    ["版本代号（versionCode）", sel.versionCode || v.versionCode || "未按版本命中", ""],
    ["安装包校验值", sel.sha256 || (pkg && pkg.sha256) || v.sha256 || "未按校验值命中", ""],
    ["安装包位置", pkg && (pkg.zipUrl || pkg.assetName) ? pkg.assetName || pkg.zipUrl : "未存档，安装包位置只能从模块商店历史中查询", pkg && pkg.zipUrl ? pkg.zipUrl : ""],
    ["文件大小", pkg && pkg.size !== undefined && pkg.size !== null ? `${pkg.size} B` : "未记录", ""],
    ["上传时间", pkg && pkg.submittedAt ? String(pkg.submittedAt) : "未记录", ""],
    ["模块来源", (pkg && pkg.source) || "未记录", pkg && pkg.source ? String(pkg.source) : ""],
  ];
  box.append(kvRow("ec__kv--2", pairs));
  if (!ev) box.append(node("p", "ec__miss", "该记录没有已存档的证据文件，以下字段仅来自公示记录中登记的命中条件。"));
  return box;
}

function machineLayer(item, ev) {
  const box = layer("ec__layer--machine", "02", "机器初判", "自动检查结果，不构成最终结论");
  const two = node("div", "ec__two");
  const left = node("div", "ec__colbox");
  left.append(node("h4", "ec__colt", "上传时的承诺与归属"));
  const pend = ev && ev.pending && ev.pending.record ? ev.pending.record : null;
  const pledge = pend && pend.pledge ? pend.pledge : null;
  const own = pend && pend.ownership ? pend.ownership : null;
  if (pledge || own) {
    /* 「验证方式」那一格要说人话：pending 里存的是机器可读码 —— `bio` 是今天那条单枚签名（v1），
       `bio-set` 是 §15/§16 那套「一次上传共用一串集合签名」。把 `bio-set` 原样印到公示页，
       读者只会当成一个没见过的错误码，而这一格存在的意义正是让人核对「凭什么说这是你」。
       未知值不编说法：原样印出来并标一句不认识 —— 新值出现的正确反应是改这张表，
       不是让页面替后端猜一个听起来合理的解释。 */
    const VIA_LABELS = {
      bio: "酷安个性签名（单个签名，v1）",
      "bio-set": "酷安个性签名（一次上传共用一串签名，v2）",
    };
    const viaRaw = own && own.via ? String(own.via) : "";
    const viaText = !viaRaw
      ? "未记录"
      : VIA_LABELS[viaRaw] || `${viaRaw}（无法识别的验证方式，原样列出）`;
    left.append(kvRow("ec__kv--1", [
      ["承诺版本", pledge && pledge.version ? String(pledge.version) : "未记录版本", ""],
      ["承诺时间", pledge && pledge.atMs ? fmtDate(msOf(pledge.atMs)) : "未记录", ""],
      ["所有权证明前缀", own && own.proofPrefix ? String(own.proofPrefix) : "未记录（该记录早于签名机制）", ""],
      ["验证方式", viaText, ""],
      ["核验时间", own && own.verifiedAt ? fmtDate(msOf(own.verifiedAt)) : "未记录", ""],
    ]));
  } else {
    left.append(node("p", "ec__miss", "该记录早于承诺与归属检查上线，没有对应快照。"));
  }
  two.append(left);

  const right = node("div", "ec__colbox");
  right.append(node("h4", "ec__colt", "自动检查结果"));
  const ai = ev && ev.report && ev.report.packages && ev.report.packages.length ? ev.report.packages[0].ai : null;
  if (ai) {
    const f = Array.isArray(ai.findings) ? ai.findings : [];
    right.append(kvRow("ec__kv--1", [
      ["静态检查等级", ai.staticRiskLevel ? String(ai.staticRiskLevel) : "未记录", ""],
      ["AI 复核后等级", ai.levelAfterAi ? String(ai.levelAfterAi) : "未记录", ""],
      ["AI 是否维持静态结论", ai.agree === true ? "维持" : ai.agree === false ? "上调（仅允许提高等级）" : "未记录", ""],
      ["命中条目", `${f.length} 条`, ""],
    ]));
    if (f.length) {
      const ul = node("ul", "ec__finds");
      for (const one of f.slice(0, 5)) {
        const li = node("li", null);
        li.append(node("span", "ec__fid", String(one.id || one.rule || "未记录规则编号")));
        li.append(node("span", "ec__fse", String(one.severity || one.level || "")));
        li.append(node("span", "ec__floc", `${one.file || "未记录文件"}:${one.line === undefined ? "?" : one.line}`));
        ul.append(li);
      }
      if (f.length > 5) ul.append(node("li", "ec__more", `另有 ${f.length - 5} 条，详见证据原件`));
      right.append(ul);
    }
  } else {
    const why = !ev
      ? "该记录没有已存档的证据文件，自动检查结果仅保留在当时的审核评论中。"
      : ev.report === null
        ? `证据中没有审核评论：${ev.reportWhy || "未记录原因"}`
        : "无法从审核评论中解析出自动检查结果：评论内容被截断，或格式与当前版本不兼容。";
    right.append(node("p", "ec__miss", why));
  }
  two.append(right);
  box.append(two);
  return box;
}

function sealLayer(item) {
  // 这一层原来那个版位写的是「03 HUMAN」——两个人看过并签了。本站已没有这一格，但版位不能空着：
  // 它现在讲的是**这条处置被哪一次运行钉死**，语义整个换掉了，不是把旧文案改个词。
  const sha = bySeal(item.by);
  const href = byLink(item.by);
  // main 上还有 5 条旧形状的记录，标题不能替它们说「机器章」——那是它们没有的东西。
  const box = layer(
    "ec__layer--seal",
    "03",
    sha ? "SEAL" : "PROOF",
    sha ? "存档凭据：该处置由哪一次运行写入" : "旧版处置证据：一条可打开的评论（机制升级前的记录）"
  );
  const pairs = [
    ["处置类型", KIND_LABELS[item.kind] || "其他处置", ""],
    ["理由分类", REASON_LABELS[item.reason] || item.reason || "未记录理由分类", ""],
    ["说明", item.note || "未填写", ""],
    ["时间", item.atMs === null ? item.at || "未记录" : fmtDate(item.atMs), ""],
    [
      "证据",
      sha
        ? `存档凭据对应提交 ${sha.slice(0, 12)}，可点击查看，或用下方命令复核`
        : href
          ? item.by
          : item.by || "未记录",
      href,
    ],
    ["复核命令", item.verify || "该记录未提供可复验命令", ""],
  ];
  box.append(kvRow("ec__kv--1", pairs));
  return box;
}

function sealBlock(ref, ev, url) {
  const box = node("div", "es");
  const hd = node("div", "es__hd");
  hd.append(node("span", "es__t", "证据框"));
  hd.append(node("span", "es__at", ref.at ? `存档于 ${fmtDate(msOf(ref.at))}` : "未记录存档时间"));
  box.append(hd);
  const name = node("div", "es__file");
  name.append(node("span", "es__k", "原件（文件名即其校验值）："));
  name.append(node("span", "es__hash", ref.file));
  box.append(name);
  const links = node("div", "es__links");
  if (url) {
    const a = node("a", "es__link", "查看原件");
    a.href = url;
    a.target = "_blank";
    a.rel = "noopener noreferrer";
    links.append(a);
  }
  if (ref.pr) {
    const b = node("a", "es__link", `来自第 #${ref.pr}`);
    b.href = safeUrl(ev && ev.pr && ev.pr.url) || `https://github.com/SukiSU-Community/modules-repo/pull/${ref.pr}`;
    b.target = "_blank";
    b.rel = "noopener noreferrer";
    links.append(b);
  }
  if (ev && ev.pending && ev.pending.commitSha) {
    links.append(node("span", "es__sha", `pending 落在提交 ${String(ev.pending.commitSha).slice(0, 9)}`));
  }
  if (ev && ev.report && ev.report.commentUrl) {
    const commentUrl = safeUrl(ev.report.commentUrl);
    if (commentUrl) {
      const c = node("a", "es__link", "审核评论");
      c.href = commentUrl;
      c.target = "_blank";
      c.rel = "noopener noreferrer";
      links.append(c);
    }
  }
  box.append(links);
  if (ev && ev.integrity && ev.integrity.note) box.append(node("p", "es__note", ev.integrity.note));
  return box;
}

/** 一条处置 = 一张三层卡；三层各自的数据来源不同，边框也不同，见 §6.2。 */
function dispositionCard(item, q) {
  // 处置种类决定左边那条色：下架是琥珀，拒收（拉黑）是红 —— 一屏里两种混着时能扫出来。
  const card = node("article", item.kind === "deny" ? "ec ec--deny" : "ec");
  const hd = node("div", "ec__title");
  const t = node("span", "ec__title-t");
  highlight(t, incTitle(item), q);
  hd.append(t);
  // 结论摘要（处置 + 理由）跟在标题同一行：先看「这是什么处置、为什么」。
  const k = node("span", "ec__title-k", (KIND_LABELS[item.kind] || "其他处置") + " · " + (REASON_LABELS[item.reason] || "看条目里的理由"));
  hd.append(k);
  // 命中条件单独一行：它是一串机器可读的键值（常常是 64 位十六进制），
  // 跟标题挤在同一行会把标题淹掉，也把这一行撑成两三行高。
  hd.append(node("span", "ec__title-s", incSelText(item)));
  if (!KIND_LABELS[item.kind] || !REASON_LABELS[item.reason]) hd.append(node("span", "chip chip--warn", "本页无法识别的分类"));
  card.append(hd);
  card.append(factsLayer(item, null));
  card.append(machineLayer(item, null));
  card.append(sealLayer(item));
  const holder = node("div", "ec__seals");
  card.append(holder);
  // 证据文件是**按需**取的：一张卡最多几条引用，而每条几十 KB。
  loadRefs(item, card, holder);
  return card;
}

async function loadRefs(item, card, holder) {
  const refs = (item.evidence || []).filter((r) => r && r.file);
  if (!refs.length) {
    holder.append(node("p", "ec__miss", "该处置记录未附带证据文件：存档流程尚未记录证据，或当时未获取到任何内容。"));
    return;
  }
  for (const ref of refs) {
    const url = evidenceUrlFor(ref.file);
    const res = await fetchEvidence(ref.file);
    if (res.ok) {
      // 把三层里 01/02 那两格换成有证据的版本：先摘掉旧的再重画，避免两套读数并存在同一张卡上。
      const f = card.querySelector(".ec__layer--facts");
      const m = card.querySelector(".ec__layer--machine");
      if (f) f.replaceWith(factsLayer(item, res.data));
      if (m) m.replaceWith(machineLayer(item, res.data));
      holder.append(sealBlock(ref, res.data, url));
    } else {
      const box = node("div", "es es--miss");
      box.append(node("div", "es__hd", "证据框"));
      box.append(node("p", "ec__miss", `${ref.file}：${res.reason}`));
      if (url) {
        const a = node("a", "es__link", "本站获取该证据的地址");
        a.href = url;
        a.target = "_blank";
        a.rel = "noopener noreferrer";
        box.append(a);
      }
      holder.append(box);
    }
  }
}

function renderPeopleWall(items, q) {
  const host = $("#inc-people");
  host.textContent = "";
  // 公示为空时这一层整块不占位：下面那句空态已经把「没有处置」说清了，
  // 再留一段「还没有任何一条处置带 subject」只会让人以为页面读坏了。
  if (!items.length) return { people: 0, unkeyed: 0 };
  const { people, unkeyed } = groupPeople(items);
  if (!people.length) {
    host.append(node("p", "pc-wall__none", "当前公示中没有带 `subject`（按人聚合的键）的处置记录，因此下方按条列出的就是全部内容。`subject` 由存档流程写入，无法在此页补充。"));
    return { people: 0, unkeyed };
  }
  const hd = node("div", "pc-wall__hd");
  hd.append(node("span", "pc-wall__t", `被处置的人 · ${people.length} 个`));
  hd.append(node("span", "pc-wall__s", unkeyed ? `另有 ${unkeyed} 条处置没有身份键，仅在下方按条列出` : "公示中的每条处置均已按人聚合到此处"));
  host.append(hd);
  const wall = node("div", "pc__wall-grid");
  for (const p of people) wall.append(personCard(p, q));
  host.append(wall);
  const open = people.find((p) => p.uid === state.incOpenUid);
  if (open) {
    renderPersonDetail(open, q);
  } else {
    // 收起时详情块必须整块撤掉。只清 incOpenUid 的话，人卡文案回到「展开」，
    // 下面那块证据原样留着 —— 点下去看起来就像没反应。
    const detail = $("#inc-detail");
    if (detail) {
      detail.hidden = true;
      detail.textContent = "";
    }
  }
  // 快照拉回来后重画一次人墙，让头像、等级、数据、封面都落到卡上；缓存命中后不会再重画。
  // 用渲染代际守卫：慢网下旧回调回来时，用户可能早改了搜索词 / 重画过墙 —— 那份旧 items/q
  // 已经不代表屏幕，不能拿它把新结果盖回去；重画走整页 renderIncidents（按当前输入重新取数）。
  const gen = ++state.incWallGen;
  hydrateAvatars(people).then((changed) => {
    if (!changed || gen !== state.incWallGen) return;
    if (parseHash().name !== "moderation") return;
    renderIncidents();
  });
  return { people: people.length, unkeyed };
}

function renderPersonDetail(person, q) {
  const host = $("#inc-detail");
  host.hidden = false;
  host.textContent = "";
  const hd = node("div", "pc-detail__hd");
  hd.append(node("span", "pc-detail__t", `展开：${person.username || person.uid}`));
  hd.append(node("span", "pc-detail__n", `${person.items.length} 条处置`));
  const close = node("button", "btn btn--ghost btn--sm", "收起");
  close.type = "button";
  close.addEventListener("click", () => {
    state.incOpenUid = "";
    renderIncidents();
  });
  hd.append(close);
  host.append(hd);
  if (!person.items.some((i) => i.subject && i.subject.coolapkUid === person.uid)) return;
  for (const it of [...person.items].sort((a, b) => (b.atMs ?? 0) - (a.atMs ?? 0))) host.append(dispositionCard(it, q));
}

/* ------------------------------------------------------- 下架队列那一格
   数据只有一个来源：服务端定时器每跑完一轮写下的那一次读数（`GET /reports`）。
   为什么这一格值得占公示页一行：「举报了但没人管」与「举报了，正在排下一轮」在页面上
   原本长得一模一样 —— 前者是本站失信，后者是本站在动。写出来之后，停住的时候用户看得见
   （那个「截至」停在昨天），本站也没法假装它还在动。
   拿不到可信的数时这里**什么都不显示**：一个兜出来的 0 与真的空在页面上无法区分，
   而那两句是相反的话。 */

const reportQueue = { loading: false, data: null, loaded: false };
/* 下架队列是定时器每轮跑完写下的快照（页面自己会标「截至 …」），5 分钟内重复进公示页
   不必再问一次 Worker；缓存里仍保留原始 at，过期就重新取，读不到时不拿旧值冒充新值。 */
const REPORT_QUEUE_CACHE_KEY = "sukisu-report-queue-v1";
const REPORT_QUEUE_CACHE_TTL = 5 * 60 * 1000;

function readReportQueueCache() {
  try {
    const raw = JSON.parse(localStorage.getItem(REPORT_QUEUE_CACHE_KEY) || "null");
    if (!raw || !raw.data) return null;
    const at = Number(raw.cachedAt) || 0;
    if (!Number.isFinite(at) || Date.now() - at > REPORT_QUEUE_CACHE_TTL) return null;
    return raw.data;
  } catch {
    return null;
  }
}

function writeReportQueueCache(data) {
  if (!data) return;
  try {
    localStorage.setItem(REPORT_QUEUE_CACHE_KEY, JSON.stringify({ cachedAt: Date.now(), data }));
  } catch {
    // 存不下只是下次多问一次，不影响这一格显示。
  }
}

async function loadReportQueue(force = false) {
  if (reportQueue.loading) return;
  if (reportQueue.loaded && !force) {
    paintReportQueue();
    return;
  }
  if (!force) {
    const cached = readReportQueueCache();
    if (cached) {
      reportQueue.data = cached;
      reportQueue.loaded = true;
      paintReportQueue();
      return;
    }
  }
  reportQueue.loading = true;
  let q = null;
  try {
    q = await fetchReportQueue();
  } catch {
    q = null;
  } finally {
    reportQueue.loading = false;
  }
  if (!q) {
    // 读数失败：不置 loaded —— 下次进入公示页 / 重画还会再问一次。
    // 以前失败也置 loaded=true，一次抖动就让这一格本次会话再也不重试。
    reportQueue.data = null;
    paintReportQueue();
    return;
  }
  reportQueue.data = q;
  reportQueue.loaded = true;
  writeReportQueueCache(q);
  paintReportQueue();
}

function paintReportQueue() {
  const box = document.getElementById("inc-queue");
  if (!box) return;
  box.textContent = "";
  box.classList.remove("bad");
  box.hidden = true;
  const q = reportQueue.data;
  if (!q) return;
  const bits = [];
  // 报的是**枚数**（要摘几个包），后面括一句这是几条举报压出来的：同一枚包可以被几个人举报，
  // 两个数不一样时不说清就像「有三个人的模块要下架」。
  bits.push(
    q.artifacts === 0
      ? "下架队列：暂无排队的模块"
      : `下架队列：尚有 ${q.artifacts} 个模块等待下架（来自 ${q.reports} 条成立的举报）`
  );
  const at = Number(Date.parse(q.at));
  bits.push(`截至 ${Number.isFinite(at) ? fmtDate(at) : "（读数未提供时刻）"}`);
  if (q.truncated) bits.push("队列长度超出本轮读取范围，以上数字仅为已读取部分");
  box.append(bits.join(" · "));
  box.hidden = false;
}

/* reason=test-probe 是流水线验证留下的探针包，不属于对外公示的处置事件。 */
const PUBLIC_LEDGER_HIDDEN_REASONS = new Set(["test-probe"]);

function renderIncidents() {
  const list = $("#inc-groups");
  const shell = $("#inc-state");
  const readout = $("#inc-readout");
  const count = $("#inc-count");
  renderIncLegend();
  renderIncAppeal();
  // 队列那一格独立于公示：它说的是「下架那条链还在不在动」，而公示读失败的时候恰恰最需要这句话。
  // 放在最前面，是为了让下面那几条 early return（没配公示地址 / 公示读失败 / 正在加载）都不把它一起带走。
  loadReportQueue();

  const clear = () => {
    list.textContent = "";
    count.textContent = "";
    // 人卡那一层与展开的详情跟着一起清：留着就会出现「公示读不到但墙上还挂着两个人」，
    // 而这一页唯一的价值是它列出的每条处置都可回访。
    const people = $("#inc-people");
    const detail = $("#inc-detail");
    if (people) people.textContent = "";
    if (detail) {
      detail.hidden = true;
      detail.textContent = "";
    }
    const head = $("#inc-list-head");
    if (head) head.hidden = true;
  };

  if (!dispositionsUrl()) {
    clear();
    readout.textContent = "公示地址尚未配置 · 处置公示暂时读不到数据";
    readout.classList.add("bad");
    shell.hidden = false;
    shell.textContent = "";
    shell.append(node("div", "empty__t", "处置公示尚未配置"));
    shell.append(
      node(
        "p",
        null,
        "处置记录随模块商店一同发布。配置模块商店地址后，本页会显示全部处置记录。"
      )
    );
    const go = node("a", "btn btn--ghost btn--sm", "查看本站配置");
    go.href = "#/about";
    shell.append(go);
    return;
  }

  if (state.ledgerError) {
    clear();
    readout.textContent = "处置公示读取失败";
    readout.classList.add("bad");
    shell.hidden = false;
    shell.textContent = "";
    shell.append(node("div", "empty__t", "处置公示暂时读不到"));
    shell.append(node("p", null, state.ledgerError));
    const retry = node("button", "btn btn--ghost btn--sm", "重试");
    retry.type = "button";
    retry.addEventListener("click", () => {
      state.ledgerLoading = false;
      loadLedger();
    });
    shell.append(retry);
    return;
  }

  if (!state.ledger) {
    clear();
    readout.classList.remove("bad");
    readout.textContent = state.ledgerLoading ? "正在读取处置公示…" : "";
    shell.hidden = false;
    shell.textContent = "";
    shell.append(node("div", "empty__t", "读取中"));
    loadLedger();
    return;
  }

  shell.hidden = true;
  const { items, lastUpdate, schemaKnown } = state.ledger;
  readout.classList.remove("bad");
  if (!items.length) {
    // 上线时公示里可能只剩流水线探针（reason=test-probe），那些不该露出来；
    // 过滤后为空就直说没有记录，不要拿探针的 lastUpdate 冒充「公示更新」。
    readout.replaceChildren("暂无处置记录");
  } else {
    // 同上：公示日期包 .nb 不拆行
    readout.replaceChildren(
      `${items.length} 条处置记录`,
      ...(lastUpdate ? [" · 公示更新 ", node("span", "nb", fmtDate(lastUpdate))] : []),
      ...(schemaKnown ? [] : [" · 公示中包含本页无法识别的字段，已按原文列出"])
    );
  }

  const q = state.incQuery;
  const low = q.trim().toLowerCase();
  const shown = low
    ? items.filter((it) =>
        [
          incTitle(it),
          incSelText(it),
          it.note,
          it.by,
          it.verify,
          it.reason,
          it.kind,
          // 「按人聚」之后，人那一侧也要能搜：只搜得到 UID 选择器、搜不到 subject 的昵称，
          // 就等于第一屏有卡而搜不出那张卡。
          it.subject ? `${it.subject.coolapkUid || ""} ${it.subject.username || ""}` : "",
        ].some((v) => String(v).toLowerCase().includes(low))
      )
    : items;

  count.textContent = "";
  // 空公示时「0 条 / 共 0」是噪声，下面那句空态说得更清楚
  if (items.length) {
    const c = count;
    c.append(node("b", null, shown.length));
    c.append(` 条 / 共 ${items.length}`);
  }

  // 第一屏：按人聚的卡墙（spec §6.1 骨架 A）。它画的是**过滤后**的那一组，
  // 不然搜某个 UID 时墙上还挂着全部人，那一格搜索就成了装饰。
  renderPeopleWall(shown, q);

  if (!shown.length) {
    list.hidden = true;
    shell.hidden = false;
    shell.textContent = "";
    if (!items.length) {
      shell.append(node("div", "empty__t", "暂无处置记录"));
      shell.append(
        node(
          "p",
          null,
          "公示为空属于正常状态：目前没有被下架的模块，也没有被拒收的提交。每一次处置都会在此留痕并公开。"
        )
      );
      return;
    }
    shell.append(node("div", "empty__t", `公示中没有与「${q}」匹配的记录`));
    shell.append(node("p", null, "查不到处置记录，并不表示该模块从未被收录：公示只记录被下架或拒收的条目。"));
    return;
  }

  const order = Object.keys(REASON_LABELS);
  const orderOf = (r) => {
    const i = order.indexOf(r);
    return i < 0 ? order.length : i;
  };
  const groups = new Map();
  for (const it of shown) {
    if (!groups.has(it.reason)) groups.set(it.reason, []);
    groups.get(it.reason).push(it);
  }
  const keys = [...groups.keys()].sort(
    (a, b) => orderOf(a) - orderOf(b) || String(a).localeCompare(String(b))
  );

  list.hidden = false;
  const layerHead = $("#inc-list-head");
  if (layerHead) layerHead.hidden = false;
  list.textContent = "";
  for (const key of keys) {
    const box = node("div", "inc__grp");
    const hd = node("div", "inc__hd");
    hd.append(node("span", "inc__hd-t", REASON_LABELS[key] || key || "未记录理由分类"));
    if (!REASON_LABELS[key]) hd.append(node("span", "chip chip--warn", "公示中包含本页无法识别的分类"));
    hd.append(node("span", "inc__hd-n", `${groups.get(key).length} 条`));
    box.append(hd);
    const ul = node("ul", "mods");
    // 新的处置排前面：这一页是拿来查「刚下了什么」的，按时间倒序比按字母有用。
    for (const it of [...groups.get(key)].sort((a, b) => (b.atMs ?? 0) - (a.atMs ?? 0))) {
      ul.append(incRow(it, q));
    }
    box.append(ul);
    list.append(box);
  }
}

async function loadLedger() {
  if (state.ledgerLoading) return;
  state.ledgerLoading = true;
  state.ledgerTried = true;
  state.ledgerError = null;
  try {
    const ledger = await fetchDispositions();
    // 流水线自检留下的探针包（reason=test-probe）是审计史，不是对外处置事件。
    // 在这里过滤而不是改 api.js 的归一化：fetchDispositions 的原始语义留给 selftest，
    // 也让「这条我看不懂」仍然会在真正对外的记录上显形。
    state.ledger = {
      ...ledger,
      items: ledger.items.filter((it) => !PUBLIC_LEDGER_HIDDEN_REASONS.has(it.reason)),
    };
  } catch (err) {
    state.ledgerError =
      err instanceof BackendError ? err.message : "处置公示读取失败，可能是网络或格式问题。";
  }
  state.ledgerLoading = false;
  if (currentModTab() === "ledger") renderIncidents();
  // 浏览页那句「搜不到但公示里有」依赖公示，到货后重画一次
  if (parseHash().name === "index") renderIndex();
  if (parseHash().name === "about") renderAbout();
}

/**
 * 浏览页搜不到时，看看这个查询是不是撞在了一条处置上。
 * 只按命中条件精确匹配 —— 这里是给「我的模块怎么不见了」一个确定答案的地方，
 * 模糊匹配会把无关条目说成是被下架，那就成了诬告。
 */
function ledgerHitFor(q) {
  if (!state.ledger) return null;
  const low = String(q).trim().toLowerCase();
  if (!low) return null;
  return (
    state.ledger.items.find((it) =>
      it.selectors.some(([k, v]) => (k === "id" || k === "coolapkUid" || k === "sha256") && v.toLowerCase() === low)
    ) || null
  );
}

/* ---------------------------------------------------------------- 说明页 */

// E 节订阅地址复制按钮用的两个图标（静态字符串，内容可信）。
const ICON_COPY =
  '<svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="9" y="9" width="11" height="12" rx="2"></rect><path d="M5 15V5a2 2 0 0 1 2-2h8"></path></svg>';
const ICON_CHECK =
  '<svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M20 6 9 17l-5-5"></path></svg>';

/**
 * 复制按钮的统一反馈（身份页签名串与说明页订阅地址共用）：
 * 图标切对勾/复制、文字切「已复制」/「请按 Ctrl+C」，绿色成功态/红色失败态 1.5 秒后
 * 恢复成 idleText（同时切 title 与 aria-label，读屏也能听到状态变化）。
 */
function flashCopyButton(btn, ok, idleText) {
  const txt = btn.querySelector(".commit__copy-txt");
  const setIcon = (markup) => {
    const cur = btn.querySelector("svg");
    if (cur) cur.outerHTML = markup;
  };
  const stateLabel = ok ? "已复制" : "请按 Ctrl+C";
  if (txt) txt.textContent = stateLabel;
  setIcon(ok ? ICON_CHECK : ICON_COPY);
  btn.classList.toggle("is-copied", ok);
  btn.classList.toggle("is-failed", !ok);
  btn.title = stateLabel;
  btn.setAttribute("aria-label", stateLabel);
  clearTimeout(btn._copyTimer);
  btn._copyTimer = setTimeout(() => {
    if (txt) txt.textContent = "复制";
    setIcon(ICON_COPY);
    btn.classList.remove("is-copied", "is-failed");
    btn.title = idleText;
    btn.setAttribute("aria-label", idleText);
  }, 1500);
}

function renderAbout() {
  const add = $("#addsrc");
  if (!add) return;
  add.textContent = "";
  if (IS_INDEX_CONFIGURED) {
    const intro = node("p");
    intro.append("本管理器（");
    const brand = node("a", null, "TsukiSU");
    // 与顶栏「管理器下载」读同一份配置（CONFIG.MANAGER_REPO 是 owner/repo），不再写死两本账。
    brand.href = `https://github.com/${String(CONFIG.MANAGER_REPO || "yufeng-liang/TsukiSU").trim()}`;
    brand.target = "_blank";
    brand.rel = "noopener noreferrer";
    intro.append(brand, "）已预置这条商店订阅地址，无需手动添加；其他支持自定义模块仓库地址的管理器App，可在其「模块仓库 -自定义地址」中手动添加：");
    add.append(intro);
    // 订阅地址一行显示：外框、地址灰条与复制按钮和身份页签名串同一套
    // （.commit / .commit__val / .commit__copy），地址占满剩余宽度、多了横向滚字。
    const row = node("div", "commit srcrow");
    row.append(node("code", "commit__val srcrow__url", CONFIG.INDEX_URL));
    const copy = node("button", "commit__copy srcrow__copy");
    copy.type = "button";
    copy.title = "复制地址";
    copy.setAttribute("aria-label", "复制地址");
    copy.innerHTML = `${ICON_COPY}<span class="commit__copy-txt">复制</span>`;
    copy.addEventListener("click", async () => {
      let ok = false;
      try {
        if (navigator.clipboard && navigator.clipboard.writeText) {
          await navigator.clipboard.writeText(CONFIG.INDEX_URL);
          ok = true;
        }
      } catch {
        ok = false;
      }
      if (!ok) {
        // 和签名串一致：复制不了就把地址选中，用户按 Ctrl+C 即可。
        try {
          const u = row.querySelector(".srcrow__url");
          if (u) {
            const sel = window.getSelection();
            const range = document.createRange();
            range.selectNodeContents(u);
            sel.removeAllRanges();
            sel.addRange(range);
          }
        } catch {
          // 选不中也算了：地址就在屏幕上，手动划选复制。
        }
      }
      flashCopyButton(copy, ok, "复制地址");
    });
    row.append(copy);
    add.append(row);
  } else {
    add.append(
      node(
        "span",
        null,
        "在 config.js 中配置模块商店地址（INDEX_URL）后，此处将显示商店订阅地址。"
      )
    );
  }
}

/* -------------------------------------------------------------------- 启动 */

/**
 * 把「当前生效的三个上限」画到界面上。数字来自静态文件 data/limits.json，异步到货，
 * 所以三处显示（拖放区提示、上传规格、说明页状态）都必须能从这一个函数重画。
 * 没拿到的那一条写「未提供」而不是写一个猜出来的数 —— 页面上的数字是用户行动的依据。
 */
function paintLimit() {
  const L = state.limits;
  const one = L.maxBytes === null ? null : Math.round(L.maxBytes / MB);
  const total = L.maxTotalBytes === null ? null : Math.round(L.maxTotalBytes / MB);
  // 只有还没发起/还在读（pending）才说「正在读取」；读失败或字段缺失要如实说「未获取」，
  // 不能永远停在「正在读取…」让用户以为还在加载（审查 P2）。
  const pending = L.from === "pending";
  const hint = $("#drop-hint");
  if (hint) {
    hint.textContent =
      (one === null ? (pending ? "单个上限：正在读取…" : "单个上限：未获取（由服务端判定）") : `单个上限 ${one} MB`) +
      (total === null ? "" : ` · 整次提交 ${total} MB`) +
      (L.maxModules === null ? "" : ` · 一次最多 ${L.maxModules} 个`) +
      " · 请勿额外嵌套文件夹";
  }
  // 上传规格那一格只有地方放两个数（四格 2×2 是钉住的布局），所以写「单枚 + 一次几枚」，
  // 整套那一格由拖放区提示与闸门清单说。
  const spec = $("#spec-max");
  if (spec) {
    spec.replaceChildren(
      one === null ? node("span", null, pending ? "正在读取…" : "未获取") : node("b", null, one),
      one === null ? "" : " MB / 个",
      ...(one === null ? [] : L.maxModules !== null ? [` · 一次最多 `, node("b", null, L.maxModules), ` 个`] : [])
    );
  }
}

/** 说明页那一行：三个数各自有没有，逐条说清 —— 「自报上限」这一句在只给一条时是假的。 */
function limitsReadout() {
  const L = state.limits;
  if (L.from === "pending") return "正在读取静态上限配置（data/limits.json）…";
  if (L.from !== "static") {
    return `未获取到上限（${L.from === "no-field" ? "静态文件缺少这三个字段" : "静态文件 data/limits.json 读取失败"}）。单个、整次提交与模块数量三项前端均不拦截，由服务端判定。`;
  }
  const bits = [
    L.fields.maxBytes ? `单个 ${fmtBytes(L.maxBytes)}` : "静态文件未提供单个上限",
    L.fields.maxTotalBytes ? `整次提交 ${fmtBytes(L.maxTotalBytes)}` : "静态文件未提供整次提交上限（前端不拦截）",
    L.fields.maxModules ? `一次 ${L.maxModules} 个` : "静态文件未提供数量上限（前端不拦截）",
  ];
  return `${bits.join(" · ")}。以上数字来自本站静态配置 data/limits.json，不消耗服务端额度；修改该文件后重新部署即可生效。`;
}

/**
 * 读本站静态 data/limits.json 里的上限（`fetchServiceLimits`，不请求 Worker）。
 *
 * 以前是每次进上传页 / 说明页 / 举报页打一次 Worker `GET /`（再在 localStorage 缓存 24 小时）；
 * 这些数字几乎不变，改成随站点部署的静态 JSON 后完全不烧 Worker 额度。
 * 不落 localStorage：改完静态文件部署后刷新页面就能拿到新值，不用等缓存过期。
 * 仍然只在需要上限的这几屏懒加载，其余路由一个请求都不发。
 */
let limitsLoad = null;

async function syncLimits() {
  if (limitsLoad) return limitsLoad;
  if (state.limits.from === "static") return;
  limitsLoad = (async () => {
    const r = await fetchServiceLimits();
    const changed =
      r.maxBytes !== state.limits.maxBytes ||
      r.maxTotalBytes !== state.limits.maxTotalBytes ||
      r.maxModules !== state.limits.maxModules ||
      r.from !== state.limits.from ||
      // 举报那几格（一次几条、单条几字节起）也走同一份静态文件：晚到要重画 04，否则条数上限是猜的。
      (r.report ? JSON.stringify(r.report) : "") !== (state.limits.report ? JSON.stringify(state.limits.report) : "");
    state.limits = r;
    if (!changed) return;
    paintLimit();
    refreshGate(); // 枚数与整套字节这两格依赖它，到货之后清单要说真话
    if (currentModTab() === "report") renderReport();
    if (parseHash().name === "about") renderAbout();
  })();
  try {
    await limitsLoad;
  } finally {
    limitsLoad = null;
  }
}

/** 按配置提前建连：后端地址与索引地址都只认 config.js，不在 HTML 里再抄一份写死的域名。 */
function injectPreconnects() {
  const origins = new Set();
  for (const raw of [CONFIG.API_BASE, CONFIG.INDEX_URL]) {
    const href = safeUrl((raw || "").trim());
    if (!href) continue;
    try {
      origins.add(new URL(href).origin);
    } catch {
      /* safeUrl 已校验，理论上不会到这里 */
    }
  }
  for (const origin of origins) {
    const link = document.createElement("link");
    link.rel = "preconnect";
    link.href = origin;
    link.crossOrigin = "";
    document.head.appendChild(link);
  }
}

function init() {
  injectPreconnects();
  $("#brand-zh").textContent = CONFIG.SITE_NAME;
  // 英文名可选：老配置里没有这个字段时保留 HTML 里的兜底文案，不要写成 undefined。
  // 它要两端分别贴住 logo 左边和中文名右边，所以按词拆进两个槽位：第一个词靠左，
  // 其余全归右边那个；只有一个词时也放得下（右槽留空，仍然左对齐）。
  if (CONFIG.SITE_NAME_EN) {
    const words = CONFIG.SITE_NAME_EN.trim().split(/\s+/);
    const slots = $$("#brand-lat [data-w]");
    if (slots.length >= 2) {
      slots[0].textContent = words[0] || "";
      slots[1].textContent = words.slice(1).join(" ");
    } else {
      $("#brand-lat").textContent = CONFIG.SITE_NAME_EN;
    }
  }
  document.title = `${CONFIG.SITE_NAME} · ${CONFIG.SITE_SUBTITLE}`;
  // 上限来自静态 data/limits.json：先画初始占位，真正读取由 renderRoute 按当前路由懒加载。
  paintLimit();

  // 反机器人校验是提交前最后一道，不是首屏的一部分：这里只在没接后端时说清为什么空着，
  // 真加载留给 ensureTurnstile()（第一次选包 / 打开确认时才插 challenges.cloudflare.com 的脚本）。
  // 以前无条件在这里加载，实测拖慢首屏 FCP 27%（桌面 4G）/ 41%（手机档），load 43% / 36%。
  if (!IS_TURNSTILE_CONFIGURED) {
    const slot = $("#turnstile-slot");
    slot.hidden = false;
    slot.textContent =
      "人机校验尚未接入：接入后这里会显示校验部件；当前提交不携带校验结果，也不伪造。";
  }

  // 每一步单独 try/catch：某一块绑定时抛错（比如某个容器被改没了）只让那一块缺功能，
  // 不许中断后面的绑定与首屏路由 —— 以前一个 null 就能把整页停成白板。
  const runStep = (name, fn) => {
    try {
      fn();
    } catch (err) {
      console.error(`[init] ${name} 失败：`, err);
    }
  };
  runStep("bindFile", () => bindFile());
  runStep("bindSwap", () => bindSwap());
  runStep("bindQueueBar", () => bindQueueBar());
  runStep("bindRepoImport", () => bindRepoImport());
  runStep("bindCheck", () => bindCheck());
  runStep("bindConfirm", () => bindConfirm());
  runStep("bindSearch", () => bindSearch());
  runStep("bindMirror", () => bindMirror());
  runStep("bindIncSearch", () => bindIncSearch());
  runStep("bindReport", () => bindReport());
  runStep("bindTheme", () => bindTheme());
  runStep("bindStage", () => bindStage());
  runStep("bindSession", () => bindSession());
  runStep("bindMine", () => bindMine());
  runStep("bindWho", () => bindWho());
  runStep("bindManagerDownload", () => bindManagerDownload()); // 顶栏「管理器下载」：直达最新 Release 的 APK，失败退回 Release 页
  runStep("bindNavOverflow", () => bindNavOverflow()); // 顶栏导航放不下时收进「⋯」浮层菜单
  runStep("bindIdentity", () => bindIdentity());
  runStep("bindRecords", () => bindRecords());
  runStep("wireModerationTabs", () => wireModerationTabs()); // 切换器是静态的两枚，绑一次就够，不随路由重绑
  runStep("renderQueue", () => renderQueue()); // 一开始是空队列：整条收起，上传页与今天一模一样
  // 先把「还不知道」那一档画出来（表单藏起、露出一行字），免得身份区先闪一下再消失。
  runStep("paintAuth", () => paintAuth());
  runStep("preloadIndex", () => preloadIndex());
  // 会话刷新是异步的，不 await：本地那串令牌有没有效，不该拦住首屏。
  runStep("refreshSession", () => refreshSession());
  runStep("layoutNav", () => layoutNav()); // 首帧就按当前宽度决定哪些导航项收进「⋯」
  runStep("renderRoute", () => renderRoute());

  $("#form").addEventListener("submit", (e) => e.preventDefault());
}

/**
 * 人机校验部件是「提交前」才用得上的东西，不该占首屏带宽。
 * 第一次真正有可能要提交时（选包、或打开确认层）调一次，之后是幂等的空转。
 * 那个第三方脚本会连带一条 challenge-platform 请求，都是百毫秒级；放在首屏等于让每个
 * 只是来看一眼已收录列表的人，替真要上传的人付这笔钱。
 */
let turnstileStarted = false;

/** 拿到令牌的唯一判据。门禁条目、确认层放行、重试前的检查都读它，别处不再各判一次。 */
function turnstileOk() {
  return Boolean(state.turnstileToken);
}

/** 令牌作废（过期 / 超时 / 出错 / 上传失败）统一走这里：清空 + 重画门禁。 */
function dropTurnstileToken() {
  state.turnstileToken = "";
  refreshGate();
}

/**
 * 让部件回到「没解」的样子。失败路径上 holder 可能已经被 turnstileFailed 拆掉了，
 * 那时 turnstile.reset(null) 会打一条控制台错，所以先确认它在。
 */
function resetTurnstileWidget() {
  const holder = $("#turnstile-widget");
  if (holder) window.turnstile?.reset?.(holder);
}

function ensureTurnstile() {
  if (turnstileStarted || !IS_TURNSTILE_CONFIGURED) return;
  turnstileStarted = true;
  const slot = $("#turnstile-slot");
  slot.hidden = false;
  slot.textContent = "完成下方人机校验后方可提交。";
  slot.onclick = null;
  slot.style.cursor = "";
  loadTurnstile();
}

/**
 * 加载失败（断网、被插件拦、脚本 15 秒还不来）必须有出口：复位 turnstileStarted，
 * 把半成品（script 标签、空 holder）拆掉，槽位换成可点重试的提示。
 * 否则 turnstileStarted 一旦为 true 就永远是 true，用户除了刷新页面没有第二条路。
 */
function turnstileFailed() {
  turnstileStarted = false;
  const slot = $("#turnstile-slot");
  $("#turnstile-widget")?.remove();
  slot.hidden = false;
  slot.textContent =
    "人机校验没能加载出来（可能是网络不通，或插件拦了 challenges.cloudflare.com）。点这里重试。";
  slot.style.cursor = "pointer";
  slot.onclick = () => ensureTurnstile();
  refreshGate();
}

function loadTurnstile() {
  const slot = $("#turnstile-slot");
  const script = document.createElement("script");
  script.src = "https://challenges.cloudflare.com/turnstile/v0/api.js";
  script.async = true;
  script.defer = true;
  const holder = node("div");
  holder.id = "turnstile-widget";
  let settled = false;
  let wait = null;
  let watchdog = null;
  // 收尾只跑一次：成功就停掉两个计时器；失败把半成品拆干净并交回可重试的槽位。
  const finish = (ok) => {
    if (settled) return;
    settled = true;
    clearInterval(wait);
    clearTimeout(watchdog);
    if (ok) return;
    script.remove();
    holder.remove();
    turnstileFailed();
  };
  script.onerror = () => finish(false);
  document.head.append(script);
  slot.append(holder);
  // 15 秒还不出现 window.turnstile 就当它加载不出来 —— 这脚本正常是百毫秒级。
  watchdog = setTimeout(() => finish(false), 15000);
  wait = setInterval(() => {
    if (!window.turnstile) return;
    finish(true);
    try {
      window.turnstile.render(holder, {
        sitekey: CONFIG.TURNSTILE_SITEKEY,
        callback: (token) => {
          state.turnstileToken = token;
          refreshGate();
        },
        // 令牌是有寿命的：过期、交互超时、校验本身出错，都得把令牌收回去，
        // 否则门禁还以为「已通过」，用户拿着一个废令牌去撞 403。
        "expired-callback": () => dropTurnstileToken(),
        "timeout-callback": () => dropTurnstileToken(),
        "error-callback": () => dropTurnstileToken(),
      });
    } catch {
      // render 自己抛（sitekey 与当前域名对不上、holder 被别处动过）：同样要交回可重试的槽位，
      // 不然 turnstileStarted 卡在 true，页面就永远停在「下面完成人机校验后才能提交」。
      turnstileFailed();
    }
  }, 200);
}

init();

/* ---------------------------------------------------------- 软键盘让位（P5）
   iOS Safari 在键盘弹出时不动 window.innerHeight，只缩 visualViewport ——
   fixed 的 #dock 于是停在键盘底下，刚聚焦的那一格也常被压住。
   这里把键盘高度写进 --kb、给 html 挂 .kb-open（CSS 负责把 dock 抬起来），
   再把正在编辑的那一格滚到键盘上方、给 dock 留出位置。
   Android Chrome 走了 interactive-widget=resizes-content，innerHeight 自己会缩，
   window.innerHeight - vv.height 恒为 0，这一段自动不动作。 */
(function keyboardGuard() {
  const vv = window.visualViewport;
  if (!vv) return;
  const root = document.documentElement;
  const isField = (el) => !!el && /^(INPUT|TEXTAREA|SELECT)$/.test(el.tagName);

  function measure() {
    // 相差 80px 以下当地址栏收放，不算键盘 —— 否则滑动时 dock 会跟着抖。
    const gap = Math.round(window.innerHeight - vv.height);
    const open = gap > 80;
    root.classList.toggle("kb-open", open);
    root.style.setProperty("--kb", open ? gap + "px" : "0px");
    return open;
  }

  function reveal() {
    if (!root.classList.contains("kb-open")) return;
    const el = document.activeElement;
    if (!isField(el)) return;
    const dock = document.getElementById("dock");
    const dockH =
      dock && getComputedStyle(dock).display !== "none" ? dock.offsetHeight + 10 : 0;
    const edge = vv.offsetTop;
    const limit = vv.offsetTop + vv.height - dockH - 12;
    const r = el.getBoundingClientRect();
    let dy = 0;
    if (r.bottom > limit) dy = r.bottom - limit;
    if (r.top - dy < edge + 12) dy = r.top - edge - 12;
    if (Math.abs(dy) > 1) window.scrollBy({ top: dy, behavior: "smooth" });
  }

  vv.addEventListener("resize", () => {
    // iOS 的 visualViewport 分两拍上报，键盘还在动画里 —— 量完等一会儿再滚。
    measure();
    setTimeout(reveal, 90);
  });
  vv.addEventListener("scroll", reveal, { passive: true });
  document.addEventListener("focusin", (e) => {
    if (isField(e.target)) setTimeout(reveal, 280);
  });
  window.addEventListener("orientationchange", () => setTimeout(measure, 260));
})();
