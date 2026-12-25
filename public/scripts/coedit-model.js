/**
 * 模块资料共建的纯逻辑：不碰 DOM、不碰网络。
 * app.js（页面）与 api.js（接口层）都从这里取口径，Node 单测（tools/coedit-model.test.mjs）也能直接 import。
 *
 * 为什么单独拆出来：共建 tab 的规则（空位判定、投票门槛、记录状态、叠加进内存索引）以前全写在
 * app.js 的渲染闭包里，只能靠「源码里有没有这句话」的静态断言看着，后端返回畸形数据时没人知道
 * 会怎样。搬到这里之后，每一条都能喂真实形状与畸形样本真跑一遍。
 */

/** 可编辑的七个字段（与 Worker edits.ts 的 EDITABLE_FIELDS 同一份键名）。 */
export const EDIT_FIELD_KEYS = Object.freeze([
  "description",
  "author",
  "authorCoolapkUrl",
  "authorGithubUrl",
  "name",
  "source",
  "repoUrl",
]);

/** 后端 vote_rule 缺席 / 缺字段时的兜底；正常情况下以后端回的为准。 */
export const EDIT_VOTE_RULE_FALLBACK = Object.freeze({ min: 3, margin: 3, deadline_days: 4 });

/** 记录状态（与后端 module_edits.status 四态一致）。 */
export const EDIT_STATUSES = Object.freeze(["applied", "pending", "rejected", "reverted"]);

const str = (v) => (typeof v === "string" ? v : "");
// 标识类字段（id / module_id）：后端回字符串，但容忍数字并统一成字符串 —— 页面比较与拼接都按字符串。
const idStr = (v) => (typeof v === "string" ? v : typeof v === "number" && Number.isFinite(v) ? String(v) : "");
const intOr = (v, fallback) => {
  const n = Number(v);
  return Number.isFinite(n) ? Math.floor(n) : fallback;
};

/** 投票规则：任何一格缺失/非法就落回默认值，绝不让 NaN 混进页面文案。 */
export function normalizeVoteRule(raw) {
  const out = { ...EDIT_VOTE_RULE_FALLBACK };
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) return out;
  const min = intOr(raw.min, out.min);
  const margin = intOr(raw.margin, out.margin);
  const days = intOr(raw.deadline_days, out.deadline_days);
  if (min >= 0) out.min = min;
  if (margin >= 0) out.margin = margin;
  if (days >= 0) out.deadline_days = days;
  return out;
}

/**
 * 一条修订记录。字段名保持后端的 snake_case（页面渲染直接读这些键）；
 * 缺什么补什么：votes 一定是 {yes,no} 非负数，my_vote 只认 yes/no/空，can_vote 一定是布尔。
 */
export function normalizeEdit(raw) {
  const r = raw && typeof raw === "object" && !Array.isArray(raw) ? raw : {};
  const votesRaw = r.votes && typeof r.votes === "object" ? r.votes : {};
  const yes = Math.max(0, intOr(votesRaw.yes, 0));
  const no = Math.max(0, intOr(votesRaw.no, 0));
  const myVote = r.my_vote === "yes" || r.my_vote === "no" ? r.my_vote : "";
  return {
    id: idStr(r.id),
    module_id: idStr(r.module_id),
    field: str(r.field),
    old_value: str(r.old_value),
    new_value: str(r.new_value),
    reason: str(r.reason),
    status: EDIT_STATUSES.includes(r.status) ? r.status : str(r.status),
    editor_uid: str(r.editor_uid),
    editor_nickname: str(r.editor_nickname),
    created_at: Math.max(0, intOr(r.created_at, 0)),
    decided_by: str(r.decided_by),
    decided_at: Math.max(0, intOr(r.decided_at, 0)),
    votes: { yes, no },
    my_vote: myVote,
    can_vote: r.can_vote === true,
    vote_block: str(r.vote_block),
  };
}

/** 后端 /edits 回的仓库叠加信息；缺席返回 null。 */
export function normalizeRepoOverlay(raw) {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) return null;
  const repoUrl = str(raw.repoUrl).trim();
  if (!repoUrl) return null;
  const vc = Number(raw.versionCode);
  return {
    repoUrl,
    repoVerified: raw.repoVerified === true,
    repoCheckedAt: Math.max(0, intOr(raw.repoCheckedAt, 0)),
    repoLicense: str(raw.repoLicense).trim(),
    repoTag: str(raw.repoTag).trim(),
    repoDigest: str(raw.repoDigest).trim(),
    versionCode: Number.isFinite(vc) ? vc : null,
    repoCoversLatest: raw.repoCoversLatest === true,
  };
}

const strMap = (raw, keys) => {
  const out = {};
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) return out;
  for (const k of keys) if (typeof raw[k] === "string") out[k] = raw[k];
  return out;
};

const boolMap = (raw) => {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) return null;
  const out = {};
  let any = false;
  for (const [k, v] of Object.entries(raw)) {
    if (typeof v === "boolean") {
      out[k] = v;
      any = true;
    }
  }
  return any ? out : null;
};

/**
 * 把 GET /edits 的响应整形成页面能直接用的稳定形状（键名与后端一致，只补缺省、不做改名）：
 * 无论后端少回什么，页面拿到的都有 current/base/can_review/viewer_ok/blank_fields/total/vote_rule/repo/edits。
 * 不是对象就返回 null（调用方按「格式无法识别」处理）。
 */
export function normalizeEditsView(raw) {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) return null;
  const current = strMap(raw.current, EDIT_FIELD_KEYS);
  const hasBase = raw.base && typeof raw.base === "object" && !Array.isArray(raw.base);
  const base = hasBase ? strMap(raw.base, EDIT_FIELD_KEYS) : null;
  const edits = (Array.isArray(raw.edits) ? raw.edits : []).map(normalizeEdit).filter((e) => e.id);
  const totalRaw = Number(raw.total);
  const total = Number.isFinite(totalRaw) && totalRaw > edits.length ? Math.floor(totalRaw) : edits.length;
  return {
    module_id: idStr(raw.module_id),
    current,
    base,
    can_review: raw.can_review === true,
    can_vote_base: typeof raw.can_vote_base === "boolean" ? raw.can_vote_base : null,
    viewer_ok: typeof raw.viewer_ok === "boolean" ? raw.viewer_ok : null,
    blank_fields: boolMap(raw.blank_fields),
    total,
    vote_rule: normalizeVoteRule(raw.vote_rule),
    repo: normalizeRepoOverlay(raw.repo),
    edits,
  };
}

/** 一条待评议记录为什么不能投 / 现在该显示什么按钮。返回 "" 表示「能投」。 */
export function voteBlockReason({ authUsable, canReview, edit }) {
  if (!edit || edit.status !== "pending") return "closed";
  if (canReview) return "owner";
  if (!authUsable) return "auth";
  if (edit.can_vote === true) return "";
  if (edit.vote_block === "own") return "own";
  if (edit.vote_block === "level") return "level";
  if (edit.vote_block === "owner") return "owner";
  return "none";
}

/** 不能投票时的说明文案；能投时返回 ""。 */
export function voteBlockText(reason) {
  if (reason === "own") return "这是你自己的提案，不能给自己投票";
  if (reason === "level") return "酷安等级达到 Lv2 后才能参与评议";
  return "";
}

/** 「待评议」记录下面那行规则说明。 */
export function voteRuleSentence(rule) {
  const r = normalizeVoteRule(rule);
  return `认可/反对领先达到 ${r.margin} 票差额（至少 ${r.min} 票）自动生效或拒绝，满 ${r.deadline_days} 天按多数票结算`;
}

/** 修订记录状态标签。 */
export function editStatusLabel(status) {
  switch (status) {
    case "applied":
      return "已生效";
    case "pending":
      return "待评议";
    case "rejected":
      return "已拒绝";
    case "reverted":
      return "已撤销";
    default:
      return str(status);
  }
}

/** 社区自动裁决的附注（decided_by = community / community:expired / community:stale）。 */
export function decidedNote(edit) {
  if (!edit) return "";
  const by = edit.decided_by;
  const st = edit.status;
  if (by === "community") {
    return st === "applied" ? " · 社区投票通过" : st === "rejected" ? " · 社区投票否决" : "";
  }
  if (by === "community:expired") {
    if (st === "applied") return " · 评议期满，按多数票生效";
    if (st === "rejected") return " · 评议期满，未获通过（多数票不认可或无票）";
    return "";
  }
  if (by === "community:stale") return " · 过期提案（资料已被更新）";
  return "";
}

/**
 * 把 /edits 回的「当前生效值」里被社区叠加过的字段挑出来。
 * 与 Worker 的 applyMetaOverlayToModule 同口径：
 *  - 接口值等于 base ⇒ 这一格没被社区改过，跳过；
 *  - 索引里的值已经不是 base ⇒ 基础索引被上游更新了，让新事实胜出，不拿旧叠加压回去；
 *  - 否则就是「该把接口值盖到内存索引上」。
 * keys 默认全量（含 repoUrl，与 Worker 对齐）；需要把 repoUrl 交给更细的 planRepoOverlay 时可排除。
 */
export function planTextOverlay({ current, base, moduleValues, keys = EDIT_FIELD_KEYS }) {
  const plan = {};
  const cur = current && typeof current === "object" ? current : {};
  const m = moduleValues && typeof moduleValues === "object" ? moduleValues : {};
  for (const key of keys) {
    if (typeof cur[key] !== "string") continue;
    const to = cur[key];
    const from = typeof m[key] === "string" ? m[key] : "";
    if (from === to) continue;
    if (base && typeof base[key] === "string") {
      if (to === base[key]) continue;
      if (from !== base[key]) continue;
    }
    plan[key] = to;
  }
  return plan;
}

/**
 * 把仓库叠加（repo 对象：repoUrl + 校验时间戳 + 许可证 + tag/digest/覆盖最新）就地合并进内存模块对象。
 * 返回被改动的字段名数组；没有任何改动返回空数组。
 * 只有 base.repoUrl 仍与索引一致（或没有 base）时才叠 —— 与 Worker 的 baseStillMatches('repo') 对齐。
 */
export function planRepoOverlay({ repo, base, module }) {
  const changed = [];
  if (!repo || typeof repo !== "object" || !repo.repoUrl || !module || typeof module !== "object") return changed;
  const mRepo = str(module.repoUrl);
  const baseRepo = base && typeof base.repoUrl === "string" ? base.repoUrl : null;
  if (baseRepo !== null && repo.repoUrl !== baseRepo && mRepo !== baseRepo) return changed;
  if (mRepo !== repo.repoUrl) {
    module.repoUrl = repo.repoUrl;
    changed.push("repoUrl");
  }
  if (repo.repoVerified === true && module.repoVerified !== true) {
    module.repoVerified = true;
    changed.push("repoVerified");
  }
  if (repo.repoCheckedAt > 0 && Number(module.repoCheckedAt) !== repo.repoCheckedAt) {
    module.repoCheckedAt = repo.repoCheckedAt;
    changed.push("repoCheckedAt");
  }
  if (repo.repoLicense) {
    if (module.repoLicense !== repo.repoLicense) {
      module.repoLicense = repo.repoLicense;
      changed.push("repoLicense");
    }
  } else if ("repoLicense" in module) {
    delete module.repoLicense;
    changed.push("repoLicense");
  }
  let touchedVersions = false;
  if (repo.versionCode !== null && Array.isArray(module.versions)) {
    for (const v of module.versions) {
      if (!v || typeof v !== "object" || Number(v.versionCode) !== repo.versionCode) continue;
      if (repo.repoTag && v.repoTag !== repo.repoTag) {
        v.repoTag = repo.repoTag;
        touchedVersions = true;
      }
      if (repo.repoDigest && v.repoDigest !== repo.repoDigest) {
        v.repoDigest = repo.repoDigest;
        touchedVersions = true;
      }
    }
  }
  if (touchedVersions) changed.push("versions");
  if (typeof repo.repoCoversLatest === "boolean" && module.repoCoversLatest !== repo.repoCoversLatest) {
    module.repoCoversLatest = repo.repoCoversLatest;
    changed.push("repoCoversLatest");
  }
  return changed;
}

/** 评论/修改理由等「按字符（码点）计长度」：emoji 算 1 个字，与后端 [...str].length 同口径。 */
export function codePointLength(s) {
  return Array.from(String(s == null ? "" : s)).length;
}

/** 按码点截断（不把代理对切成半个字符）。 */
export function sliceCodePoints(s, max) {
  const arr = Array.from(String(s == null ? "" : s));
  const n = Math.max(0, Math.floor(Number(max) || 0));
  return arr.length <= n ? arr.join("") : arr.slice(0, n).join("");
}