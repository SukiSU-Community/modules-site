// 共建纯逻辑（public/scripts/coedit-model.js）的单元测试（P2-23）。
// 覆盖：/edits 响应整形（畸形/缺字段）、投票分流、叠加进内存索引（文本七字段 + repo 叠加）、
// 纯字符串裁决文案、按码点计数。运行：node --test tools/coedit-model.test.mjs
import test from "node:test";
import assert from "node:assert/strict";
import {
  EDIT_FIELD_KEYS,
  EDIT_VOTE_RULE_FALLBACK,
  EDIT_STATUSES,
  normalizeVoteRule,
  normalizeEdit,
  normalizeRepoOverlay,
  normalizeEditsView,
  voteBlockReason,
  voteBlockText,
  voteRuleSentence,
  editStatusLabel,
  decidedNote,
  planTextOverlay,
  planRepoOverlay,
  codePointLength,
  sliceCodePoints,
} from "../public/scripts/coedit-model.js";

test("字段清单与 Worker 的 EDITABLE_FIELDS 对齐（七格，含 repoUrl）", () => {
  assert.deepEqual([...EDIT_FIELD_KEYS], [
    "description",
    "author",
    "authorCoolapkUrl",
    "authorGithubUrl",
    "name",
    "source",
    "repoUrl",
  ]);
  assert.deepEqual([...EDIT_STATUSES], ["applied", "pending", "rejected", "reverted"]);
  assert.deepEqual({ ...EDIT_VOTE_RULE_FALLBACK }, { min: 3, margin: 3, deadline_days: 4 });
});

test("normalizeVoteRule：非法/缺字段一律落回兜底，NaN 不进文案", () => {
  assert.deepEqual(normalizeVoteRule(null), { min: 3, margin: 3, deadline_days: 4 });
  assert.deepEqual(normalizeVoteRule("oops"), { min: 3, margin: 3, deadline_days: 4 });
  assert.deepEqual(normalizeVoteRule({ min: "x", margin: NaN, deadline_days: Infinity }), {
    min: 3,
    margin: 3,
    deadline_days: 4,
  });
  assert.deepEqual(normalizeVoteRule({ min: 2, margin: 1, deadline_days: 7 }), {
    min: 2,
    margin: 1,
    deadline_days: 7,
  });
});

test("normalizeEdit：缺什么补什么，votes 一定非负、my_vote 只认 yes/no、can_vote 一定是布尔", () => {
  const e = normalizeEdit({
    id: 12,
    status: "pending",
    votes: { yes: "4", no: -2 },
    my_vote: "maybe",
    can_vote: 1,
    created_at: "1700000000000",
  });
  assert.equal(e.id, "12");
  assert.equal(e.status, "pending");
  assert.deepEqual(e.votes, { yes: 4, no: 0 });
  assert.equal(e.my_vote, "");
  assert.equal(e.can_vote, false);
  assert.equal(e.created_at, 1700000000000);
  assert.equal(e.decided_by, "");
  assert.equal(e.new_value, "");
  // 未知状态原样保留而不是被吞成空串
  assert.equal(normalizeEdit({ id: "x", status: "weird" }).status, "weird");
  assert.equal(normalizeEdit(null).votes.yes, 0);
});

test("normalizeRepoOverlay：无 repoUrl 返回 null；versionCode 非法归 null；布尔只认 true", () => {
  assert.equal(normalizeRepoOverlay(null), null);
  assert.equal(normalizeRepoOverlay({ repoUrl: "  " }), null);
  const repo = normalizeRepoOverlay({
    repoUrl: " https://github.com/o/r ",
    repoVerified: "yes",
    repoCheckedAt: "1700000000000",
    repoLicense: " GPL-3.0 ",
    repoTag: " v1 ",
    repoDigest: " abc ",
    versionCode: "12",
    repoCoversLatest: true,
  });
  assert.deepEqual(repo, {
    repoUrl: "https://github.com/o/r",
    repoVerified: false,
    repoCheckedAt: 1700000000000,
    repoLicense: "GPL-3.0",
    repoTag: "v1",
    repoDigest: "abc",
    versionCode: 12,
    repoCoversLatest: true,
  });
  assert.equal(normalizeRepoOverlay({ repoUrl: "https://github.com/o/r", versionCode: "x" }).versionCode, null);
});

test("normalizeEditsView：不是对象返回 null；畸形响应也能给出全部键（页面不再读 undefined）", () => {
  assert.equal(normalizeEditsView(null), null);
  assert.equal(normalizeEditsView([]), null);
  assert.equal(normalizeEditsView("x"), null);
  const v = normalizeEditsView({
    module_id: 7,
    current: { name: "新名", evil: "x" },
    base: "not-an-object",
    can_review: "true",
    can_vote_base: true,
    viewer_ok: false,
    blank_fields: { description: true, author: "x" },
    total: 9,
    vote_rule: { min: 2 },
    repo: { repoUrl: "https://github.com/o/r", repoVerified: true, repoCoversLatest: true },
    edits: [{ id: "a", status: "pending", votes: { yes: 1, no: 0 }, can_vote: true }, { status: "pending" }, null],
  });
  assert.equal(v.module_id, "7");
  assert.deepEqual(v.current, { name: "新名" });
  assert.equal(v.base, null);
  assert.equal(v.can_review, false);
  assert.equal(v.can_vote_base, true);
  assert.equal(v.viewer_ok, false);
  assert.deepEqual(v.blank_fields, { description: true });
  // total 不得小于本页条数，也不吞掉「还有更多」的更大值
  assert.equal(v.total, 9);
  assert.deepEqual(v.vote_rule, { min: 2, margin: 3, deadline_days: 4 });
  assert.equal(v.repo.repoUrl, "https://github.com/o/r");
  // 没有 id 的记录丢掉（不可渲染、不可投票）
  assert.equal(v.edits.length, 1);
  assert.equal(v.edits[0].id, "a");
  const small = normalizeEditsView({ edits: [{ id: "a" }, { id: "b" }], total: 1 });
  assert.equal(small.total, 2);
  assert.equal(small.repo, null);
});

test("voteBlockReason：按「是否登录 / 是否归属人 / 记录状态 / can_vote / vote_block」分流", () => {
  const pending = (over = {}) => normalizeEdit({ id: "e", status: "pending", ...over });
  assert.equal(voteBlockReason({ authUsable: true, canReview: false, edit: pending({ can_vote: true }) }), "");
  assert.equal(voteBlockReason({ authUsable: true, canReview: false, edit: pending({ can_vote: true, my_vote: "yes" }) }), "");
  assert.equal(voteBlockReason({ authUsable: true, canReview: false, edit: pending({ vote_block: "own" }) }), "own");
  assert.equal(voteBlockReason({ authUsable: true, canReview: false, edit: pending({ vote_block: "level" }) }), "level");
  assert.equal(voteBlockReason({ authUsable: true, canReview: false, edit: pending({ vote_block: "owner" }) }), "owner");
  assert.equal(voteBlockReason({ authUsable: true, canReview: false, edit: pending({}) }), "none");
  assert.equal(voteBlockReason({ authUsable: false, canReview: false, edit: pending({}) }), "auth");
  // 归属人看自己的记录（can_review）：任何状态都不出投票按钮，也不请他去登录
  assert.equal(voteBlockReason({ authUsable: false, canReview: true, edit: pending({}) }), "owner");
  // 非 pending（已生效 / 拒绝 / 撤销）：没人再能投
  for (const st of ["applied", "rejected", "reverted"]) {
    assert.equal(voteBlockReason({ authUsable: true, canReview: false, edit: normalizeEdit({ id: "e", status: st, can_vote: true }) }), "closed");
  }
  assert.equal(voteBlockReason({ authUsable: true, canReview: false, edit: null }), "closed");
  assert.equal(voteBlockText("own"), "这是你自己的提案，不能给自己投票");
  assert.equal(voteBlockText("level"), "酷安等级达到 Lv2 后才能参与评议");
  assert.equal(voteBlockText("owner"), "");
  assert.equal(voteBlockText("closed"), "");
  assert.equal(voteBlockText(""), "");
});

test("裁决文案：状态标签、规则说明与社区自动裁决附注", () => {
  assert.equal(editStatusLabel("applied"), "已生效");
  assert.equal(editStatusLabel("pending"), "待评议");
  assert.equal(editStatusLabel("rejected"), "已拒绝");
  assert.equal(editStatusLabel("reverted"), "已撤销");
  assert.equal(editStatusLabel("other"), "other");
  assert.equal(
    voteRuleSentence({ min: 3, margin: 3, deadline_days: 4 }),
    "认可/反对领先达到 3 票差额（至少 3 票）自动生效或拒绝，满 4 天按多数票结算"
  );
  assert.match(voteRuleSentence(undefined), /领先达到 3 票差额（至少 3 票）/);
  assert.equal(decidedNote({ decided_by: "community", status: "applied" }), " · 社区投票通过");
  assert.equal(decidedNote({ decided_by: "community", status: "rejected" }), " · 社区投票否决");
  assert.equal(decidedNote({ decided_by: "community", status: "pending" }), "");
  assert.equal(decidedNote({ decided_by: "community:expired", status: "applied" }), " · 评议期满，按多数票生效");
  assert.equal(
    decidedNote({ decided_by: "community:expired", status: "rejected" }),
    " · 评议期满，未获通过（多数票不认可或无票）"
  );
  assert.equal(decidedNote({ decided_by: "community:stale", status: "rejected" }), " · 过期提案（资料已被更新）");
  assert.equal(decidedNote({ decided_by: "owner", status: "applied" }), "");
  assert.equal(decidedNote(null), "");
});

test("planTextOverlay：与 Worker 叠加口径一致（含 repoUrl；没改 / 上游已更新 / 索引已同值都不叠）", () => {
  const base = { name: "旧名", author: "旧作者", repoUrl: "https://github.com/o/old" };
  // 社区把 name 改了、author 没改；repoUrl 也改了 —— 默认 keys 含 repoUrl，全部叠上
  const current = { name: "新名", author: "旧作者", repoUrl: "https://github.com/o/new" };
  const mod = { name: "旧名", author: "旧作者", repoUrl: "https://github.com/o/old" };
  assert.deepEqual(planTextOverlay({ current, base, moduleValues: mod }), {
    name: "新名",
    repoUrl: "https://github.com/o/new",
  });
  // 索引已被上游改成别的：让新事实胜出
  const modUpstream = { name: "上游新名", author: "旧作者", repoUrl: "https://github.com/o/old" };
  assert.deepEqual(planTextOverlay({ current, base, moduleValues: modUpstream }), {
    repoUrl: "https://github.com/o/new",
  });
  // 内存索引已经是叠后值：无需再改
  assert.deepEqual(planTextOverlay({ current, base, moduleValues: { ...current } }), {});
  // 接口给的 current 与 base 相同：那一格没被社区改过
  assert.deepEqual(
    planTextOverlay({ current: { name: "旧名" }, base: { name: "旧名" }, moduleValues: { name: "旧名" } }),
    {}
  );
  // 可以排除 repoUrl，交给 planRepoOverlay 处理
  assert.deepEqual(
    planTextOverlay({ current, base, moduleValues: mod, keys: ["name", "author"] }),
    { name: "新名" }
  );
  // 没有 base（老索引项 / 后端未回）：只要 current 与内存值不同就叠
  assert.deepEqual(planTextOverlay({ current: { description: "新描述" }, base: null, moduleValues: { description: "" }, keys: ["description"] }), {
    description: "新描述",
  });
});

test("planRepoOverlay：就地改 repoUrl/校验状态/许可证/版本 tag 与 digest/覆盖最新，返回改动清单", () => {
  const base = { repoUrl: "https://github.com/o/old" };
  const mod = {
    repoUrl: "https://github.com/o/old",
    repoVerified: false,
    repoLicense: "MIT",
    versions: [
      { versionCode: 10, repoTag: "v1", repoDigest: "aaa" },
      { versionCode: 11, repoTag: "v1", repoDigest: "aaa" },
    ],
  };
  const repo = normalizeRepoOverlay({
    repoUrl: "https://github.com/o/new",
    repoVerified: true,
    repoCheckedAt: 1700000000000,
    repoLicense: "",
    repoTag: "v2",
    repoDigest: "bbb",
    versionCode: 11,
    repoCoversLatest: true,
  });
  const changed = planRepoOverlay({ repo, base, module: mod });
  assert.equal(mod.repoUrl, "https://github.com/o/new");
  assert.equal(mod.repoVerified, true);
  assert.equal(mod.repoCheckedAt, 1700000000000);
  assert.equal("repoLicense" in mod, false, "叠加层没有许可证时要删掉旧值，不能留着误导");
  assert.equal(mod.repoCoversLatest, true);
  assert.deepEqual(mod.versions[0], { versionCode: 10, repoTag: "v1", repoDigest: "aaa" });
  assert.deepEqual(mod.versions[1], { versionCode: 11, repoTag: "v2", repoDigest: "bbb" });
  assert.deepEqual(checkSet(changed), checkSet(["repoUrl", "repoVerified", "repoCheckedAt", "repoLicense", "versions", "repoCoversLatest"]));

  // 幂等：再叠一次没有任何改动
  assert.deepEqual(planRepoOverlay({ repo, base: { repoUrl: "https://github.com/o/new" }, module: mod }), []);

  // 基础索引已被上游更新（既不是 base 也不是叠加值）：旧仓库叠加让位，一格都不动
  const modUpstream = { repoUrl: "https://github.com/o/upstream", repoVerified: false };
  assert.deepEqual(planRepoOverlay({ repo, base, module: modUpstream }), []);
  assert.equal(modUpstream.repoUrl, "https://github.com/o/upstream");

  // 没有 base：直接把 repoUrl 叠上去
  const modNoBase = { repoUrl: "https://github.com/o/old", repoVerified: false };
  assert.deepEqual(planRepoOverlay({ repo, base: null, module: modNoBase }), ["repoUrl", "repoVerified", "repoCheckedAt", "repoCoversLatest"]);
  assert.equal(modNoBase.repoUrl, "https://github.com/o/new");
  // repo 为空 / 模块为空：安全返回空数组
  assert.deepEqual(planRepoOverlay({ repo: null, base, module: mod }), []);
  assert.deepEqual(planRepoOverlay({ repo, base, module: null }), []);
});

function checkSet(arr) {
  return [...arr].sort();
}

test("codePointLength / sliceCodePoints：emoji 按 1 个字算，截断不切半个代理对", () => {
  assert.equal(codePointLength("a😀b"), 3);
  assert.equal("a😀b".length, 4, "UTF-16 码元确实是 4 —— 所以必须用码点计数");
  assert.equal(codePointLength(null), 0);
  assert.equal(codePointLength(undefined), 0);
  assert.equal(sliceCodePoints("a😀b", 2), "a😀");
  assert.equal(sliceCodePoints("a😀b", 10), "a😀b");
  assert.equal(sliceCodePoints("a😀b", 0), "");
  assert.equal(sliceCodePoints(null, 3), "");
});