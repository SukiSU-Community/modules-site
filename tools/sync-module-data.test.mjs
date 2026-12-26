import test from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { mkdtemp, mkdir, readFile, readdir, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { syncModuleData, safePubRel } from "./sync-module-data.mjs";

const EVIDENCE_FILE = `evidence/${"a".repeat(64)}.json`;
const OTHER_EVIDENCE_FILE = `evidence/${"b".repeat(64)}.json`;
const RAW_BASE = "https://raw.test/modules-repo/main";
const MIRROR_BASE = "https://mirror.test/gh/modules-repo@main";

function sha256(buf) {
  return createHash("sha256").update(buf).digest("hex");
}

function jsonBytes(value) {
  return Buffer.from(`${JSON.stringify(value, null, 2)}\n`, "utf8");
}

/**
 * 构造一个 mockFetch：
 *  - dispositions / evidence 由 opts 提供；
 *  - pubFiles 是 { "<pub 相对路径>": Buffer|string|object }，自动生成 manifest.json；
 *  - rawFailures 可让指定后缀在 raw 上失败（用于测镜像兜底）。
 */
function mockFetch(opts = {}) {
  const calls = [];
  const pathOf = (url) => {
    try {
      return new URL(String(url)).pathname;
    } catch {
      return String(url);
    }
  };
  const pubBytes = {};
  for (const [rel, value] of Object.entries(opts.pubFiles || {})) {
    pubBytes[rel] = Buffer.isBuffer(value)
      ? value
      : typeof value === "string"
        ? Buffer.from(value, "utf8")
        : jsonBytes(value);
  }
  const files = {};
  for (const [rel, buf] of Object.entries(pubBytes)) {
    files[`json/pub/${rel}`] = { sha256: sha256(buf), bytes: buf.length };
  }
  const manifest = { v: 1, at: "2026-12-26T00:00:00.000Z", files };
  const manifestBuf = jsonBytes(manifest);

  const fetchImpl = async (url, init) => {
    calls.push(String(url));
    const path = pathOf(url);
    const isMirror = String(url).startsWith(MIRROR_BASE);
    const pick = (value) => {
      if (value instanceof Response) return value;
      if (typeof value === "function") return pick(value(url, init));
      if (Buffer.isBuffer(value)) {
        return new Response(new Uint8Array(value), { status: 200, headers: { "content-type": "application/json" } });
      }
      return new Response(JSON.stringify(value), { status: 200, headers: { "content-type": "application/json" } });
    };
    const fail = (status = 500) => new Response("upstream down", { status });

    // manifestFail：raw 与镜像都失败，用于验证全源失败保留旧文件。
    if (path.endsWith("/json/pub/manifest.json") && opts.manifestFail) {
      return fail(500);
    }
    if (path.endsWith("/json/pub/manifest.json")) return pick(manifestBuf);
    if (path.endsWith("/json/dispositions.json")) return pick(opts.dispositions ?? { dispositions: [] });
    for (const [file, payload] of Object.entries(opts.evidence || {})) {
      if (path.endsWith(`/${file}`)) return pick(payload);
    }
    // pub 文件：按 json/pub/<rel> 后缀匹配（manifest 已在上面处理）。
    for (const [rel, buf] of Object.entries(pubBytes)) {
      if (path.endsWith(`/json/pub/${rel}`)) {
        if (!isMirror && opts.rawPubFail === rel) return fail(502);
        return pick(buf);
      }
    }
    return new Response("not found", { status: 404 });
  };
  return { fetchImpl, calls, manifest, manifestBuf, pubBytes };
}

async function listRelative(dir, prefix = "") {
  const out = [];
  for (const ent of await readdir(dir, { withFileTypes: true })) {
    const rel = prefix ? `${prefix}/${ent.name}` : ent.name;
    if (ent.isDirectory()) out.push(...(await listRelative(join(dir, ent.name), rel)));
    else out.push(rel);
  }
  return out.sort();
}

const basePubFiles = () => ({
  "index.json": Buffer.from('{"name":"demo","modules":[{"id":"demo","versions":[{"versionCode":1}]}]}', "utf8"),
  "ownership.json": {
    v: 1,
    at: "2026-12-26T00:00:00.000Z",
    owners: { demo: { uid: "10001", at: 1 } },
    mine: { "10001": ["demo"] },
    subs: { "10001": [{ id: "demo", versionCode: 2, pr: 12, at: 1766700000000 }] },
  },
  "mine.json": {
    v: 1,
    at: "2026-12-26T00:00:00.000Z",
    mine: { "10001": ["demo"] },
    subs: { "10001": [{ id: "demo", versionCode: 2, pr: 12, at: 1766700000000 }] },
  },
  "progress.json": { v: 1, at: "x", items: { "demo:2": { stage: "pr_open", pr: 12 } } },
  "reports.json": {
    v: 1,
    at: "x",
    available: true,
    schema: "sukisu-report-queue-v1",
    by: "ledger-cron",
    artifacts: 0,
    reports: 0,
  },
  "comments/demo.json": { v: 1, at: "x", module_id: "demo", ok: true, total: 0, comments: [], next_cursor: "", truncated: false },
  "edits/demo.json": { v: 1, at: "x", module_id: "demo", ok: true, current: {}, base: {}, total: 0, vote_rule: {}, edits: [] },
});

test("safePubRel 只放行白名单内的 pub 相对路径，拒绝穿越与越界", () => {
  assert.equal(safePubRel("json/pub/index.json"), "index.json");
  assert.equal(safePubRel("json/pub/comments/com.foo.json"), "comments/com.foo.json");
  assert.equal(safePubRel("json/pub/ownership/owners-a.json"), "ownership/owners-a.json");
  assert.equal(safePubRel("json/pub/ownership.json"), "ownership.json");
  for (const bad of [
    "json/pub/../evil.json",
    "json/pub/comments/../x.json",
    "json/pub/outside.json",
    "other/index.json",
    "json/pub/comments/sub/x.json",
    "json/pub/evil.txt",
    "json/pub/comments/..\\x.json",
    "",
  ]) {
    assert.equal(safePubRel(bad), null, `应当拒绝：${bad}`);
  }
});

test("syncModuleData 按 manifest sha256 增量同步 pub、复制 index、同步公示证据并清理清单外文件", async () => {
  const dir = await mkdtemp(join(tmpdir(), "module-data-"));
  const outDir = join(dir, "data");
  await mkdir(join(outDir, "evidence"), { recursive: true });
  await mkdir(join(outDir, "pub", "comments"), { recursive: true });
  await mkdir(join(outDir, "pub", "legacy-dir"), { recursive: true });
  // 旧证据 + 旧 pub 文件（清单里没有，应被清理）。
  await writeFile(join(outDir, "evidence", `${"c".repeat(64)}.json`), "{}\n", "utf8");
  await writeFile(join(outDir, "pub", "stale.json"), "{}\n", "utf8");
  await writeFile(join(outDir, "pub", "comments", "gone.json"), "{}\n", "utf8");
  await writeFile(join(outDir, "pub", "legacy-dir", "old.json"), "{}\n", "utf8");

  const dispositions = {
    schema: "sukisu-dispositions-v2",
    dispositions: [{ kind: "revoke", id: "demo", evidence: [{ file: EVIDENCE_FILE, pr: 1 }] }],
  };
  const evidence = { [EVIDENCE_FILE]: { schema: "evidence", at: "2026-12-24T00:00:00Z" } };
  const pubFiles = basePubFiles();
  const mock = mockFetch({ dispositions, evidence, pubFiles });

  const first = await syncModuleData({
    rawBase: RAW_BASE,
    mirrors: [],
    outDir,
    fetchImpl: mock.fetchImpl,
    log: () => {},
  });
  assert.equal(first.pubFiles, Object.keys(pubFiles).length);
  assert.equal(first.pubUpdated, Object.keys(pubFiles).length);
  assert.equal(first.pubUnchanged, 0);
  assert.equal(first.pubPruned, 3); // stale.json + comments/gone.json + legacy-dir/old.json
  assert.equal(first.indexUpdated, true);
  assert.equal(first.dispositionsUpdated, true);
  assert.equal(first.evidenceUpdated, 1);
  assert.equal(first.evidencePruned, 1);

  // index.json 必须与 pub/index.json 字节一致（原样落盘，不重新序列化）。
  const indexOnDisk = await readFile(join(outDir, "index.json"));
  assert.ok(indexOnDisk.equals(pubFiles["index.json"]));
  assert.deepEqual(
    JSON.parse(await readFile(join(outDir, "pub", "ownership.json"), "utf8")),
    pubFiles["ownership.json"]
  );
  assert.deepEqual(
    JSON.parse(await readFile(join(outDir, "pub", "comments", "demo.json"), "utf8")),
    pubFiles["comments/demo.json"]
  );
  assert.deepEqual(JSON.parse(await readFile(join(outDir, "pub", "manifest.json"), "utf8")).v, 1);
  assert.deepEqual(await listRelative(join(outDir, "pub")), [
    "comments/demo.json",
    "edits/demo.json",
    "index.json",
    "manifest.json",
    "mine.json",
    "ownership.json",
    "progress.json",
    "reports.json",
  ]);
  assert.deepEqual(await listRelative(join(outDir, "evidence")), [`${"a".repeat(64)}.json`]);
  // 旧的空目录 legacy-dir 应被删掉。
  await assert.rejects(readdir(join(outDir, "pub", "legacy-dir")));

  // 第二次运行：全部命中 sha256，不重写、不清理；index 也不变。
  const second = await syncModuleData({
    rawBase: RAW_BASE,
    mirrors: [],
    outDir,
    fetchImpl: mock.fetchImpl,
    log: () => {},
  });
  assert.equal(second.pubUpdated, 0);
  assert.equal(second.pubUnchanged, Object.keys(pubFiles).length);
  assert.equal(second.pubPruned, 0);
  assert.equal(second.indexUpdated, false);
  assert.equal(second.dispositionsUpdated, false);
  assert.equal(second.evidenceUpdated, 0);
  assert.equal(second.evidenceUnchanged, 1);

  await rm(dir, { recursive: true, force: true });
});

test("ownership 分片文件也在 manifest 清单内，随增量同步落盘", async () => {
  const dir = await mkdtemp(join(tmpdir(), "module-data-shard-"));
  const outDir = join(dir, "data");
  const pubFiles = {
    "index.json": jsonBytes({ modules: [] }),
    "ownership.json": jsonBytes({
      v: 1,
      at: "x",
      sharded: true,
      shards: [
        { path: "json/pub/ownership/owners-a.json", kind: "owners", prefix: "a", chunk: 0 },
        { path: "json/pub/ownership/mine-1.json", kind: "mine", prefix: "1", chunk: 0 },
      ],
    }),
    "ownership/owners-a.json": jsonBytes({ v: 1, kind: "owners", prefix: "a", owners: { demo: { uid: "1" } } }),
    "ownership/mine-1.json": jsonBytes({ v: 1, kind: "mine", prefix: "1", mine: { "10001": ["demo"] } }),
  };
  const mock = mockFetch({ pubFiles });
  const summary = await syncModuleData({ rawBase: RAW_BASE, mirrors: [], outDir, fetchImpl: mock.fetchImpl, log: () => {} });
  assert.equal(summary.pubUpdated, 4);
  assert.deepEqual(
    JSON.parse(await readFile(join(outDir, "pub", "ownership", "owners-a.json"), "utf8")).owners.demo.uid,
    "1"
  );
  await rm(dir, { recursive: true, force: true });
});

test("manifest 拉取失败（含镜像全部失败）时保留旧 manifest 与旧文件", async () => {
  const dir = await mkdtemp(join(tmpdir(), "module-data-fail-manifest-"));
  const outDir = join(dir, "data");
  await mkdir(join(outDir, "pub"), { recursive: true });
  const oldManifest = '{"v":1,"old":true}\n';
  await writeFile(join(outDir, "pub", "manifest.json"), oldManifest, "utf8");
  await writeFile(join(outDir, "pub", "index.json"), '{"old":true}', "utf8");

  const mock = mockFetch({ manifestFail: true });
  await assert.rejects(
    () => syncModuleData({ rawBase: RAW_BASE, mirrors: [MIRROR_BASE], outDir, fetchImpl: mock.fetchImpl, log: () => {} }),
    /manifest\.json|公共投影清单/
  );
  assert.equal(await readFile(join(outDir, "pub", "manifest.json"), "utf8"), oldManifest);
  assert.equal(await readFile(join(outDir, "pub", "index.json"), "utf8"), '{"old":true}');
  // raw 与镜像都试过。
  assert.ok(mock.calls.some((u) => u.startsWith(`${RAW_BASE}/json/pub/manifest.json`)));
  assert.ok(mock.calls.some((u) => u.startsWith(`${MIRROR_BASE}/json/pub/manifest.json`)));

  await rm(dir, { recursive: true, force: true });
});

test("pub 文件 sha256 与 manifest 不符时中止且不覆盖任何目标文件", async () => {
  const dir = await mkdtemp(join(tmpdir(), "module-data-sha-"));
  const outDir = join(dir, "data");
  await mkdir(join(outDir, "pub"), { recursive: true });
  await writeFile(join(outDir, "pub", "manifest.json"), '{"v":1,"old":true}\n', "utf8");
  const pubFiles = basePubFiles();
  const mock = mockFetch({ pubFiles });
  // 篡改服务端返回的 ownership 内容（manifest 里的 sha 仍是原值）。
  const realFetch = mock.fetchImpl;
  const tampered = async (url, init) => {
    const res = await realFetch(url, init);
    if (String(url).endsWith("/json/pub/ownership.json")) {
      return new Response(JSON.stringify({ v: 1, tampered: true }), { status: 200 });
    }
    return res;
  };
  await assert.rejects(
    () =>
      syncModuleData({
        rawBase: RAW_BASE,
        mirrors: [],
        outDir,
        fetchImpl: tampered,
        log: () => {},
        pubRetryDelayMs: 0,
      }),
    /sha256\/bytes/
  );
  assert.equal(await readFile(join(outDir, "pub", "manifest.json"), "utf8"), '{"v":1,"old":true}\n');
  // ownership.json 不应被写入（下载在内存校验，全部通过后才落盘）。
  await assert.rejects(readFile(join(outDir, "pub", "ownership.json")));
  await rm(dir, { recursive: true, force: true });
});

test("pub-export 合并瞬间 manifest 与文件跨版本：自动重拉 manifest 并成功同步", async () => {
  const dir = await mkdtemp(join(tmpdir(), "module-data-race-"));
  const outDir = join(dir, "data");
  const indexV1 = jsonBytes({ modules: [{ id: "demo", v: 1 }] });
  const reportsV1 = jsonBytes({ reports: 1 });
  const reportsV2 = jsonBytes({ reports: 2 });
  const manifestOf = (reportsBuf) => {
    const files = {
      "json/pub/index.json": { sha256: sha256(indexV1), bytes: indexV1.length },
      "json/pub/reports.json": { sha256: sha256(reportsBuf), bytes: reportsBuf.length },
    };
    return jsonBytes({ v: 1, at: "2026-12-26T00:00:00.000Z", files });
  };
  const manifestV1 = manifestOf(reportsV1);
  const manifestV2 = manifestOf(reportsV2);
  let manifestCalls = 0;
  const fetchImpl = async (url) => {
    const path = new URL(String(url)).pathname;
    if (path.endsWith("/json/dispositions.json")) {
      return new Response(JSON.stringify({ dispositions: [] }), { status: 200 });
    }
    if (path.endsWith("/json/pub/manifest.json")) {
      manifestCalls += 1;
      // 第一次读到旧清单，但同一轮里 reports.json 已经换成新提交的字节（跨提交竞态）。
      return new Response(manifestCalls === 1 ? manifestV1 : manifestV2, { status: 200 });
    }
    if (path.endsWith("/json/pub/index.json")) return new Response(indexV1, { status: 200 });
    if (path.endsWith("/json/pub/reports.json")) return new Response(reportsV2, { status: 200 });
    return new Response("not found", { status: 404 });
  };
  const summary = await syncModuleData({
    rawBase: RAW_BASE,
    mirrors: [],
    outDir,
    fetchImpl,
    log: () => {},
    pubRetryDelayMs: 0,
  });
  assert.equal(manifestCalls, 2, "第一轮校验失败后应重拉 manifest");
  assert.equal(summary.pubUpdated, 2);
  assert.deepEqual(JSON.parse(await readFile(join(outDir, "pub", "reports.json"), "utf8")), { reports: 2 });
  assert.deepEqual(JSON.parse(await readFile(join(outDir, "pub", "manifest.json"), "utf8")).files["json/pub/reports.json"].sha256, sha256(reportsV2));
  await rm(dir, { recursive: true, force: true });
});

test("pub-export 合并瞬间新文件尚未全镜像可见（首次下载 404）：重拉 manifest 后成功", async () => {
  const dir = await mkdtemp(join(tmpdir(), "module-data-404-race-"));
  const outDir = join(dir, "data");
  const indexBuf = jsonBytes({ modules: [] });
  const reportsBuf = jsonBytes({ reports: 3 });
  const manifestBuf = jsonBytes({
    v: 1,
    at: "2026-12-26T00:00:00.000Z",
    files: {
      "json/pub/index.json": { sha256: sha256(indexBuf), bytes: indexBuf.length },
      "json/pub/reports.json": { sha256: sha256(reportsBuf), bytes: reportsBuf.length },
    },
  });
  let manifestCalls = 0;
  let reportCalls = 0;
  const fetchImpl = async (url) => {
    const path = new URL(String(url)).pathname;
    if (path.endsWith("/json/dispositions.json")) {
      return new Response(JSON.stringify({ dispositions: [] }), { status: 200 });
    }
    if (path.endsWith("/json/pub/manifest.json")) {
      manifestCalls += 1;
      return new Response(manifestBuf, { status: 200 });
    }
    if (path.endsWith("/json/pub/index.json")) return new Response(indexBuf, { status: 200 });
    if (path.endsWith("/json/pub/reports.json")) {
      reportCalls += 1;
      return reportCalls === 1 ? new Response("not yet", { status: 404 }) : new Response(reportsBuf, { status: 200 });
    }
    return new Response("not found", { status: 404 });
  };
  const summary = await syncModuleData({
    rawBase: RAW_BASE,
    mirrors: [],
    outDir,
    fetchImpl,
    log: () => {},
    pubRetryDelayMs: 0,
  });
  assert.equal(manifestCalls, 2);
  assert.equal(reportCalls, 2);
  assert.equal(summary.pubUpdated, 2);
  await rm(dir, { recursive: true, force: true });
});

test("raw 失败时自动走 jsDelivr 镜像兜底", async () => {
  const dir = await mkdtemp(join(tmpdir(), "module-data-mirror-"));
  const outDir = join(dir, "data");
  const pubFiles = { "index.json": jsonBytes({ modules: [] }) };
  const mock = mockFetch({ pubFiles, rawPubFail: "index.json" });
  const summary = await syncModuleData({
    rawBase: RAW_BASE,
    mirrors: [MIRROR_BASE],
    outDir,
    fetchImpl: mock.fetchImpl,
    log: () => {},
  });
  assert.equal(summary.pubUpdated, 1);
  assert.ok(mock.calls.some((u) => u.startsWith(`${RAW_BASE}/json/pub/index.json`)));
  assert.ok(mock.calls.some((u) => u.startsWith(`${MIRROR_BASE}/json/pub/index.json`)));
  await rm(dir, { recursive: true, force: true });
});

test("处置公示或证据失败时保留现有静态文件，且不进入 pub 写入", async () => {
  const dir = await mkdtemp(join(tmpdir(), "module-data-fail-disp-"));
  const outDir = join(dir, "data");
  await mkdir(join(outDir, "pub"), { recursive: true });
  const oldIndex = '{"old":true}\n';
  await writeFile(join(outDir, "index.json"), oldIndex, "utf8");

  const bad = mockFetch({
    dispositions: { dispositions: [{ evidence: [{ file: "../evil.json" }] }] },
    pubFiles: basePubFiles(),
  });
  await assert.rejects(
    () => syncModuleData({ rawBase: RAW_BASE, mirrors: [], outDir, fetchImpl: bad.fetchImpl, log: () => {} }),
    /证据文件名不合规范/
  );
  assert.equal(await readFile(join(outDir, "index.json"), "utf8"), oldIndex);
  await assert.rejects(readFile(join(outDir, "pub", "manifest.json")));

  const missingEvidence = mockFetch({
    dispositions: { dispositions: [{ kind: "revoke", id: "x", evidence: [{ file: OTHER_EVIDENCE_FILE }] }] },
    evidence: {},
    pubFiles: basePubFiles(),
  });
  await assert.rejects(
    () => syncModuleData({ rawBase: RAW_BASE, mirrors: [], outDir, fetchImpl: missingEvidence.fetchImpl, log: () => {} }),
    /证据 evidence\/.+ 返回 HTTP 404/
  );
  assert.equal(await readFile(join(outDir, "index.json"), "utf8"), oldIndex);

  await rm(dir, { recursive: true, force: true });
});
