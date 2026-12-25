import test from "node:test";
import assert from "node:assert/strict";
import { mkdtemp, mkdir, readFile, readdir, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { syncModuleData } from "./sync-module-data.mjs";

const EVIDENCE_FILE = `evidence/${"a".repeat(64)}.json`;
const OTHER_EVIDENCE_FILE = `evidence/${"b".repeat(64)}.json`;

function mockFetch({ modules, index, dispositions, evidence }) {
  const calls = [];
  const pathOf = (url) => {
    try {
      return new URL(String(url)).pathname;
    } catch {
      return String(url);
    }
  };
  const fetchImpl = async (url, init) => {
    calls.push(String(url));
    const path = pathOf(url);
    const pick = (value) => {
      if (value instanceof Response) return value;
      if (typeof value === "function") return pick(value(url, init));
      return new Response(JSON.stringify(value), { status: 200 });
    };
    if (path.endsWith("/json/modules.json")) {
      return pick(modules ?? { lastUpdate: 123, modules: [] });
    }
    if (path.endsWith("/index.json")) {
      return pick(index);
    }
    if (path.endsWith("/json/dispositions.json")) {
      return pick(dispositions);
    }
    for (const [file, payload] of Object.entries(evidence || {})) {
      if (path.endsWith(`/${file}`)) return pick(payload);
    }
    return new Response("not found", { status: 404 });
  };
  return { fetchImpl, calls };
}

test("syncModuleData 把索引、公示与证据写成静态 JSON，重复运行不重写，并清理不再引用的证据", async () => {
  const dir = await mkdtemp(join(tmpdir(), "module-data-"));
  const outDir = join(dir, "data");
  await mkdir(join(outDir, "evidence"), { recursive: true });
  await writeFile(join(outDir, "evidence", `${"c".repeat(64)}.json`), "{}\n", "utf8");

  const index = {
    name: "SukiSU-Ultra Modules",
    lastUpdate: 123,
    modules: [{ id: "demo", likes: 2, comments: 1 }],
  };
  const dispositions = {
    schema: "sukisu-dispositions-v2",
    dispositions: [
      { kind: "revoke", id: "demo", evidence: [{ file: EVIDENCE_FILE, pr: 1 }] },
    ],
  };
  const evidence = { [EVIDENCE_FILE]: { schema: "evidence", at: "2026-12-24T00:00:00Z" } };
  const { fetchImpl, calls } = mockFetch({ index, dispositions, evidence });

  const first = await syncModuleData({
    workerBase: "https://worker.test/",
    rawBase: "https://raw.test/modules-repo/main/",
    outDir,
    fetchImpl,
    log: () => {},
  });
  assert.deepEqual(first, {
    indexUpdated: true,
    dispositionsUpdated: true,
    evidenceUpdated: 1,
    evidenceUnchanged: 0,
    evidencePruned: 1,
  });
  assert.ok(calls.some((u) => u.startsWith("https://worker.test/index.json?")));
  assert.ok(calls.some((u) => u === "https://raw.test/modules-repo/main/json/modules.json"));
  assert.ok(calls.some((u) => u === "https://raw.test/modules-repo/main/json/dispositions.json"));
  assert.ok(calls.some((u) => u === `https://raw.test/modules-repo/main/${EVIDENCE_FILE}`));

  assert.deepEqual(JSON.parse(await readFile(join(outDir, "index.json"), "utf8")), index);
  assert.deepEqual(JSON.parse(await readFile(join(outDir, "dispositions.json"), "utf8")), dispositions);
  assert.deepEqual(JSON.parse(await readFile(join(outDir, EVIDENCE_FILE), "utf8")), evidence[EVIDENCE_FILE]);
  assert.deepEqual(await readdir(join(outDir, "evidence")), [`${"a".repeat(64)}.json`]);

  const second = await syncModuleData({
    workerBase: "https://worker.test",
    rawBase: "https://raw.test/modules-repo/main",
    outDir,
    fetchImpl,
    log: () => {},
  });
  assert.equal(second.indexUpdated, false);
  assert.equal(second.dispositionsUpdated, false);
  assert.equal(second.evidenceUpdated, 0);
  assert.equal(second.evidenceUnchanged, 1);
  assert.equal(second.evidencePruned, 0);

  await rm(dir, { recursive: true, force: true });
});

test("syncModuleData 遇到上游失败或非法证据名时保留现有静态文件不覆盖", async () => {
  const dir = await mkdtemp(join(tmpdir(), "module-data-fail-"));
  const outDir = join(dir, "data");
  await mkdir(join(outDir, "evidence"), { recursive: true });
  const oldIndex = '{"old":true}\n';
  await writeFile(join(outDir, "index.json"), oldIndex, "utf8");

  const { fetchImpl } = mockFetch({
    modules: { lastUpdate: 123, modules: [] },
    index: new Response("upstream down", { status: 502 }),
  });
  await assert.rejects(
    () =>
      syncModuleData({
        workerBase: "https://worker.test",
        rawBase: "https://raw.test",
        outDir,
        fetchImpl,
        log: () => {},
      }),
    /索引返回 HTTP 502/
  );
  assert.equal(await readFile(join(outDir, "index.json"), "utf8"), oldIndex);

  const bad = mockFetch({
    modules: { lastUpdate: 123, modules: [] },
    index: { lastUpdate: 123, modules: [] },
    dispositions: {
      dispositions: [{ kind: "revoke", id: "x", evidence: [{ file: "../evil.json" }] }],
    },
  });
  await assert.rejects(
    () =>
      syncModuleData({
        workerBase: "https://worker.test",
        rawBase: "https://raw.test",
        outDir,
        fetchImpl: bad.fetchImpl,
        log: () => {},
      }),
    /证据文件名不合规范/
  );
  assert.equal(await readFile(join(outDir, "index.json"), "utf8"), oldIndex);

  const missingEvidence = mockFetch({
    modules: { lastUpdate: 123, modules: [] },
    index: { lastUpdate: 123, modules: [] },
    dispositions: {
      dispositions: [{ kind: "revoke", id: "x", evidence: [{ file: OTHER_EVIDENCE_FILE }] }],
    },
    evidence: {},
  });
  await assert.rejects(
    () =>
      syncModuleData({
        workerBase: "https://worker.test",
        rawBase: "https://raw.test",
        outDir,
        fetchImpl: missingEvidence.fetchImpl,
        log: () => {},
      }),
    /证据 evidence\/.+ 返回 HTTP 404/
  );
  assert.equal(await readFile(join(outDir, "index.json"), "utf8"), oldIndex);

  // 镜像比仓库旧（刚合并就触发同步）：短重试后追上，不落下旧索引，也不无限等。
  let indexCalls = 0;
  const staleThenFresh = mockFetch({
    modules: { lastUpdate: 200, modules: [] },
    index: () => {
      indexCalls += 1;
      return {
        lastUpdate: indexCalls === 1 ? 100 : 200,
        modules: [{ id: indexCalls === 1 ? "old" : "new" }],
      };
    },
    dispositions: { dispositions: [] },
  });
  const retried = await syncModuleData({
    workerBase: "https://worker.test",
    rawBase: "https://raw.test",
    outDir,
    fetchImpl: staleThenFresh.fetchImpl,
    retryDelayMs: 0,
    maxStaleRetries: 2,
    sleepImpl: async () => {},
    log: () => {},
  });
  assert.equal(indexCalls, 2);
  assert.equal(retried.indexUpdated, true);
  assert.equal(JSON.parse(await readFile(join(outDir, "index.json"), "utf8")).modules[0].id, "new");

  // 重试耗尽仍然落后：报错且不动旧文件（不能让旧索引冒充最新）。
  const staleBefore = await readFile(join(outDir, "index.json"), "utf8");
  const alwaysStale = mockFetch({
    modules: { lastUpdate: 300, modules: [] },
    index: { lastUpdate: 200, modules: [{ id: "stale" }] },
    dispositions: { dispositions: [] },
  });
  await assert.rejects(
    () =>
      syncModuleData({
        workerBase: "https://worker.test",
        rawBase: "https://raw.test",
        outDir,
        fetchImpl: alwaysStale.fetchImpl,
        retryDelayMs: 0,
        maxStaleRetries: 1,
        sleepImpl: async () => {},
        log: () => {},
      }),
    /Worker 镜像索引仍落后于索引仓库/
  );
  assert.equal(await readFile(join(outDir, "index.json"), "utf8"), staleBefore);

  await rm(dir, { recursive: true, force: true });
});

test("默认新鲜度重试最多 2 次：单轮最多 3 次 Worker /index.json 请求", async () => {
  const dir = await mkdtemp(join(tmpdir(), "module-data-retry-"));
  const outDir = join(dir, "data");
  const alwaysStale = mockFetch({
    modules: { lastUpdate: 300, modules: [] },
    index: { lastUpdate: 200, modules: [{ id: "stale" }] },
    dispositions: { dispositions: [] },
  });
  const indexCalls = [];
  const fetchImpl = async (url, init) => {
    if (String(url).includes("/index.json")) indexCalls.push(String(url));
    return alwaysStale.fetchImpl(url, init);
  };
  await assert.rejects(
    () =>
      syncModuleData({
        workerBase: "https://worker.test",
        rawBase: "https://raw.test",
        outDir,
        fetchImpl,
        retryDelayMs: 0,
        sleepImpl: async () => {},
        log: () => {},
      }),
    /Worker 镜像索引仍落后于索引仓库/
  );
  // 首轮 1 次 + 默认 2 次重试 = 最多 3 次 Worker /index.json 请求
  assert.equal(indexCalls.length, 3);

  await rm(dir, { recursive: true, force: true });
});