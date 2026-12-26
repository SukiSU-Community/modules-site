import test from "node:test";
import assert from "node:assert/strict";
import { mkdtemp, mkdir, readFile, rm, stat, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  repoSlugOf,
  releaseTagsOfModule,
  safeFileId,
  slimRelease,
  mergeReleaseHistory,
  syncModuleExtras,
} from "./sync-module-extras.mjs";

test("repoSlugOf 只认 GitHub 仓库地址", () => {
  assert.equal(repoSlugOf("https://github.com/LSPosed/LSPosed"), "LSPosed/LSPosed");
  assert.equal(repoSlugOf("https://github.com/owner/repo.git/"), "owner/repo");
  assert.equal(repoSlugOf("https://example.com/owner/repo"), "");
  assert.equal(repoSlugOf("not a url"), "");
});

test("safeFileId 与 releaseTagsOfModule 过滤危险文件名与非 Release 证据", () => {
  assert.equal(safeFileId("zygisk_lsposed"), "zygisk_lsposed");
  assert.equal(safeFileId("../evil"), "");
  assert.equal(safeFileId("a/b"), "");
  const tags = releaseTagsOfModule({
    versions: [
      { repoTag: "v2.2.3" },
      { repoTag: "checksums.txt@main" },
      { repoTag: "ci-7984" },
      {},
    ],
  });
  assert.deepEqual([...tags].sort(), ["ci-7984", "v2.2.3"]);
});

test("slimRelease 保留预发布标记、更新日志与可安装 zip 资产，裁掉超长正文", () => {
  const r = slimRelease({
    tag_name: "ci-7984",
    name: "CI Pre-Release",
    body: "x".repeat(20000),
    prerelease: true,
    draft: false,
    published_at: "2026-12-21T08:42:20Z",
    html_url: "https://github.com/LSPosed/LSPosed/releases/tag/ci-7984",
    assets: [
      {
        name: "LSPosed-v2.2.3.zip",
        browser_download_url: "https://github.com/LSPosed/LSPosed/releases/download/ci-7984/LSPosed-v2.2.3.zip",
        size: 123456,
        download_count: 9,
        digest: "sha256:abcd",
      },
      {
        name: "checksums.txt",
        browser_download_url: "https://github.com/LSPosed/LSPosed/releases/download/ci-7984/checksums.txt",
        size: 10,
        download_count: 1,
      },
      { name: "blocked.zip", browser_download_url: "javascript:alert(1)", size: 1 },
    ],
  });
  assert.equal(r.tag_name, "ci-7984");
  assert.equal(r.prerelease, true);
  assert.equal(r.body.length, 12000);
  assert.deepEqual(r.assets, [
    {
      name: "LSPosed-v2.2.3.zip",
      browser_download_url: "https://github.com/LSPosed/LSPosed/releases/download/ci-7984/LSPosed-v2.2.3.zip",
      size: 123456,
      download_count: 9,
      digest: "sha256:abcd",
    },
  ]);
  assert.equal(slimRelease({ tag_name: "x", draft: true }), null);
});

test("mergeReleaseHistory 保留上游已清理的旧 Release 快照并标 archived，重新出现时恢复正常", () => {
  const previous = [
    { tag_name: "v1.0.0", body: "稳定版", prerelease: false },
    { tag_name: "ci-2", body: "旧预发布日志", prerelease: true, assets: [{ name: "dead.zip" }] },
  ];
  const fresh = [{ tag_name: "v1.0.0", body: "稳定版（更新）", prerelease: false }];
  const merged = mergeReleaseHistory(fresh, previous);
  assert.deepEqual(
    merged.map((r) => [r.tag_name, r.body, r.archived === true]),
    [
      ["v1.0.0", "稳定版（更新）", false],
      ["ci-2", "旧预发布日志", true],
    ]
  );
  assert.deepEqual(merged[1].assets, [], "已清理 Release 的旧 GitHub 资产地址会 404，归档时清空");
  // 上游重新恢复同一个 tag 时，用新数据覆盖并去掉 archived 标记
  const revived = mergeReleaseHistory(
    [
      { tag_name: "v1.0.0", body: "稳定版（更新）", prerelease: false },
      { tag_name: "ci-2", body: "恢复后的新日志", prerelease: true },
    ],
    merged
  );
  assert.deepEqual(
    revived.map((r) => [r.tag_name, r.body, r.archived === true]),
    [
      ["v1.0.0", "稳定版（更新）", false],
      ["ci-2", "恢复后的新日志", false],
    ]
  );
});

test("syncModuleExtras 同步时把上游消失的 Release 留成 archived 快照，重复运行不重写", async () => {
  const dir = await mkdtemp(join(tmpdir(), "module-extras-history-"));
  const readmeOut = join(dir, "readmes");
  const releasesOut = join(dir, "releases");
  const indexUrl = "https://example.test/modules.json";
  let upstream = [
    {
      tag_name: "v1.0.0",
      name: "1.0.0",
      body: "稳定版日志",
      prerelease: false,
      draft: false,
      published_at: "2026-12-18T13:53:17Z",
      html_url: "https://github.com/demo/repo/releases/tag/v1.0.0",
    },
    {
      tag_name: "ci-2",
      name: "CI Pre-Release",
      body: "被清理的旧预发布日志",
      prerelease: true,
      draft: false,
      published_at: "2026-12-21T08:42:20Z",
      html_url: "https://github.com/demo/repo/releases/tag/ci-2",
    },
  ];
  const fetchImpl = async (url) => {
    const u = String(url);
    if (u === indexUrl) {
      return new Response(
        JSON.stringify({
          modules: [{ id: "demo", repoUrl: "https://github.com/demo/repo", versions: [{ repoTag: "v1.0.0" }, { repoTag: "ci-2" }] }],
        }),
        { status: 200 }
      );
    }
    if (u.includes("/releases?per_page=")) return new Response(JSON.stringify(upstream), { status: 200 });
    return new Response("not found", { status: 404 });
  };
  try {
    await syncModuleExtras({ indexUrl, readmeOut, releasesOut, delayMs: 0, fetchImpl, log: () => {} });
    upstream = upstream.filter((r) => r.tag_name !== "ci-2");
    const second = await syncModuleExtras({ indexUrl, readmeOut, releasesOut, delayMs: 0, fetchImpl, log: () => {} });
    assert.equal(second.releasesUpdated, 1);
    let saved = JSON.parse(await readFile(join(releasesOut, "demo.json"), "utf8"));
    const archived = saved.releases.find((r) => r.tag_name === "ci-2");
    assert.equal(archived.archived, true);
    assert.equal(archived.body, "被清理的旧预发布日志");
    assert.equal(saved.releases.find((r) => r.tag_name === "v1.0.0").archived, undefined);

    const third = await syncModuleExtras({ indexUrl, readmeOut, releasesOut, delayMs: 0, fetchImpl, log: () => {} });
    assert.equal(third.releasesUnchanged, 1);

    upstream = [{ tag_name: "v1.0.0", name: "1.0.0", body: "稳定版日志", prerelease: false, draft: false }];
    await syncModuleExtras({ indexUrl, readmeOut, releasesOut, delayMs: 0, fetchImpl, log: () => {} });
    saved = JSON.parse(await readFile(join(releasesOut, "demo.json"), "utf8"));
    assert.equal(saved.releases.find((r) => r.tag_name === "ci-2").archived, true);

    // 模块换到别的源码仓库后，旧仓库的 Release 快照不能混进新仓库
    await writeFile(
      join(releasesOut, "demo.json"),
      JSON.stringify({
        ok: true,
        schema: 2,
        id: "demo",
        repo: "old-owner/old-repo",
        releases: [{ tag_name: "legacy-old-repo", body: "旧仓库日志", prerelease: false }],
      }),
      "utf8"
    );
    await syncModuleExtras({ indexUrl, readmeOut, releasesOut, delayMs: 0, fetchImpl, log: () => {} });
    saved = JSON.parse(await readFile(join(releasesOut, "demo.json"), "utf8"));
    assert.equal(saved.repo, "demo/repo");
    assert.equal(saved.releases.some((r) => r.tag_name === "legacy-old-repo"), false);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("syncModuleExtras 一次读取 HEAD README 与 Releases 并写入静态 JSON，重复运行不重写", async () => {
  const dir = await mkdtemp(join(tmpdir(), "module-extras-"));
  const readmeOut = join(dir, "readmes");
  const releasesOut = join(dir, "releases");
  const calls = [];
  const indexUrl = "https://example.test/modules.json";
  const fetchImpl = async (url, init) => {
    calls.push(String(url));
    if (String(url) === indexUrl) {
      return new Response(
        JSON.stringify({
          modules: [
            {
              id: "demo",
              repoUrl: "https://github.com/demo/repo",
              versions: [{ repoTag: "v1.0.0" }, { repoTag: "ci-2" }],
            },
          ],
        }),
        { status: 200 }
      );
    }
    if (String(url).endsWith("/HEAD/README.md")) {
      return new Response("# Demo\n\n| A | B |\n| --- | --- |\n| 1 | 2 |\n", { status: 200 });
    }
    if (String(url).includes("/releases?per_page=")) {
      return new Response(
        JSON.stringify([
          {
            tag_name: "v1.0.0",
            name: "1.0.0",
            body: "稳定版更新日志",
            prerelease: false,
            draft: false,
            published_at: "2026-12-18T13:53:17Z",
            html_url: "https://github.com/demo/repo/releases/tag/v1.0.0",
            assets: [
              {
                name: "demo-v1.0.0.zip",
                browser_download_url: "https://github.com/demo/repo/releases/download/v1.0.0/demo-v1.0.0.zip",
                size: 2048,
                download_count: 3,
                digest: "sha256:beef",
              },
            ],
          },
          {
            tag_name: "ci-2",
            name: "CI Pre-Release",
            body: "测试版更新日志",
            prerelease: true,
            draft: false,
            published_at: "2026-12-21T08:42:20Z",
            html_url: "https://github.com/demo/repo/releases/tag/ci-2",
          },
        ]),
        { status: 200 }
      );
    }
    return new Response("not found", { status: 404 });
  };

  try {
    const first = await syncModuleExtras({
      indexUrl,
      readmeOut,
      releasesOut,
      delayMs: 0,
      fetchImpl,
      log: () => {},
    });
    assert.equal(first.readmeUpdated, 1);
    assert.equal(first.releasesUpdated, 1);
    const readme = JSON.parse(await readFile(join(readmeOut, "demo.json"), "utf8"));
    assert.match(readme.text, /\| A \| B \|/);
    assert.match(readme.baseUrl, /\/demo\/repo\/HEAD\/$/);
    assert.equal(readme.pageBase, "https://github.com/demo/repo/blob/HEAD/");
    const releases = JSON.parse(await readFile(join(releasesOut, "demo.json"), "utf8"));
    assert.deepEqual(
      releases.releases.map((r) => [r.tag_name, r.prerelease, r.body]),
      [
        ["v1.0.0", false, "稳定版更新日志"],
        ["ci-2", true, "测试版更新日志"],
      ]
    );
    assert.equal(releases.schema, 2);
    assert.deepEqual(releases.releases[0].assets, [
      {
        name: "demo-v1.0.0.zip",
        browser_download_url: "https://github.com/demo/repo/releases/download/v1.0.0/demo-v1.0.0.zip",
        size: 2048,
        download_count: 3,
        digest: "sha256:beef",
      },
    ]);
    assert.deepEqual(releases.releases[1].assets, []);
    assert.equal(calls.filter((u) => u.endsWith("/HEAD/README.md")).length, 1);
    assert.equal(
      calls.filter((u) => u.includes("/releases?per_page=")).length,
      1,
      "同一个仓库的 Releases 一次请求就够"
    );

    const second = await syncModuleExtras({
      indexUrl,
      readmeOut,
      releasesOut,
      delayMs: 0,
      fetchImpl,
      log: () => {},
    });
    assert.equal(second.readmeUnchanged, 1);
    assert.equal(second.releasesUnchanged, 1);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("README/Releases 上游明确 404 删除旧快照；临时网络失败保留旧快照", async () => {
  const dir = await mkdtemp(join(tmpdir(), "module-extras-404-"));
  const readmeOut = join(dir, "readmes");
  const releasesOut = join(dir, "releases");
  const indexUrl = "https://example.test/modules.json";
  const index = {
    modules: [
      { id: "gone1", repoUrl: "https://github.com/gone/repo", versions: [{ repoTag: "v1.0.0" }] },
      { id: "flaky1", repoUrl: "https://github.com/flaky/repo", versions: [{ repoTag: "v1.0.0" }] },
    ],
  };
  const fetchImpl = async (url) => {
    const u = String(url);
    if (u === indexUrl) return new Response(JSON.stringify(index), { status: 200 });
    if (u.includes("gone/repo")) {
      if (u.includes("/releases?per_page=")) return new Response("repo gone", { status: 404 });
      return new Response("not found", { status: 404 });
    }
    if (u.includes("flaky/repo")) {
      if (u.includes("/releases?per_page=")) return new Response("boom", { status: 500 });
      return new Response("boom", { status: 500 });
    }
    return new Response("not found", { status: 404 });
  };

  try {
    await mkdir(readmeOut, { recursive: true });
    await mkdir(releasesOut, { recursive: true });
    // 预置上一轮成功留下的旧快照
    await writeFile(join(readmeOut, "gone1.json"), '{"ok":true,"id":"gone1","text":"旧自述"}\n', "utf8");
    await writeFile(join(releasesOut, "gone1.json"), '{"ok":true,"id":"gone1","releases":[]}\n', "utf8");
    await writeFile(join(readmeOut, "flaky1.json"), '{"ok":true,"id":"flaky1","text":"旧自述"}\n', "utf8");
    await writeFile(join(releasesOut, "flaky1.json"), '{"ok":true,"id":"flaky1","releases":[]}\n', "utf8");

    const summary = await syncModuleExtras({
      indexUrl,
      readmeOut,
      releasesOut,
      delayMs: 0,
      fetchImpl,
      log: () => {},
    });

    // 上游明确 404：删掉旧静态快照，详情页自然回退 GitHub raw 兜底
    assert.equal(summary.readmeNotFound, 1);
    assert.equal(summary.releasesNotFound, 1);
    await assert.rejects(stat(join(readmeOut, "gone1.json")));
    await assert.rejects(stat(join(releasesOut, "gone1.json")));

    // 临时失败（500）：保留旧快照，不拿网络波动清掉已有内容
    assert.equal(summary.readmeFailed, 1);
    assert.equal(summary.releasesFailed, 1);
    assert.match(await readFile(join(readmeOut, "flaky1.json"), "utf8"), /旧自述/);
    assert.match(await readFile(join(releasesOut, "flaky1.json"), "utf8"), /releases/);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});