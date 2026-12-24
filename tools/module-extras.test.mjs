import test from "node:test";
import assert from "node:assert/strict";
import { mkdtemp, readFile, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  repoSlugOf,
  releaseTagsOfModule,
  safeFileId,
  slimRelease,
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