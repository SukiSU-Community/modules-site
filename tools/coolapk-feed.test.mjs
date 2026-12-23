import { test, describe } from "node:test";
import assert from "node:assert/strict";
import { mkdtemp, readFile, writeFile, rm, stat } from "node:fs/promises";
import { join } from "node:path";
import { tmpdir } from "node:os";

import { buildCoolapkFeedView, fetchCoolapkFeedView } from "./coolapk-feed.mjs";
import { syncCoolapkFeeds } from "./sync-coolapk-feeds.mjs";

function feedData(over = {}) {
  return {
    id: 74400001,
    uid: 2781460,
    username: "彧祜",
    message_title: "改造 SukiSU-Ultra &amp; 模块云备份",
    message:
      '<a class="feed-link-tag" href="/t/Magisk">#Magisk模块#</a> 正文第一段<br>' +
      "带链接 https://github.com/yufeng-liang/SukiSU-Ultra 与 &lt;尖括号&gt;" +
      '<img src="http://image.coolapk.com/feed/a.png">' +
      "<p>结尾段落<!--break--></p>",
    pic: "http://image.coolapk.com/feed/cover.png",
    picArr: ["http://image.coolapk.com/feed/a.png", "https://image.coolapk.com/feed/b.png"],
    tags: "#Magisk模块#,#Root#",
    dateline: 1792590000,
    ...over,
  };
}

function htmlFor(data) {
  return `<script>coolApk_cache=${JSON.stringify({ responseData: { data } })};</script>`;
}

function ssrHtmlFor(data) {
  const title = String(data.message_title ?? "");
  const dateline = typeof data.dateline === "string" ? data.dateline : "2026-11-01";
  return `<!doctype html><html><body>
    <div id="feed-detail">
      <div class="message-cover"><img src="http://image.coolapk.com/feed/cover.png" alt=""></div>
      <div class="message-title"><p>${title}</p></div>
      <div class="common-userinfo-group">
        <div class="userinfo-item">
          <div class="avatar-item"><img src="http://avatar.coolapk.com/a.jpg" alt=""></div>
          <div class="username-item"><p>${data.username}</p><p>${dateline}<span>Redmi K70</span></p></div>
        </div>
      </div>
      <div class="feed-article-message">
        <p>服务端渲染正文 <img class="feed-emoji" src="http://static.coolapk.com/emoticons/v9/x.png" alt="doge"></p>
        <div class="message-image-item"><img class="message-image" src="//image.coolapk.com/feed/a.png.m.jpg" alt=""></div>
      </div>
    </div>
  </body></html>`;
}

describe("buildCoolapkFeedView（酷安帖子 → 安全块列表）", () => {
  test("标题/实体解干净，标签剥掉，正文文字与图片按原顺序排好", () => {
    const view = buildCoolapkFeedView(feedData(), "74400001");
    assert.equal(view.ok, true);
    assert.equal(view.title, "改造 SukiSU-Ultra & 模块云备份");
    assert.equal(view.author.uid, "2781460");
    assert.equal(view.author.nickname, "彧祜");
    assert.equal(view.publishedAt, 1792590000000);
    assert.deepEqual(view.tags, ["Magisk模块", "Root"]);
    assert.deepEqual(
      view.blocks.map((b) => b.type),
      ["image", "text", "image", "text", "image"]
    );
    assert.equal(view.blocks[0].url, "https://image.coolapk.com/feed/cover.png");
    const firstText = view.blocks.find((b) => b.type === "text");
    assert.ok(firstText.text.includes("#Magisk模块#"));
    assert.ok(firstText.text.includes("\n"));
    assert.deepEqual(firstText.runs[0], {
      text: "#Magisk模块#",
      href: "https://www.coolapk.com/t/Magisk",
      kind: "topic",
    });
    assert.ok(!view.blocks.some((b) => b.type === "text" && /<[a-z/]/i.test(b.text)));
  });

  test("酷安原帖链接与话题保留为可点片段，不把 URL 拼成尾注；标题/引用/列表/富文本样式不丢", () => {
    const view = buildCoolapkFeedView(
      feedData({
        message:
          '<p>下载方式<br><a class="feed-link-url" href="https://yhyun.asia/">[链接]月虹个人分享页</a>' +
          ' 与 <b>粗体</b> <code>code</code></p>' +
          '<p>#月虹一键隐藏# <a class="feed-link-tag" href="/t/MoonLight">#MoonLight#</a></p>' +
          "<blockquote><p>引用内容</p></blockquote>" +
          "<ul><li>第一项</li><li>第二项</li></ul>" +
          "<h2>小标题</h2>",
        message_raw_output: undefined,
      }),
      "74400010"
    );
    const texts = view.blocks.filter((b) => b.type === "text");
    assert.equal(texts[0].text, "下载方式\n[链接]月虹个人分享页 与 粗体 code");
    assert.deepEqual(texts[0].runs.find((r) => r.kind === "url"), {
      text: "[链接]月虹个人分享页",
      href: "https://yhyun.asia/",
      kind: "url",
    });
    assert.ok(!texts[0].text.includes("(https://yhyun.asia/)"));
    assert.ok(texts[0].runs.some((r) => r.bold && r.text.trim() === "粗体"));
    assert.ok(texts[0].runs.some((r) => r.code && r.text.trim() === "code"));
    const topicText = texts[1];
    assert.deepEqual(topicText.runs.find((r) => r.kind === "topic"), {
      text: "#MoonLight#",
      href: "https://www.coolapk.com/t/MoonLight",
      kind: "topic",
    });
    assert.ok(view.blocks.some((b) => b.type === "quote"));
    assert.ok(view.blocks.some((b) => b.type === "list" && b.items.length === 2));
    assert.ok(view.blocks.some((b) => b.type === "heading" && b.text === "小标题"));
  });

  test("发帖时间优先用 create_time，不被 lastupdate 覆盖；无时间戳时可用 dateline 日期兜底", () => {
    const liveShape = buildCoolapkFeedView(
      feedData({ dateline: "2026-11-07", create_time: 1794006104, lastupdate: 1798017693 }),
      "74901050"
    );
    assert.equal(liveShape.publishedAt, 1794006104000);

    const dateOnly = buildCoolapkFeedView(
      feedData({ dateline: "2026-11-07", create_time: undefined, lastupdate: 1798017693 }),
      "74901051"
    );
    assert.equal(dateOnly.publishedAt, Date.parse("2026-11-07T00:00:00+08:00"));

    const updatedOnly = buildCoolapkFeedView(
      feedData({ dateline: "", create_time: undefined, lastupdate: 1798017693 }),
      "74901052"
    );
    assert.equal(updatedOnly.publishedAt, 0);
  });

  test("图片只认 https：酷安 http 抬成 https，其他 http 图丢弃", () => {
    const view = buildCoolapkFeedView(
      feedData({
        message: '<img src="http://evil.tld/x.png"><img src="http://image.coolapk.com/feed/c.png">',
        pic: "",
        picArr: [],
      }),
      "74400002"
    );
    const imgs = view.blocks.filter((b) => b.type === "image").map((b) => b.url);
    assert.deepEqual(imgs, ["https://image.coolapk.com/feed/c.png"]);
  });

  test("message_raw_output 的图文顺序与酷安表情短码保留", () => {
    const view = buildCoolapkFeedView(
      feedData({
        message: "",
        pic: "",
        picArr: [],
        message_raw_output: [
          { type: "text", message: "图文正文<script>alert(1)</script>" },
          { type: "image", url: "//image.coolapk.com/feed/mm.png" },
          { type: "text", message: '<img class="feed-emoji" src="http://static.coolapk.com/emoticons/v9/x.png" alt="耶">表情后文' },
        ],
      }),
      "74400009"
    );
    const texts = view.blocks.filter((b) => b.type === "text").map((b) => b.text).join("\n");
    assert.match(texts, /图文正文/);
    assert.match(texts, /\[耶\]表情后文/);
    assert.ok(!texts.includes("alert"));
    assert.ok(view.blocks.some((b) => b.type === "image" && b.url === "https://image.coolapk.com/feed/mm.png"));
  });
});

describe("fetchCoolapkFeedView", () => {
  test("优先用移动 UA + 原始分享链接读网页内嵌 responseData", async () => {
    let requested = "";
    let ua = "";
    const fetchImpl = async (url, init) => {
      requested = String(url);
      ua = String(init?.headers?.["user-agent"] ?? "");
      return new Response(htmlFor(feedData()), { headers: { "content-type": "text/html" } });
    };
    const res = await fetchCoolapkFeedView("https://www.coolapk.com/feed/74400001?s=share", fetchImpl);
    assert.equal(res.ok, true);
    assert.equal(res.id, "74400001");
    assert.match(requested, /\?s=share$/);
    assert.match(ua, /Mobile/);
    assert.equal(res.blocks.filter((b) => b.type === "image").length, 3);
  });

  test("网页版没有内嵌 JSON 时回落到 XHR 信封；被删除返回 not_found", async () => {
    let calls = [];
    const fetchImpl = async (url) => {
      calls.push(String(url));
      if (calls.length === 1) return new Response("<html>占位页</html>", { headers: { "content-type": "text/html" } });
      return new Response(JSON.stringify({ status: "400", messageStatus: "0", message: "你查看的内容不存在或已被删除" }), {
        headers: { "content-type": "application/json" },
      });
    };
    const res = await fetchCoolapkFeedView("https://www.coolapk.com/feed/74400002", fetchImpl);
    assert.equal(res.ok, false);
    assert.equal(res.code, "not_found");
    assert.equal(calls.length, 2);
    assert.match(calls[1], /coolapk\.com\/feed\/74400002$/);
  });

  test("主路径失败时使用 coolapk-desktop 同款 iPhone UA + XHR + X-App-Id 兜底", async () => {
    const seen = [];
    const fetchImpl = async (url, init) => {
      seen.push({ url: String(url), headers: init?.headers || {} });
      if (seen.length === 1) return new Response("<html>占位页</html>", { headers: { "content-type": "text/html" } });
      return new Response(htmlFor(feedData()), { headers: { "content-type": "text/html" } });
    };
    const res = await fetchCoolapkFeedView("https://www.coolapk.com/feed/74400003?s=share", fetchImpl);
    assert.equal(res.ok, true);
    assert.equal(seen.length, 2);
    assert.match(seen[1].url, /\?s=share$/);
    assert.match(String(seen[1].headers["user-agent"]), /iPhone/);
    assert.equal(seen[1].headers["x-app-id"], "com.coolapk.market");
    assert.equal(seen[1].headers["x-requested-with"], "XMLHttpRequest");
  });

  test("网页返回服务端渲染 HTML 时也能解析标题、作者、时间与图文块", async () => {
    let calls = 0;
    const fetchImpl = async (url, init) => {
      calls += 1;
      if (calls <= 2) return new Response("<html>占位页</html>", { headers: { "content-type": "text/html" } });
      assert.equal(init?.headers?.["x-requested-with"], undefined);
      return new Response(ssrHtmlFor(feedData()), { headers: { "content-type": "text/html" } });
    };
    const res = await fetchCoolapkFeedView("https://m.coolapk.com/feed/74400004?s=share", fetchImpl);
    assert.equal(res.ok, true);
    assert.equal(calls, 3);
    assert.equal(res.title, "改造 SukiSU-Ultra & 模块云备份");
    assert.equal(res.author.nickname, "彧祜");
    assert.equal(res.publishedAt, Date.parse("2026-11-01T00:00:00+08:00"));
    assert.ok(res.blocks.some((b) => b.type === "text" && b.text.includes("服务端渲染正文")));
    assert.ok(res.blocks.some((b) => b.type === "image" && b.url.includes("image.coolapk.com/feed/a.png.m.jpg")));
  });

  test("无 s 链接遇到酷安扫码分享墙时立刻给出明确原因，不反复发请求", async () => {
    let calls = 0;
    const fetchImpl = async () => {
      calls += 1;
      return new Response("<html>请用酷安手机APP扫码查看详情</html>", { headers: { "content-type": "text/html" } });
    };
    const res = await fetchCoolapkFeedView("https://www.coolapk.com/feed/74400005", fetchImpl);
    assert.equal(res.ok, false);
    assert.equal(res.code, "unavailable");
    assert.match(res.error, /s 分享参数/);
    assert.equal(calls, 1);
  });

  test("网络临时异常会重试一次，仍失败再换备用路径", async () => {
    let calls = 0;
    const fetchImpl = async () => {
      calls += 1;
      if (calls === 1) throw new TypeError("fetch failed");
      return new Response(htmlFor(feedData()), { headers: { "content-type": "text/html" } });
    };
    const res = await fetchCoolapkFeedView("https://www.coolapk.com/feed/74400006?s=share", fetchImpl, undefined, {
      retries: 1,
      retryDelayMs: 0,
    });
    assert.equal(res.ok, true);
    assert.equal(calls, 2);
  });

  test("非酷安帖子链接不发起网络请求", async () => {
    let called = 0;
    const res = await fetchCoolapkFeedView("https://evil.tld/feed/74400001", async () => {
      called += 1;
      return new Response("{}");
    });
    assert.equal(res.ok, false);
    assert.equal(res.code, "bad_source");
    assert.equal(called, 0);
  });
});

describe("syncCoolapkFeeds（索引 → 静态 JSON）", () => {
  test("写入成功数据、跳过未变化文件、清理失效帖子；临时失败保留旧数据", async () => {
    const dir = await mkdtemp(join(tmpdir(), "coolapk-sync-"));
    try {
      await writeFile(join(dir, "74400099.json"), '{"ok":true,"id":"74400099"}\n', "utf8");
      const index = {
        modules: [
          { id: "m1", source: "https://www.coolapk.com/feed/74400001?s=share" },
          { id: "m2", source: "https://www.coolapk.com/feed/74400002" },
        ],
      };
      const fetchImpl = async (url) => {
        if (String(url).includes("modules.json")) {
          return new Response(JSON.stringify(index), { headers: { "content-type": "application/json" } });
        }
        if (String(url).includes("74400001")) {
          return new Response(htmlFor(feedData({ id: 74400001 })), { headers: { "content-type": "text/html" } });
        }
        return new Response("<html>拦截</html>", { status: 567 });
      };
      const logs = [];
      const first = await syncCoolapkFeeds({
        indexUrl: "https://example.test/modules.json",
        outDir: dir,
        fetchImpl,
        now: () => 1792594481000,
        delayMs: 0,
        log: (s) => logs.push(s),
      });
      assert.equal(first.total, 2);
      assert.equal(first.updated, 1);
      assert.equal(first.failed, 1);
      assert.equal(first.pruned, 1);
      const saved = JSON.parse(await readFile(join(dir, "74400001.json"), "utf8"));
      assert.equal(saved.ok, true);
      assert.equal(saved.id, "74400001");
      assert.equal(saved.title, "改造 SukiSU-Ultra & 模块云备份");
      assert.equal(saved.syncedAt, new Date(1792594481000).toISOString());
      await assert.rejects(stat(join(dir, "74400099.json")));
      await assert.rejects(stat(join(dir, "74400002.json")));

      // 第二次内容未变：不重写文件，syncedAt 保持不变
      const second = await syncCoolapkFeeds({
        indexUrl: "https://example.test/modules.json",
        outDir: dir,
        fetchImpl,
        now: () => 1792599999000,
        delayMs: 0,
        log: () => {},
      });
      assert.equal(second.updated, 0);
      assert.equal(second.unchanged, 1);
      const savedAgain = JSON.parse(await readFile(join(dir, "74400001.json"), "utf8"));
      assert.equal(savedAgain.syncedAt, new Date(1792594481000).toISOString());

      // 已同步过的帖子这次抓取失败（567）：保留旧文件，不把已有正文清掉
      const flakyFetch = async (url) => {
        if (String(url).includes("modules.json")) {
          return new Response(JSON.stringify({ modules: [{ source: "https://www.coolapk.com/feed/74400001?s=share" }] }));
        }
        return new Response("<html>拦截</html>", { status: 567 });
      };
      const third = await syncCoolapkFeeds({
        indexUrl: "https://example.test/modules.json",
        outDir: dir,
        fetchImpl: flakyFetch,
        now: () => 1792600000000,
        delayMs: 0,
        log: () => {},
      });
      assert.equal(third.failed, 1);
      assert.equal(third.kept, 1);
      const still = JSON.parse(await readFile(join(dir, "74400001.json"), "utf8"));
      assert.equal(still.ok, true);
    } finally {
      await rm(dir, { recursive: true, force: true });
    }
  });
});