// 仓库导入状态轮询：raw 路径 percent-encoding 变体、GitHub API 超时兜底、降级与文案。
// 背景见 public/scripts/api.js 中 buildRepoImportStatusUrl / fetchRepoImportStatusViaApi 的注释：
// Fastly 忽略 query string 且 max-age=300，只有路径编码变体是不同 cache key；API 兜底全程只调一次。
import test from "node:test";
import assert from "node:assert/strict";
import {
  buildRepoImportStatusUrl,
  buildRepoImportStatusApiUrl,
  createRepoImportStatusSeedSource,
  fetchRepoImportStatus,
  pollRepoImport,
  decideRepoImportRetry,
  REPO_IMPORT_ERROR_TEXT,
} from "../public/scripts/api.js";

const TICKET = "0123456789abcdef0123456789abcdef";
const TEMPLATE =
  "https://raw.githubusercontent.com/SukiSU-Community/modules-repo/import-{ticket}/status.json";
const RAW_ORIGIN = "https://raw.githubusercontent.com/SukiSU-Community/modules-repo/";
const API_URL =
  "https://api.github.com/repos/SukiSU-Community/modules-repo/contents/status.json?ref=import-" +
  TICKET;

/** 固定种子源，保证 fetchRepoImportStatus 测试里的 URL 可断言。 */
function fixedSeedSource(start = 0) {
  let i = start;
  return () => i++;
}

function jsonResponse(body, status = 200) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "content-type": "application/json" },
  });
}

const READY_STATUS = {
  v: 1,
  ticket: TICKET,
  state: "ready",
  repo: "https://github.com/owner/repo",
  at: 1798349189065,
  module: { id: "m", name: "M", version: "1.0", versionCode: "1", author: "a" },
  sha256: "a".repeat(64),
  size: 1024,
};

/** 临时替换 globalThis.fetch，记录每次调用；handler 返回 Response 或抛错。 */
async function withFetch(handler, fn) {
  const original = globalThis.fetch;
  const calls = [];
  globalThis.fetch = async (input, init) => {
    const url = typeof input === "string" ? input : input.url;
    calls.push({ url, init: init || {} });
    return handler(url, init, calls);
  };
  try {
    await fn(calls);
  } finally {
    globalThis.fetch = original;
  }
}

function decodedPath(url) {
  const u = new URL(url);
  return decodeURIComponent(u.pathname);
}

/* ------------------------------------------------------------------ */
/* buildRepoImportStatusUrl：纯函数变体生成                              */
/* ------------------------------------------------------------------ */

test("seed=0 不做任何编码，得到与模板一致的明文 URL", () => {
  assert.equal(
    buildRepoImportStatusUrl(TEMPLATE, TICKET, 0),
    `${RAW_ORIGIN}import-${TICKET}/status.json`
  );
});

test("每个 bit 对应一个字符槽：49 个单 bit 种子产生 49 个互不相同的 URL", () => {
  const urls = new Set();
  for (let bit = 0; bit < 49; bit += 1) {
    const url = buildRepoImportStatusUrl(TEMPLATE, TICKET, 2 ** bit);
    urls.add(url);
  }
  assert.equal(urls.size, 49);
  // 槽位顺序：先 import(6) + ticket(32)，后 status.json(11)。
  assert.match(buildRepoImportStatusUrl(TEMPLATE, TICKET, 1), /\/%69mport-/); // i
  assert.match(buildRepoImportStatusUrl(TEMPLATE, TICKET, 2 ** 6), /import-%30/); // ticket 首字符 0
  assert.match(buildRepoImportStatusUrl(TEMPLATE, TICKET, 2 ** 44), /status%2Ejson$/); // '.'
});

test("连续种子 0..2000 路径互不重复，且解码后都回到同一个明文路径（编码合法）", () => {
  const seen = new Set();
  const canonical = `/SukiSU-Community/modules-repo/import-${TICKET}/status.json`;
  for (let seed = 0; seed <= 2000; seed += 1) {
    const url = buildRepoImportStatusUrl(TEMPLATE, TICKET, seed);
    assert.ok(url, `seed=${seed} 应生成 URL`);
    assert.ok(!seen.has(url), `seed=${seed} 与之前的变体重复`);
    seen.add(url);
    assert.equal(decodedPath(url), canonical);
    // 所有百分号编码都必须是合法的两位十六进制。
    for (const token of url.match(/%[0-9A-Fa-f]{2}/g) || []) {
      assert.match(token, /^%[0-9A-F]{2}$/);
    }
  }
  assert.equal(seen.size, 2001);
});

test("ticket 校验：非法票据或缺少 {ticket} 模板返回空串；大写 hex 归一为小写", () => {
  assert.equal(buildRepoImportStatusUrl(TEMPLATE, "", 1), "");
  assert.equal(buildRepoImportStatusUrl(TEMPLATE, "xyz", 1), "");
  assert.equal(buildRepoImportStatusUrl(TEMPLATE, "0".repeat(31), 1), "");
  assert.equal(buildRepoImportStatusUrl(TEMPLATE, "g".repeat(32), 1), "");
  assert.equal(buildRepoImportStatusUrl("https://example.com/x", TICKET, 1), "");
  const upper = TICKET.toUpperCase();
  const url = buildRepoImportStatusUrl(TEMPLATE, upper, 0);
  assert.ok(url.includes(`import-${TICKET}/`));
});

test("mirrorPrefix 兼容：镜像前缀 + 完整编码 raw URL，漏写结尾斜杠也归一", () => {
  const direct = buildRepoImportStatusUrl(TEMPLATE, TICKET, 2 ** 44);
  const mirrored = buildRepoImportStatusUrl(TEMPLATE, TICKET, 2 ** 44, {
    mirrorPrefix: "https://v4.gh-proxy.org/",
  });
  assert.equal(mirrored, `https://v4.gh-proxy.org/${direct}`);
  const noSlash = buildRepoImportStatusUrl(TEMPLATE, TICKET, 2 ** 44, {
    mirrorPrefix: "https://v4.gh-proxy.org",
  });
  assert.equal(noSlash, mirrored);
  assert.ok(mirrored.startsWith("https://v4.gh-proxy.org/https://raw.githubusercontent.com/"));
});

test("createRepoImportStatusSeedSource：同一毫秒计数唯一、模拟 300s 轮询窗口不重复、刷新换时间桶", () => {
  let now = 1_798_356_000_000;
  const source = createRepoImportStatusSeedSource(() => now);
  const sameMs = new Set(Array.from({ length: 50 }, () => source()));
  assert.equal(sameMs.size, 50);

  const windowSeeds = new Set();
  for (let i = 0; i < 200; i += 1) {
    now += 1500; // 模拟前 20s 每 1.5s、之后每 3s 的轮询节奏，总计约 300s
    windowSeeds.add(source());
  }
  assert.equal(windowSeeds.size, 200);

  // 页面刷新后新建种子源：时间桶前进，不能与旧源在同一时间点的种子重合。
  const fresh = createRepoImportStatusSeedSource(() => now + 1000);
  const freshSeeds = new Set(Array.from({ length: 50 }, () => fresh()));
  for (const seed of freshSeeds) assert.ok(!windowSeeds.has(seed));
});

test("buildRepoImportStatusApiUrl 拼出 Contents API 地址，非法票据为空串", () => {
  assert.equal(buildRepoImportStatusApiUrl(TICKET), API_URL);
  assert.equal(buildRepoImportStatusApiUrl("bad"), "");
});

/* ------------------------------------------------------------------ */
/* fetchRepoImportStatus：候选顺序、编码变体、404 语义、缓存头            */
/* ------------------------------------------------------------------ */

test("先镜像后直连：两个候选都用编码变体 + ?t=，cache:no-store，镜像 404 后直连成功", async () => {
  await withFetch(
    (url) => {
      if (url.includes("v4.gh-proxy.org")) return new Response("not found", { status: 404 });
      return jsonResponse(READY_STATUS);
    },
    async (calls) => {
      const status = await fetchRepoImportStatus(TICKET, {
        mirrorPrefix: "https://v4.gh-proxy.org/",
        useMirror: true,
        // 从带编码位的种子开始，保证镜像/直连两个候选都带编码掩码（种子 0 是明文，另有专项测试）。
        seedSource: fixedSeedSource(2 ** 44),
      });
      assert.equal(status.state, "ready");
      assert.equal(calls.length, 2);

      const [mirrorCall, directCall] = calls;
      assert.ok(mirrorCall.url.startsWith("https://v4.gh-proxy.org/https://raw.githubusercontent.com/"));
      assert.ok(directCall.url.startsWith(RAW_ORIGIN));
      const canonicalPath = `/SukiSU-Community/modules-repo/import-${TICKET}/status.json`;
      for (const call of calls) {
        assert.match(call.url, /%[0-9A-F]{2}/); // 路径编码变体
        assert.match(call.url, /[?&]t=\d+/); // 保留时间戳 query（兼容看 query 的镜像层）
        assert.equal(call.init.cache, "no-store");
        assert.equal(call.init.headers.Accept, "application/json");
      }
      // 镜像 URL 的内层是完整 raw URL，剥掉镜像前缀后路径解码应与直连一致。
      const mirrorInner = mirrorCall.url.slice("https://v4.gh-proxy.org/".length);
      assert.equal(decodedPath(mirrorInner), canonicalPath);
      assert.equal(decodedPath(directCall.url), canonicalPath);
      // 两个候选的编码掩码不同（不同 cache key）。
      assert.notEqual(mirrorCall.url, directCall.url);
    }
  );
});

test("镜像与直连都 404 时返回 null（状态文件尚未写出），且不抛错", async () => {
  await withFetch(
    () => new Response("404", { status: 404 }),
    async (calls) => {
      const status = await fetchRepoImportStatus(TICKET, {
        mirrorPrefix: "https://v4.gh-proxy.org/",
        seedSource: fixedSeedSource(10),
      });
      assert.equal(status, null);
      assert.equal(calls.length, 2);
    }
  );
});

test("未开启镜像时只请求直连；404 → null", async () => {
  await withFetch(
    () => new Response("404", { status: 404 }),
    async (calls) => {
      const status = await fetchRepoImportStatus(TICKET, {
        useMirror: false,
        seedSource: fixedSeedSource(),
      });
      assert.equal(status, null);
      assert.equal(calls.length, 1);
      assert.ok(calls[0].url.startsWith(RAW_ORIGIN));
    }
  );
});

test("200 但脏 JSON：同一候选重试一次后换候选，最终抛 BackendError", async () => {
  await withFetch(
    () => new Response("<html>mirror error page</html>", { status: 200 }),
    async (calls) => {
      await assert.rejects(
        fetchRepoImportStatus(TICKET, {
          useMirror: false,
          seedSource: fixedSeedSource(),
        }),
        /无法解析/
      );
      // 单候选重试 2 次。
      assert.equal(calls.length, 2);
    }
  );
});

/* ------------------------------------------------------------------ */
/* pollRepoImport：超时前仅一次 API 兜底 + 静默降级                      */
/* ------------------------------------------------------------------ */

test("raw 一直 404 时，超时前调用一次 Contents API 并采纳其终态；不带条件请求头", async () => {
  const apiCalls = [];
  await withFetch(
    (url, init) => {
      if (url.startsWith("https://api.github.com/")) {
        apiCalls.push({ url, init });
        return jsonResponse({ ...READY_STATUS, state: "done", result: { pr: "https://x/1", prNumber: 1 } });
      }
      return new Response("404", { status: 404 });
    },
    async (calls) => {
      const status = await pollRepoImport(TICKET, {
        timeoutMs: 0,
        until: (st) => ["done", "failed", "error"].includes(st.state),
        seedSource: fixedSeedSource(),
      });
      assert.equal(status.state, "done");
      assert.equal(apiCalls.length, 1, "API 兜底全程只能调用一次");
      assert.equal(apiCalls[0].url, API_URL);
      assert.equal(apiCalls[0].init.headers.Accept, "application/vnd.github.raw+json");
      assert.equal(apiCalls[0].init.cache, "no-store");
      assert.equal(
        Object.keys(apiCalls[0].init.headers).some((k) => k.toLowerCase() === "if-none-match"),
        false,
        "未认证 304 也扣额度，禁止条件请求"
      );
      // 兜底发生在 raw 轮询之后，而不是高频轮询中。
      const firstApiIndex = calls.findIndex((c) => c.url.startsWith("https://api.github.com/"));
      assert.ok(firstApiIndex >= 1);
    }
  );
});

test("API 兜底 403 限流 / 网络失败 / 脏 JSON 都静默降级为 null，不改变无兜底行为", async () => {
  const cases = [
    { label: "403", reply: () => new Response("rate limited", { status: 403 }) },
    { label: "network", reply: () => Promise.reject(new TypeError("network down")) },
    { label: "dirty-json", reply: () => new Response("not-json{", { status: 200 }) },
    { label: "404", reply: () => new Response("404", { status: 404 }) },
  ];
  for (const c of cases) {
    let apiCount = 0;
    await withFetch(
      (url) => {
        if (url.startsWith("https://api.github.com/")) {
          apiCount += 1;
          return c.reply();
        }
        return new Response("404", { status: 404 });
      },
      async () => {
        const status = await pollRepoImport(TICKET, { timeoutMs: 0, seedSource: fixedSeedSource() });
        assert.equal(status, null, `${c.label} 时应返回 null`);
        assert.equal(apiCount, 1, `${c.label} 时只兜底一次`);
      }
    );
  }
});

test("raw 正常返回终态时不调用 API 兜底", async () => {
  let apiCount = 0;
  await withFetch(
    (url) => {
      if (url.startsWith("https://api.github.com/")) {
        apiCount += 1;
        return jsonResponse(READY_STATUS);
      }
      return jsonResponse({ ...READY_STATUS, state: "ready" });
    },
    async () => {
      const status = await pollRepoImport(TICKET, {
        timeoutMs: 120000,
        until: (st) => st.state === "ready",
        seedSource: fixedSeedSource(),
      });
      assert.equal(status.state, "ready");
      assert.equal(apiCount, 0);
    }
  );
});

test("API 兜底返回非终态时作为最后状态返回（仍不抛错、不重复调用）", async () => {
  let apiCount = 0;
  await withFetch(
    (url) => {
      if (url.startsWith("https://api.github.com/")) {
        apiCount += 1;
        return jsonResponse({ ...READY_STATUS, state: "archiving" });
      }
      return new Response("404", { status: 404 });
    },
    async () => {
      const status = await pollRepoImport(TICKET, {
        timeoutMs: 0,
        until: (st) => ["done", "failed", "error"].includes(st.state),
        seedSource: fixedSeedSource(),
      });
      assert.equal(status.state, "archiving");
      assert.equal(apiCount, 1);
    }
  );
});

/* ------------------------------------------------------------------ */
/* 文案：超时/失败不得暗示已合并或已失败                                  */
/* ------------------------------------------------------------------ */

test("ticket_unreadable 与已受理等待提示明确「不代表失败/已合并」并引导上传记录", () => {
  const text = REPO_IMPORT_ERROR_TEXT.ticket_unreadable.text;
  assert.match(text, /不代表导入失败/);
  assert.match(text, /不代表已经合并/);
  assert.match(text, /上传记录/);

  const pending = decideRepoImportRetry({ code: "repo_import_pending", status: 0 });
  assert.equal(pending.action, "poll");
  assert.match(pending.hint, /不代表失败/);
  assert.match(pending.hint, /上传记录/);

  const submitTimeout = decideRepoImportRetry({
    code: "repo_import_submit_timeout",
    status: 0,
  });
  assert.equal(submitTimeout.action, "poll");
  assert.match(submitTimeout.hint, /不要重复提交/);
});
