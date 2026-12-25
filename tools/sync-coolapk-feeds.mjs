// 定时把模块索引里登记的酷安原帖抓成静态 JSON，放到 public/data/coolapk-feeds/<帖子号>.json。
//
// 为什么这样做：Cloudflare Pages 托管静态资源不限制请求次数、也不消耗 Worker 请求额度。
// 详情页只读这份静态 JSON，不再请求 Worker /coolapk-feed，别人刷详情页也刷不到额度。
//
// 用法：
//   node tools/sync-coolapk-feeds.mjs
// 可选环境变量：
//   COOLAPK_INDEX_URL  索引 JSON 地址（默认直接读 GitHub raw，不经过 Cloudflare）
//   COOLAPK_FEED_DIR   输出目录（默认 public/data/coolapk-feeds）

import { mkdir, readdir, readFile, rm } from "node:fs/promises";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { writeJsonAtomic } from "./lib/atomic-write.mjs";
import { feedIdFromSource, fetchCoolapkFeedView } from "./coolapk-feed.mjs";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const DEFAULT_INDEX_URL =
  "https://raw.githubusercontent.com/SukiSU-Community/modules-repo/main/json/modules.json";
const DEFAULT_OUT_DIR = join(ROOT, "public", "data", "coolapk-feeds");

function parseArgs(argv) {
  let indexUrl = process.env.COOLAPK_INDEX_URL || DEFAULT_INDEX_URL;
  let outDir = process.env.COOLAPK_FEED_DIR || DEFAULT_OUT_DIR;
  let delayMs = 250;
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === "--index" && argv[i + 1]) indexUrl = argv[++i];
    else if (arg.startsWith("--index=")) indexUrl = arg.slice("--index=".length);
    else if (arg === "--out" && argv[i + 1]) outDir = argv[++i];
    else if (arg.startsWith("--out=")) outDir = arg.slice("--out=".length);
    else if (arg === "--delay" && argv[i + 1]) delayMs = Number(argv[++i]) || 0;
    else if (arg.startsWith("--delay=")) delayMs = Number(arg.slice("--delay=".length)) || 0;
  }
  return { indexUrl, outDir: resolve(outDir), delayMs };
}

function sleep(ms) {
  return new Promise((r) => setTimeout(r, ms));
}

function stableKey(obj) {
  if (!obj || typeof obj !== "object") return "";
  const { syncedAt: _syncedAt, ...rest } = obj;
  return JSON.stringify(rest);
}

async function readJsonMaybe(file) {
  try {
    return JSON.parse(await readFile(file, "utf8"));
  } catch {
    return null;
  }
}

export async function syncCoolapkFeeds({
  indexUrl = DEFAULT_INDEX_URL,
  outDir = DEFAULT_OUT_DIR,
  fetchImpl = globalThis.fetch,
  now = () => Date.now(),
  delayMs = 250,
  log = console.log,
} = {}) {
  const indexRes = await fetchImpl(indexUrl, {
    headers: { accept: "application/json", "user-agent": "modules-site-coolapk-sync" },
    signal: AbortSignal.timeout(30000),
  });
  if (!indexRes.ok) throw new Error(`拉取索引失败：HTTP ${indexRes.status}`);
  const index = await indexRes.json();
  if (!index || !Array.isArray(index.modules)) throw new Error("索引 JSON 里没有 modules 数组");

  /** @type {Map<string, string>} */
  const sources = new Map();
  for (const m of index.modules) {
    const source = typeof m?.source === "string" ? m.source.trim() : "";
    const id = feedIdFromSource(source);
    if (!/^\d{4,12}$/.test(id)) continue;
    // 同一个帖子若有多条链接，优先保留带 ?s= 分享凭证的那条（酷安网页版更容易直接返回正文）。
    const prev = sources.get(id);
    if (!prev || (!prev.includes("?s=") && source.includes("?s="))) sources.set(id, source);
  }

  await mkdir(outDir, { recursive: true });
  const summary = {
    total: sources.size,
    updated: 0,
    unchanged: 0,
    kept: 0,
    notFound: 0,
    failed: 0,
    pruned: 0,
  };

  let first = true;
  for (const [id, source] of [...sources.entries()].sort((a, b) => a[0].localeCompare(b[0]))) {
    if (!first && delayMs > 0) await sleep(delayMs);
    first = false;
    const file = join(outDir, `${id}.json`);
    let payload;
    try {
      const res = await fetchCoolapkFeedView(source, fetchImpl);
      if (res.ok) {
        payload = { ...res, syncedAt: new Date(now()).toISOString() };
      } else if (res.code === "not_found") {
        payload = {
          ok: false,
          code: "not_found",
          error: res.error || "这篇帖子在酷安已经读不到了（已删除或审核中）",
          id,
          syncedAt: new Date(now()).toISOString(),
        };
        summary.notFound += 1;
      } else {
        // 抓取临时失败时保留上一次成功的静态 JSON，不拿网络波动把已有内容清掉。
        summary.failed += 1;
        summary.kept += 1;
        log(`[keep] ${id} ${res.error || "酷安暂时没有应答"}`);
        continue;
      }
    } catch (err) {
      summary.failed += 1;
      summary.kept += 1;
      log(`[keep] ${id} ${err instanceof Error ? err.message : String(err)}`);
      continue;
    }

    const existing = await readJsonMaybe(file);
    if (existing && stableKey(existing) === stableKey(payload)) {
      summary.unchanged += 1;
      continue;
    }
    await writeJsonAtomic(file, `${JSON.stringify(payload, null, 2)}\n`);
    summary.updated += 1;
    log(`[write] ${id} blocks=${payload.blocks?.length ?? 0}`);
  }

  // 索引里已经不再引用某个帖子时，清掉遗留 JSON，避免静态目录越攒越大。
  if (index.modules.length > 0) {
    for (const name of await readdir(outDir)) {
      const m = /^(\d{4,12})\.json$/.exec(name);
      if (!m || sources.has(m[1])) continue;
      await rm(join(outDir, name), { force: true });
      summary.pruned += 1;
      log(`[prune] ${m[1]}`);
    }
  }

  log(
    `酷安原帖同步完成：共 ${summary.total} 篇，更新 ${summary.updated}，未变 ${summary.unchanged}，` +
      `保留旧数据 ${summary.kept}，已删除 ${summary.notFound}，清理 ${summary.pruned}`
  );
  return summary;
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const { indexUrl, outDir, delayMs } = parseArgs(process.argv.slice(2));
  syncCoolapkFeeds({ indexUrl, outDir, delayMs }).catch((err) => {
    console.error(err instanceof Error ? err.message : err);
    process.exitCode = 1;
  });
}