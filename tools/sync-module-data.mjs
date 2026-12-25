// 定时把模块索引、处置公示与处置证据同步成 Cloudflare Pages 上的静态 JSON：
//   public/data/index.json
//   public/data/dispositions.json
//   public/data/evidence/<证据文件>.json
//
// 为什么这样做：Cloudflare Pages 托管静态资源不限制请求次数、也不消耗 Worker 请求额度（见 README）。
// 索引与公示原来是 Worker 的镜像端点（/index.json、/dispositions.json），网页每次打开、
// 每台管理器每次轮询订阅地址，都要经过 Pages 网关（Pages Functions）再转 Worker —— 每一次都算
// 一次请求额度。改成静态文件后，这两类高频读取全部免费且不限量。
//
// 为什么索引这一路还要问一次 Worker：索引里含 Worker 动态合并的字段（点赞数、评论数、Star 数、
// 社区共建覆盖），这些在仓库的 modules.json 里没有。所以每轮同步向镜像端点取一次“合并好的
// 结果”，一轮同步正常只花 1 次 Worker 请求，而不是每个访客、每台管理器各花一次。
// 镜像落后时最多再重试 2 次（单轮合计最多 3 次 Worker /index.json 请求），仍落后则报错保旧。
// 公示与证据是仓库里的纯静态文件，直接从 GitHub raw 读，不碰 Worker。
//
// 失败策略与其它静态同步一致：任何一项拉取或校验失败都保留旧文件并报错（退出码非 0），
// 不用空数据或残缺数据覆盖线上。
//
// 用法：
//   node tools/sync-module-data.mjs
// 可选环境变量：
//   MODULE_DATA_WORKER_BASE  Worker 镜像根地址（默认 https://sukisu-module-api.pages.dev）
//   MODULE_DATA_RAW_BASE     索引仓库 raw 根地址（默认 main 分支）
//   MODULE_DATA_OUT_DIR      输出目录（默认 public/data）
// 可选参数：--worker-base <url> --raw-base <url> --out-dir <dir>

import { mkdir, readdir, readFile, rm } from "node:fs/promises";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { writeJsonAtomic } from "./lib/atomic-write.mjs";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const DEFAULT_OUT_DIR = join(ROOT, "public", "data");
export const DEFAULT_WORKER_BASE = "https://sukisu-module-api.pages.dev";
export const DEFAULT_MODULES_RAW_BASE =
  "https://raw.githubusercontent.com/SukiSU-Community/modules-repo/main";
const EVIDENCE_FILE_RE = /^evidence\/[0-9a-f]{64}\.json$/;
const FETCH_TIMEOUT_MS = 30000;

function parseArgs(argv) {
  let workerBase = process.env.MODULE_DATA_WORKER_BASE || DEFAULT_WORKER_BASE;
  let rawBase = process.env.MODULE_DATA_RAW_BASE || DEFAULT_MODULES_RAW_BASE;
  let outDir = process.env.MODULE_DATA_OUT_DIR || DEFAULT_OUT_DIR;
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === "--worker-base" && argv[i + 1]) workerBase = argv[++i];
    else if (arg.startsWith("--worker-base=")) workerBase = arg.slice("--worker-base=".length);
    else if (arg === "--raw-base" && argv[i + 1]) rawBase = argv[++i];
    else if (arg.startsWith("--raw-base=")) rawBase = arg.slice("--raw-base=".length);
    else if (arg === "--out-dir" && argv[i + 1]) outDir = argv[++i];
    else if (arg.startsWith("--out-dir=")) outDir = arg.slice("--out-dir=".length);
  }
  return { workerBase, rawBase, outDir: resolve(outDir) };
}

function serialize(value) {
  return `${JSON.stringify(value, null, 2)}\n`;
}

async function readTextMaybe(file) {
  try {
    return await readFile(file, "utf8");
  } catch {
    return null;
  }
}

async function writeIfChanged(file, text) {
  if ((await readTextMaybe(file)) === text) return false;
  await writeJsonAtomic(file, text);
  return true;
}

async function fetchJson(fetchImpl, url, label) {
  let res;
  try {
    res = await fetchImpl(url, {
      headers: { accept: "application/json", "user-agent": "modules-site-data-sync" },
      signal: AbortSignal.timeout(FETCH_TIMEOUT_MS),
    });
  } catch (err) {
    throw new Error(`${label}请求失败：${err instanceof Error ? err.message : String(err)}（${url}）`);
  }
  if (!res.ok) throw new Error(`${label}返回 HTTP ${res.status}（${url}）`);
  const text = await res.text();
  try {
    return JSON.parse(text);
  } catch {
    throw new Error(`${label}不是合法 JSON（${url}）`);
  }
}

/**
 * 同步一次：索引取 Worker 合并结果，公示与证据取索引仓库 raw 文件，写入 outDir。
 * 先全部拉取并校验通过，再落盘；任何一项失败都会直接抛错，现有静态文件保持不变。
 *
 * 索引的新鲜度校验：Worker 镜像有自己的 60 秒缓存（进程内 + 边缘）。索引 PR 刚合并、dispatch
 * 立刻触发同步时，直接问镜像可能拿到合并前的旧索引，一轮同步就会把它当成「没变化」而错过
 * 下架生效。所以先读索引仓库 raw 的 modules.json 拿 `lastUpdate`，镜像回来的索引对不上就
 * 带缓存击穿参数重试，直到镜像追上或超过重试次数（仍然对不上则报错保留旧静态文件，下一轮再同步）。
 * 口径：首轮 1 次 + 最多 2 次重试，单轮最多 3 次 Worker /index.json 请求。
 */
export async function syncModuleData({
  workerBase = DEFAULT_WORKER_BASE,
  rawBase = DEFAULT_MODULES_RAW_BASE,
  outDir = DEFAULT_OUT_DIR,
  fetchImpl = globalThis.fetch,
  log = console.log,
  retryDelayMs = 10000,
  maxStaleRetries = 2,
  sleepImpl = (ms) => new Promise((r) => setTimeout(r, ms)),
} = {}) {
  const wBase = String(workerBase).replace(/\/+$/, "");
  const rBase = String(rawBase).replace(/\/+$/, "");
  const out = resolve(outDir);
  const evidenceDir = join(out, "evidence");

  const rawModules = await fetchJson(fetchImpl, `${rBase}/json/modules.json`, "索引仓库模块列表");
  if (
    !rawModules ||
    typeof rawModules !== "object" ||
    Array.isArray(rawModules) ||
    !Array.isArray(rawModules.modules)
  ) {
    throw new Error("索引仓库 modules.json 里没有 modules 数组");
  }
  const wantLastUpdate = Number(rawModules.lastUpdate);
  const isFreshEnough = (idx) => {
    if (!Number.isFinite(wantLastUpdate) || wantLastUpdate <= 0) return true;
    const got = Number(idx && idx.lastUpdate);
    if (!Number.isFinite(got) || got <= 0) return true;
    return got >= wantLastUpdate;
  };

  let index = null;
  for (let attempt = 0; attempt <= maxStaleRetries; attempt += 1) {
    const url = `${wBase}/index.json?sync=${Date.now()}-${attempt}`;
    index = await fetchJson(fetchImpl, url, "索引");
    if (
      !index ||
      typeof index !== "object" ||
      Array.isArray(index) ||
      !Array.isArray(index.modules)
    ) {
      throw new Error("索引 JSON 里没有 modules 数组");
    }
    if (isFreshEnough(index)) break;
    if (attempt < maxStaleRetries) {
      log(
        `[wait] Worker 镜像索引还没追上索引仓库（镜像 lastUpdate=${index.lastUpdate}，仓库 lastUpdate=${wantLastUpdate}），${Math.round(retryDelayMs / 1000)} 秒后重试`
      );
      await sleepImpl(retryDelayMs);
    } else {
      throw new Error(
        `Worker 镜像索引仍落后于索引仓库：镜像 lastUpdate=${index.lastUpdate}，仓库 lastUpdate=${wantLastUpdate}`
      );
    }
  }

  const dispositions = await fetchJson(fetchImpl, `${rBase}/json/dispositions.json`, "处置公示");
  if (
    !dispositions ||
    typeof dispositions !== "object" ||
    Array.isArray(dispositions) ||
    !Array.isArray(dispositions.dispositions)
  ) {
    throw new Error("处置公示 JSON 里没有 dispositions 数组");
  }

  const evidenceFiles = new Set();
  for (const d of dispositions.dispositions) {
    const list = d && Array.isArray(d.evidence) ? d.evidence : [];
    for (const ev of list) {
      const file = String((ev && ev.file) || "").trim();
      if (!file) continue;
      if (!EVIDENCE_FILE_RE.test(file)) {
        throw new Error(`处置公示里的证据文件名不合规范：${file}`);
      }
      evidenceFiles.add(file);
    }
  }

  const evidencePayloads = new Map();
  for (const file of [...evidenceFiles].sort()) {
    const json = await fetchJson(fetchImpl, `${rBase}/${file}`, `证据 ${file} `);
    if (!json || typeof json !== "object") throw new Error(`证据 ${file} 不是 JSON 对象`);
    evidencePayloads.set(file, json);
  }

  await mkdir(out, { recursive: true });
  await mkdir(evidenceDir, { recursive: true });

  const summary = {
    indexUpdated: await writeIfChanged(join(out, "index.json"), serialize(index)),
    dispositionsUpdated: await writeIfChanged(join(out, "dispositions.json"), serialize(dispositions)),
    evidenceUpdated: 0,
    evidenceUnchanged: 0,
    evidencePruned: 0,
  };

  for (const [file, payload] of evidencePayloads) {
    const name = file.slice("evidence/".length);
    if (await writeIfChanged(join(evidenceDir, name), serialize(payload))) {
      summary.evidenceUpdated += 1;
      log(`[write] evidence/${name}`);
    } else {
      summary.evidenceUnchanged += 1;
    }
  }

  const expected = new Set([...evidencePayloads.keys()].map((f) => f.slice("evidence/".length)));
  for (const name of await readdir(evidenceDir)) {
    if (!name.endsWith(".json") || expected.has(name)) continue;
    await rm(join(evidenceDir, name), { force: true });
    summary.evidencePruned += 1;
    log(`[prune] evidence/${name}`);
  }

  log(
    `索引 / 公示静态数据同步完成：索引${summary.indexUpdated ? "已更新" : "未变"}，` +
      `公示${summary.dispositionsUpdated ? "已更新" : "未变"}，` +
      `证据更新 ${summary.evidenceUpdated} / 未变 ${summary.evidenceUnchanged} / 清理 ${summary.evidencePruned}`
  );
  return summary;
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const { workerBase, rawBase, outDir } = parseArgs(process.argv.slice(2));
  syncModuleData({ workerBase, rawBase, outDir }).catch((err) => {
    console.error(err instanceof Error ? err.message : err);
    process.exitCode = 1;
  });
}