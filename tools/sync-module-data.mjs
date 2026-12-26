// 定时把模块索引、处置公示、处置证据与 Worker 公共投影快照同步成 Cloudflare Pages 上的静态 JSON：
//   public/data/index.json          ← modules-repo json/pub/index.json 原样落盘（合并热度后的完整索引）
//   public/data/dispositions.json
//   public/data/evidence/<证据文件>.json
//   public/data/pub/manifest.json   ← 增量清单（每文件 sha256/bytes，manifest 自身不在 files 里）
//   public/data/pub/index.json
//   public/data/pub/ownership.json（或 ownership/<kind>-<prefix>.json 分片）
//   public/data/pub/mine.json
//   public/data/pub/progress.json
//   public/data/pub/reports.json
//   public/data/pub/comments/<id>.json
//   public/data/pub/edits/<id>.json
//
// 为什么这样做（计划 §14 Task G / C4）：
// Cloudflare Pages 托管静态资源不限制请求次数、也不消耗 Worker 请求额度（见 README）。
// 2026-12 起 Worker 新增「公共投影导出器」（contrib/worker/src/pub-export.ts，Task F）：
// 每 10~15 分钟把归属台账、我的模块、进度、举报队列、评论、共建、合并索引等公共只读数据
// 汇总提交到 modules-repo main 分支的 json/pub/ 目录，并写 manifest.json 作为增量入口。
// 本脚本不再请求 Worker（旧的 DEFAULT_WORKER_BASE 与索引新鲜度重试已删除），改为：
//   1. 先拉 json/pub/manifest.json；
//   2. 按 manifest.files 里的 sha256/bytes 只下载变化文件到 public/data/pub/（分片文件同样在清单内）；
//   3. 删除 public/data/pub/ 下不在清单里的旧文件（导出器只增不删，本地要自己清理）；
//   4. 把 pub/index.json 原样复制成 public/data/index.json（管理器订阅地址与网页 INDEX_URL 不变）。
// 公示与证据仍是 modules-repo 里的纯静态文件，直接从 GitHub raw 读，不碰 Worker。
//
// 兜底链：raw.githubusercontent.com 国内偶尔不稳，每个仓库文件依次尝试 jsDelivr / fastly / gcore
// 的 gh 镜像（镜像只在 raw 失败时才会被请求，正常路径仍是 raw）。
//
// 失败策略与其它静态同步一致：manifest 拉不到 / 校验不过 / 任一文件 sha256 不符时直接抛错，
// 旧的 manifest 与旧文件保留不动（manifest 最后才落盘），不用残缺快照覆盖线上。
//
// 用法：
//   node tools/sync-module-data.mjs
// 可选环境变量：
//   MODULE_DATA_RAW_BASE    索引仓库 raw 根地址（默认 main 分支）
//   MODULE_DATA_PUB_MIRRORS 逗号分隔的镜像根地址（默认 jsDelivr 三家，置空则只用 raw）
//   MODULE_DATA_OUT_DIR     输出目录（默认 public/data）
// 可选参数：--raw-base <url> --out-dir <dir> [--pub-mirrors <a,b,c>]

import { mkdir, readdir, readFile, rename, rm, rmdir, writeFile } from "node:fs/promises";
import { createHash } from "node:crypto";
import { basename, dirname, join, relative, resolve, sep } from "node:path";
import { fileURLToPath } from "node:url";
import { writeJsonAtomic } from "./lib/atomic-write.mjs";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const DEFAULT_OUT_DIR = join(ROOT, "public", "data");
export const DEFAULT_MODULES_RAW_BASE =
  "https://raw.githubusercontent.com/SukiSU-Community/modules-repo/main";
// 镜像根地址拼法与 raw 一致：<mirror>/<仓库内相对路径>。
export const DEFAULT_PUB_MIRRORS = [
  "https://cdn.jsdelivr.net/gh/SukiSU-Community/modules-repo@main",
  "https://fastly.jsdelivr.net/gh/SukiSU-Community/modules-repo@main",
  "https://gcore.jsdelivr.net/gh/SukiSU-Community/modules-repo@main",
];
const PUB_PREFIX = "json/pub/";
const EVIDENCE_FILE_RE = /^evidence\/[0-9a-f]{64}\.json$/;
const FETCH_TIMEOUT_MS = 30000;
const USER_AGENT = "modules-site-data-sync";
// pub-export 合并期间可能读到跨提交的 manifest/文件组合：整轮重拉清单最多 4 次。
const PUB_SYNC_ATTEMPTS = 4;
const PUB_SYNC_RETRY_DELAY_MS = 500;
const SHA256_RE = /^[0-9a-f]{64}$/;

// pub 目录允许落盘的相对路径白名单（manifest 由可信导出器生成，这里仍做一遍路径消毒，
// 防止清单被污染后写出目录：根目录五个投影 + comments/edits/ownership 三个子目录的单层 JSON）。
const PUB_ROOT_FILE_RE = /^(?:index|ownership|mine|progress|reports)\.json$/;
const PUB_DIR_FILE_RE = /^(?:comments|edits|ownership)\/[A-Za-z0-9][A-Za-z0-9._-]*\.json$/;

function parseArgs(argv) {
  let rawBase = process.env.MODULE_DATA_RAW_BASE || DEFAULT_MODULES_RAW_BASE;
  let outDir = process.env.MODULE_DATA_OUT_DIR || DEFAULT_OUT_DIR;
  let mirrors = process.env.MODULE_DATA_PUB_MIRRORS
    ? process.env.MODULE_DATA_PUB_MIRRORS.split(",").map((s) => s.trim()).filter(Boolean)
    : DEFAULT_PUB_MIRRORS;
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === "--raw-base" && argv[i + 1]) rawBase = argv[++i];
    else if (arg.startsWith("--raw-base=")) rawBase = arg.slice("--raw-base=".length);
    else if (arg === "--out-dir" && argv[i + 1]) outDir = argv[++i];
    else if (arg.startsWith("--out-dir=")) outDir = arg.slice("--out-dir=".length);
    else if (arg === "--pub-mirrors" && argv[i + 1]) {
      mirrors = argv[++i].split(",").map((s) => s.trim()).filter(Boolean);
    } else if (arg.startsWith("--pub-mirrors=")) {
      mirrors = arg.slice("--pub-mirrors=".length).split(",").map((s) => s.trim()).filter(Boolean);
    }
  }
  return { rawBase, outDir: resolve(outDir), mirrors };
}

function serialize(value) {
  return `${JSON.stringify(value, null, 2)}\n`;
}

function sha256Hex(buf) {
  return createHash("sha256").update(buf).digest("hex");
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

/** 二进制原子写：先写同目录临时文件再 rename，避免半成品 JSON 被同步到部署目录。 */
let tmpSeq = 0;
async function writeBytesAtomic(file, buf) {
  const dir = dirname(file);
  await mkdir(dir, { recursive: true });
  const tmp = join(dir, `.${basename(file)}.tmp-${process.pid}-${Date.now()}-${tmpSeq++}`);
  try {
    await writeFile(tmp, buf);
    await rename(tmp, file);
  } catch (err) {
    await rm(tmp, { force: true });
    throw err;
  }
}

/**
 * 按 raw → jsDelivr 镜像顺序拉一个仓库内文件，返回 Buffer。
 * 所有候选都失败才抛错（错误里带上最后一个候选的原因，便于 Actions 日志排障）。
 */
async function fetchRepoBytes(fetchImpl, rawBase, mirrors, repoPath, label) {
  const rBase = String(rawBase).replace(/\/+$/, "");
  const candidates = [
    `${rBase}/${repoPath}`,
    ...(mirrors || []).map((m) => `${String(m).replace(/\/+$/, "")}/${repoPath}`),
  ];
  let lastErr = null;
  for (const url of candidates) {
    let res;
    try {
      res = await fetchImpl(url, {
        headers: { accept: "application/json", "user-agent": USER_AGENT },
        signal: AbortSignal.timeout(FETCH_TIMEOUT_MS),
      });
    } catch (err) {
      lastErr = new Error(
        `${label}请求失败：${err instanceof Error ? err.message : String(err)}（${url}）`
      );
      continue;
    }
    if (!res.ok) {
      lastErr = new Error(`${label}返回 HTTP ${res.status}（${url}）`);
      continue;
    }
    const buf = Buffer.from(await res.arrayBuffer());
    return { buf, url };
  }
  throw lastErr || new Error(`${label}所有下载源均失败：${repoPath}`);
}

async function fetchRepoJson(fetchImpl, rawBase, mirrors, repoPath, label) {
  const { buf } = await fetchRepoBytes(fetchImpl, rawBase, mirrors, repoPath, label);
  try {
    return JSON.parse(buf.toString("utf8"));
  } catch {
    throw new Error(`${label}不是合法 JSON（${repoPath}）`);
  }
}

/**
 * 把 manifest.files 的键（完整仓库路径 json/pub/<rel>）消毒成 pub 目录内的相对路径。
 * 合法：根目录五个投影，或 comments/edits/ownership 下单层文件；拒绝目录穿越与反斜杠。
 */
export function safePubRel(manifestKey) {
  const key = String(manifestKey || "").replace(/\\/g, "/");
  if (!key.startsWith(PUB_PREFIX)) return null;
  const rel = key.slice(PUB_PREFIX.length);
  if (!rel || rel.startsWith("/") || rel.includes("\0")) return null;
  const segments = rel.split("/");
  if (segments.some((seg) => seg === "" || seg === "." || seg === "..")) return null;
  if (PUB_ROOT_FILE_RE.test(rel) || PUB_DIR_FILE_RE.test(rel)) return rel;
  return null;
}

function validateManifest(manifest) {
  if (!manifest || typeof manifest !== "object" || Array.isArray(manifest)) {
    throw new Error("pub/manifest.json 不是 JSON 对象");
  }
  if (manifest.v !== 1) throw new Error(`pub/manifest.json 的 v 不受支持：${String(manifest.v)}`);
  if (!manifest.files || typeof manifest.files !== "object" || Array.isArray(manifest.files)) {
    throw new Error("pub/manifest.json 缺少 files 对象");
  }
  const indexKey = `${PUB_PREFIX}index.json`;
  if (!Object.prototype.hasOwnProperty.call(manifest.files, indexKey)) {
    throw new Error("pub/manifest.json 的 files 缺少 json/pub/index.json（导出器可能尚未跑首轮）");
  }
  for (const [key, entry] of Object.entries(manifest.files)) {
    const rel = safePubRel(key);
    if (!rel) throw new Error(`manifest 含非法路径：${key}`);
    if (!entry || typeof entry !== "object" || !SHA256_RE.test(String(entry.sha256 || ""))) {
      throw new Error(`manifest 条目缺少合法 sha256：${key}`);
    }
    if (!Number.isInteger(entry.bytes) || entry.bytes < 0) {
      throw new Error(`manifest 条目 bytes 非法：${key}`);
    }
  }
}

async function localFileMatches(file, entry) {
  try {
    const buf = await readFile(file);
    if (buf.length !== entry.bytes) return false;
    return sha256Hex(buf) === entry.sha256;
  } catch {
    return false;
  }
}

/** 递归列出目录下全部文件（相对路径，使用 POSIX 分隔符）。目录不存在时返回空数组。 */
async function walkFiles(rootDir) {
  const out = [];
  async function walk(dir) {
    let entries;
    try {
      entries = await readdir(dir, { withFileTypes: true });
    } catch {
      return;
    }
    for (const ent of entries) {
      const full = join(dir, ent.name);
      if (ent.isDirectory()) await walk(full);
      else if (ent.isFile()) out.push(relative(rootDir, full).split(sep).join("/"));
    }
  }
  await walk(rootDir);
  return out;
}

/** 自底向上删除空目录（pub 下的子目录在文件清理后可能变空）；非空目录保留。 */
async function pruneEmptyDirs(rootDir) {
  async function prune(dir) {
    let entries;
    try {
      entries = await readdir(dir, { withFileTypes: true });
    } catch {
      return;
    }
    for (const ent of entries) {
      if (!ent.isDirectory()) continue;
      await prune(join(dir, ent.name));
    }
    if (dir !== rootDir) {
      // 注意：Windows 下 fs.rm 对目录即使 recursive:false 也会抛 EISDIR，空目录要用 rmdir。
      await rmdir(dir).catch(() => {});
    }
  }
  await prune(rootDir);
}

/**
 * 同步一次：公示/证据走 raw 旧链路；pub 投影走 manifest 增量。
 * 先拉取并校验，再落盘；任何一项失败都直接抛错，旧静态文件保持不变（manifest 最后写）。
 */
export async function syncModuleData({
  rawBase = DEFAULT_MODULES_RAW_BASE,
  mirrors = DEFAULT_PUB_MIRRORS,
  outDir = DEFAULT_OUT_DIR,
  fetchImpl = globalThis.fetch,
  log = console.log,
  pubRetryDelayMs = PUB_SYNC_RETRY_DELAY_MS,
} = {}) {
  const rBase = String(rawBase).replace(/\/+$/, "");
  const out = resolve(outDir);
  const evidenceDir = join(out, "evidence");
  const pubDir = join(out, "pub");

  // ── 1. 处置公示 + 证据（原有链路，逻辑保持不变）─────────────────────────
  const dispositions = await fetchRepoJson(fetchImpl, rBase, mirrors, "json/dispositions.json", "处置公示");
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
    const json = await fetchRepoJson(fetchImpl, rBase, mirrors, file, `证据 ${file} `);
    if (!json || typeof json !== "object") throw new Error(`证据 ${file} 不是 JSON 对象`);
    evidencePayloads.set(file, json);
  }

  // ── 2. pub 投影：manifest 增量同步 ────────────────────────────────────
  // pub-export 会把 manifest 与各投影文件放在同一个提交里；如果同步正好跨过这次提交，
  // 「清单」和「某个文件」可能分别来自提交前后两个版本（或不同镜像缓存进度不同），
  // 逐文件校验就会失败。这不是数据损坏，而是快照竞态：稍等重拉整份清单再比一次即可；
  // 连续多次仍不一致才当作真的校验失败（不落盘、保留旧快照）。
  //
  // 清单里的键都是 json/pub/<rel>；expected 同时包含 manifest.json 自身（本地保留但不在 files）。
  let manifest;
  let expectedRels;
  let pendingWrites;
  let pubUnchanged = 0;
  for (let attempt = 1; ; attempt++) {
    const attemptManifest = await fetchRepoJson(fetchImpl, rBase, mirrors, `${PUB_PREFIX}manifest.json`, "公共投影清单");
    validateManifest(attemptManifest);
    const attemptExpected = new Set(["manifest.json"]);
    const attemptWrites = [];
    let attemptUnchanged = 0;
    let mismatch = null;
    for (const [key, entry] of Object.entries(attemptManifest.files)) {
      const rel = safePubRel(key);
      attemptExpected.add(rel);
      const target = join(pubDir, rel);
      if (await localFileMatches(target, entry)) {
        attemptUnchanged += 1;
        continue;
      }
      let { buf } = { buf: null };
      try {
        ({ buf } = await fetchRepoBytes(fetchImpl, rBase, mirrors, key, `公共投影 ${rel}`));
      } catch (e) {
        // 合并瞬间新清单已可见、文件还没在所有镜像落地（全源 404/超时）也属于同一类快照竞态：
        // 不吞错，只是交给外层重拉清单再试；连续失败到上限仍抛原错误（旧快照保持不动）。
        const msg = e instanceof Error ? e.message : String(e);
        mismatch = `公共投影文件拉取失败：${rel}（${msg}）`;
        break;
      }
      if (buf.length !== entry.bytes || sha256Hex(buf) !== entry.sha256) {
        mismatch = `公共投影校验失败（sha256/bytes 与 manifest 不符）：${rel}`;
        break;
      }
      attemptWrites.push({ rel, buf });
    }
    if (mismatch) {
      if (attempt >= PUB_SYNC_ATTEMPTS) throw new Error(mismatch);
      log(
        `[retry] 公共投影在同步期间可能刚更新过（${mismatch}），` +
          `重拉 manifest 再试（${attempt + 1}/${PUB_SYNC_ATTEMPTS}）`
      );
      if (pubRetryDelayMs > 0) await new Promise((resolve) => setTimeout(resolve, pubRetryDelayMs * attempt));
      continue;
    }
    manifest = attemptManifest;
    expectedRels = attemptExpected;
    pendingWrites = attemptWrites;
    pubUnchanged = attemptUnchanged;
    break;
  }

  // 下载全部成功后再清理清单外旧文件（导出器只增不删，本地旧分片/旧评论要在这里清掉）。
  await mkdir(pubDir, { recursive: true });
  let pubPruned = 0;
  for (const rel of await walkFiles(pubDir)) {
    if (expectedRels.has(rel)) continue;
    await rm(join(pubDir, rel), { force: true });
    pubPruned += 1;
    log(`[prune] pub/${rel}`);
  }
  await pruneEmptyDirs(pubDir);

  let pubUpdated = 0;
  for (const { rel, buf } of pendingWrites) {
    await writeBytesAtomic(join(pubDir, rel), buf);
    pubUpdated += 1;
    log(`[write] pub/${rel}`);
  }

  // manifest 最后落盘：失败重跑时旧 manifest 仍指向旧文件集合，不会读到半套新投影。
  const manifestBuf = Buffer.from(`${serialize(manifest)}`, "utf8");
  await writeBytesAtomic(join(pubDir, "manifest.json"), manifestBuf);

  // ── 3. index.json 原样复制为 public/data/index.json（网页/管理器订阅地址不变）──
  const pubIndexPath = join(pubDir, "index.json");
  const indexBuf = await readFile(pubIndexPath);
  const indexTarget = join(out, "index.json");
  let indexUpdated = false;
  try {
    const oldBuf = await readFile(indexTarget);
    if (!oldBuf.equals(indexBuf)) {
      await writeBytesAtomic(indexTarget, indexBuf);
      indexUpdated = true;
    }
  } catch {
    await writeBytesAtomic(indexTarget, indexBuf);
    indexUpdated = true;
  }

  // ── 4. 处置公示与证据落盘（沿用原逻辑）──────────────────────────────────
  await mkdir(out, { recursive: true });
  await mkdir(evidenceDir, { recursive: true });

  const summary = {
    indexUpdated,
    dispositionsUpdated: await writeIfChanged(join(out, "dispositions.json"), serialize(dispositions)),
    evidenceUpdated: 0,
    evidenceUnchanged: 0,
    evidencePruned: 0,
    pubFiles: Object.keys(manifest.files).length,
    pubUpdated,
    pubUnchanged,
    pubPruned,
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

  const expectedEvidence = new Set([...evidencePayloads.keys()].map((f) => f.slice("evidence/".length)));
  for (const name of await readdir(evidenceDir)) {
    if (!name.endsWith(".json") || expectedEvidence.has(name)) continue;
    await rm(join(evidenceDir, name), { force: true });
    summary.evidencePruned += 1;
    log(`[prune] evidence/${name}`);
  }

  log(
    `索引 / 公示 / pub 投影同步完成：索引${summary.indexUpdated ? "已更新" : "未变"}，` +
      `公示${summary.dispositionsUpdated ? "已更新" : "未变"}，` +
      `证据更新 ${summary.evidenceUpdated} / 未变 ${summary.evidenceUnchanged} / 清理 ${summary.evidencePruned}，` +
      `pub 投影 ${summary.pubFiles} 个：更新 ${summary.pubUpdated} / 未变 ${summary.pubUnchanged} / 清理 ${summary.pubPruned}`
  );
  return summary;
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const { rawBase, outDir, mirrors } = parseArgs(process.argv.slice(2));
  syncModuleData({ rawBase, outDir, mirrors }).catch((err) => {
    console.error(err instanceof Error ? err.message : err);
    process.exitCode = 1;
  });
}
