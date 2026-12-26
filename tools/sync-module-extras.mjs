// 定时把模块的 GitHub README 与 Releases 抓成静态 JSON：
//   public/data/readmes/<模块 id>.json
//   public/data/releases/<模块 id>.json
//
// 为什么这样做：Cloudflare Pages 托管静态资源不限制请求次数、也不消耗 Worker 请求额度。
// 网页只读这份静态 JSON，不在浏览器里逐个访问 GitHub，也不消耗访问者的 GitHub API 额度。
//
// 用法：
//   node tools/sync-module-extras.mjs
// 可选环境变量：
//   MODULES_INDEX_URL   索引 JSON 地址（默认直接读 GitHub raw，不经过 Cloudflare）
//   MODULE_README_DIR   输出目录（默认 public/data/readmes）
//   MODULE_RELEASES_DIR 输出目录（默认 public/data/releases）
//   GITHUB_TOKEN        可选：只读 token，用于提高 GitHub Releases API 的额度上限
//
// 可选参数：--index <url> --readme-out <dir> --releases-out <dir> --delay <ms> --only <id>

import { mkdir, readdir, readFile, rm } from "node:fs/promises";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { writeJsonAtomic } from "./lib/atomic-write.mjs";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const DEFAULT_INDEX_URL =
  "https://raw.githubusercontent.com/SukiSU-Community/modules-repo/main/json/modules.json";
const DEFAULT_README_DIR = join(ROOT, "public", "data", "readmes");
const DEFAULT_RELEASES_DIR = join(ROOT, "public", "data", "releases");
const RELEASE_PAGE_SIZE = 100;
const MAX_RELEASE_PAGES = 5;

function parseArgs(argv) {
  let indexUrl = process.env.MODULES_INDEX_URL || DEFAULT_INDEX_URL;
  let readmeOut = process.env.MODULE_README_DIR || DEFAULT_README_DIR;
  let releasesOut = process.env.MODULE_RELEASES_DIR || DEFAULT_RELEASES_DIR;
  let delayMs = 150;
  let only = "";
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === "--index" && argv[i + 1]) indexUrl = argv[++i];
    else if (arg.startsWith("--index=")) indexUrl = arg.slice("--index=".length);
    else if (arg === "--readme-out" && argv[i + 1]) readmeOut = argv[++i];
    else if (arg.startsWith("--readme-out=")) readmeOut = arg.slice("--readme-out=".length);
    else if (arg === "--releases-out" && argv[i + 1]) releasesOut = argv[++i];
    else if (arg.startsWith("--releases-out=")) releasesOut = arg.slice("--releases-out=".length);
    else if (arg === "--delay" && argv[i + 1]) delayMs = Number(argv[++i]) || 0;
    else if (arg.startsWith("--delay=")) delayMs = Number(arg.slice("--delay=".length)) || 0;
    else if (arg === "--only" && argv[i + 1]) only = String(argv[++i]).trim();
    else if (arg.startsWith("--only=")) only = arg.slice("--only=".length).trim();
  }
  return { indexUrl, readmeOut: resolve(readmeOut), releasesOut: resolve(releasesOut), delayMs, only };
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

/** 模块 id 直接当文件名；只接受常规字符，避免路径穿越或奇怪的 URL。 */
export function safeFileId(raw) {
  const id = String(raw || "").trim();
  return /^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$/.test(id) ? id : "";
}

export function safeHttpUrl(raw) {
  try {
    const u = new URL(String(raw || "").trim());
    return u.protocol === "https:" || u.protocol === "http:" ? u.href : "";
  } catch {
    return "";
  }
}

/** 从 GitHub 仓库地址取 owner/repo；不是 GitHub 或形状不对返回 ""。 */
export function repoSlugOf(raw) {
  try {
    const u = new URL(String(raw || "").trim());
    if (!/(^|\.)github\.com$/i.test(u.hostname)) return "";
    const parts = u.pathname.replace(/^\/+|\/+$/g, "").split("/");
    if (parts.length < 2) return "";
    const owner = parts[0].trim();
    const repo = parts[1].replace(/\.git$/i, "").trim();
    if (!owner || !repo) return "";
    return `${owner}/${repo}`;
  } catch {
    return "";
  }
}

/** 有 GitHub Release 证据的版本标签（checksums.txt@<branch> 不算 Release）。 */
export function releaseTagsOfModule(m) {
  const tags = new Set();
  const versions = Array.isArray(m && m.versions) ? m.versions : [];
  for (const v of versions) {
    const tag = String((v && v.repoTag) || "").trim();
    if (!tag || /^checksums\.txt@/i.test(tag)) continue;
    tags.add(tag);
  }
  return tags;
}

/** 静态 Releases 的结构版本：v2 起每条 release 带上可安装的 zip 资产，App 端也能直接吃静态文件。 */
export const RELEASES_SCHEMA_VERSION = 2;

function slimAsset(raw) {
  if (!raw || typeof raw !== "object") return null;
  const name = String(raw.name || "").trim();
  const url = safeHttpUrl(raw.browser_download_url);
  if (!name || !url || !name.toLowerCase().endsWith(".zip")) return null;
  const size = Number(raw.size);
  const count = Number(raw.download_count);
  return {
    name,
    browser_download_url: url,
    size: Number.isFinite(size) && size >= 0 ? size : 0,
    download_count: Number.isFinite(count) && count >= 0 ? Math.trunc(count) : 0,
    digest: typeof raw.digest === "string" ? raw.digest.trim() : "",
  };
}

/**
 * 从 /releases 响应里只保留站点需要的字段，并裁掉超长正文，控制静态 JSON 体积。
 * v2 起保留 zip 资产（名称/地址/大小/下载数/摘要），这样 App 端读静态 Release 也能直接安装；
 * 网页端目前用不到 assets，多出来的字段会被它忽略。
 */
export function slimRelease(raw) {
  if (!raw || typeof raw !== "object") return null;
  const tag = String(raw.tag_name || "").trim();
  if (!tag || raw.draft === true) return null;
  const body = String(raw.body || "").replace(/\r\n?/g, "\n").trim();
  const assets = (Array.isArray(raw.assets) ? raw.assets : [])
    .map(slimAsset)
    .filter(Boolean)
    .slice(0, 20);
  return {
    tag_name: tag,
    name: String(raw.name || "").trim(),
    body: body.length > 12000 ? body.slice(0, 12000) : body,
    prerelease: raw.prerelease === true,
    published_at: String(raw.published_at || raw.created_at || ""),
    created_at: String(raw.created_at || ""),
    html_url: safeHttpUrl(raw.html_url),
    assets,
  };
}

async function fetchOneReadme(url, fetchImpl) {
  const res = await fetchImpl(url, {
    headers: { accept: "text/plain, text/markdown, */*", "user-agent": "modules-site-extras-sync" },
    signal: AbortSignal.timeout(20000),
  });
  if (!res.ok) return { ok: false, status: res.status };
  const text = await res.text();
  const trimmed = text.trim();
  if (!trimmed || /^404:\s*Not Found/i.test(trimmed)) return { ok: false, status: 404 };
  return { ok: true, text: text.length > 200000 ? text.slice(0, 200000) : text };
}

/**
 * 读模块 README：有 readmeUrl 就按它读；否则按 GitHub 的 HEAD（默认分支）→ main → master 顺序试。
 * HEAD 能正确落到 LSPosed/LSPosed 这类默认分支不是 main/master 的仓库，避免读到旧分支的过期 README。
 * 返回 null 表示模块没有仓库也没有 readmeUrl；返回 {ok:false} 表示仓库存在但根目录没有 README。
 */
export async function fetchModuleReadmeForSync(m, fetchImpl) {
  const explicit = safeHttpUrl(m && m.readmeUrl);
  if (explicit) {
    const hit = await fetchOneReadme(explicit, fetchImpl);
    if (!hit.ok) {
      if (hit.status === 404) return { ok: false, notFound: true };
      throw new Error(`README HTTP ${hit.status}`);
    }
    const dir = explicit.replace(/[^/]*$/, "");
    return { ok: true, text: hit.text, baseUrl: dir, pageBase: dir, sourceUrl: explicit };
  }
  const ownerRepo = repoSlugOf(m && m.repoUrl);
  if (!ownerRepo) return null;
  let lastErr = null;
  for (const branch of ["HEAD", "main", "master"]) {
    const url = `https://raw.githubusercontent.com/${ownerRepo}/${branch}/README.md`;
    const hit = await fetchOneReadme(url, fetchImpl);
    if (hit.ok) {
      return {
        ok: true,
        text: hit.text,
        baseUrl: `https://raw.githubusercontent.com/${ownerRepo}/${branch}/`,
        pageBase: `https://github.com/${ownerRepo}/blob/${branch}/`,
        sourceUrl: url,
      };
    }
    if (hit.status && hit.status !== 404) lastErr = new Error(`README HTTP ${hit.status}`);
  }
  if (lastErr) throw lastErr;
  return { ok: false, notFound: true };
}

export async function fetchReleasesForRepo(ownerRepo, token, fetchImpl) {
  const baseHeaders = {
    accept: "application/vnd.github+json",
    "user-agent": "modules-site-extras-sync",
    "x-github-api-version": "2022-11-28",
  };
  const out = [];
  const seen = new Set();
  for (let page = 1; page <= MAX_RELEASE_PAGES; page += 1) {
    const url = `https://api.github.com/repos/${ownerRepo}/releases?per_page=${RELEASE_PAGE_SIZE}&page=${page}`;
    const call = (headers) =>
      fetchImpl(url, { headers, signal: AbortSignal.timeout(30000) });
    let res = await call(token ? { ...baseHeaders, authorization: `Bearer ${token}` } : baseHeaders);
    // GITHUB_TOKEN 是当前仓库的安装令牌；个别情况下拿它读别的公开仓库会 404/403，退回匿名再试一次。
    if (!res.ok && token && (res.status === 403 || res.status === 404)) {
      res = await call(baseHeaders);
    }
    if (!res.ok) {
      const err = new Error(`releases HTTP ${res.status}`);
      err.status = res.status;
      // 404/410 视为上游明确不存在（仓库被删/改名/无 Release 路由）；403/429/5xx 算临时失败。
      err.notFound = res.status === 404 || res.status === 410;
      throw err;
    }
    const list = await res.json();
    if (!Array.isArray(list)) throw new Error("releases 响应不是数组");
    for (const raw of list) {
      const rel = slimRelease(raw);
      if (!rel || seen.has(rel.tag_name)) continue;
      seen.add(rel.tag_name);
      out.push(rel);
    }
    // 不满一页说明已经拿全；避免把仍在 GitHub 上、只是翻到后面的旧 Release 误判成已清理。
    if (list.length < RELEASE_PAGE_SIZE) break;
  }
  return out;
}

/**
 * 把本轮抓到的 Releases 与上一份静态快照合并：
 * - 本轮仍存在的 Release 用最新内容覆盖（重新出现的旧 Release 也会去掉 archived 标记）；
 * - 上一份里有、本轮已查不到的（作者清理了旧 Release）保留原快照并标 archived: true，
 *   这样更新日志不会随上游删除一起丢失，前端也能据此不放 404 链接。
 */
export function mergeReleaseHistory(fresh, previous) {
  const merged = [];
  const seen = new Set();
  const keyOf = (rel) => String((rel && rel.tag_name) || "").trim().toLowerCase();
  for (const rel of Array.isArray(fresh) ? fresh : []) {
    const key = keyOf(rel);
    if (!key || seen.has(key)) continue;
    seen.add(key);
    const { archived: _archived, ...clean } = rel;
    merged.push(clean);
  }
  for (const rel of Array.isArray(previous) ? previous : []) {
    const key = keyOf(rel);
    if (!key || seen.has(key)) continue;
    seen.add(key);
    // Release 被删后 GitHub 上的资产下载地址也会 404，归档快照只保留更新日志等元信息，不再挂旧资产。
    merged.push({ ...rel, archived: true, assets: [] });
  }
  return merged;
}

async function writeIfChanged(file, payload, summary, log, label) {
  const existing = await readJsonMaybe(file);
  if (existing && stableKey(existing) === stableKey(payload)) {
    summary.readmeUnchanged += label === "readme" ? 1 : 0;
    summary.releasesUnchanged += label === "releases" ? 1 : 0;
    return;
  }
  await writeJsonAtomic(file, `${JSON.stringify(payload, null, 2)}\n`);
  if (label === "readme") summary.readmeUpdated += 1;
  else summary.releasesUpdated += 1;
  log(`[write] ${label} ${payload.id || payload.repo || ""}`);
}

async function pruneDir(dir, expected, summary, log) {
  let names;
  try {
    names = await readdir(dir);
  } catch {
    return;
  }
  for (const name of names) {
    const m = /^(.+)\.json$/.exec(name);
    if (!m || expected.has(m[1])) continue;
    await rm(join(dir, name), { force: true });
    summary.pruned += 1;
    log(`[prune] ${name}`);
  }
}

export async function syncModuleExtras({
  indexUrl = DEFAULT_INDEX_URL,
  readmeOut = DEFAULT_README_DIR,
  releasesOut = DEFAULT_RELEASES_DIR,
  delayMs = 150,
  only = "",
  token = process.env.GITHUB_TOKEN || "",
  fetchImpl = globalThis.fetch,
  now = () => Date.now(),
  log = console.log,
} = {}) {
  const indexRes = await fetchImpl(indexUrl, {
    headers: { accept: "application/json", "user-agent": "modules-site-extras-sync" },
    signal: AbortSignal.timeout(30000),
  });
  if (!indexRes.ok) throw new Error(`拉取索引失败：HTTP ${indexRes.status}`);
  const index = await indexRes.json();
  if (!index || !Array.isArray(index.modules)) throw new Error("索引 JSON 里没有 modules 数组");

  const modules = index.modules.filter((m) => {
    if (!m || typeof m !== "object") return false;
    if (only && String(m.id || "").trim() !== only) return false;
    return Boolean(safeFileId(m.id));
  });
  const syncedAt = new Date(now()).toISOString();
  const summary = {
    modules: modules.length,
    readmeUpdated: 0,
    readmeUnchanged: 0,
    readmeFailed: 0,
    readmeNotFound: 0,
    releasesUpdated: 0,
    releasesUnchanged: 0,
    releasesFailed: 0,
    releasesNotFound: 0,
    pruned: 0,
  };

  await mkdir(readmeOut, { recursive: true });
  await mkdir(releasesOut, { recursive: true });

  const expectedReadmes = new Set();
  const expectedReleases = new Set();
  const releasesByRepo = new Map();
  let first = true;

  for (const m of modules) {
    const id = safeFileId(m.id);
    const hasReadmeSource = Boolean(safeHttpUrl(m.readmeUrl) || repoSlugOf(m.repoUrl));
    const releaseTags = releaseTagsOfModule(m);
    const ownerRepo = repoSlugOf(m.repoUrl);
    const hasReleases = Boolean(ownerRepo && releaseTags.size > 0);
    // 先把有来源的模块计入「应保留」集合：临时失败时旧快照不能被末尾的孤儿清理删掉。
    // 只有上游明确 404 时才从集合里拿掉并显式删文件。
    if (hasReadmeSource) expectedReadmes.add(id);
    if (hasReleases) expectedReleases.add(id);

    if (hasReadmeSource) {
      if (!first && delayMs > 0) await sleep(delayMs);
      first = false;
      const readmeFile = join(readmeOut, `${id}.json`);
      try {
        const hit = await fetchModuleReadmeForSync(m, fetchImpl);
        if (hit && hit.ok) {
          await writeIfChanged(
            readmeFile,
            {
              ok: true,
              id,
              repo: ownerRepo,
              sourceUrl: hit.sourceUrl,
              baseUrl: hit.baseUrl,
              pageBase: hit.pageBase,
              text: hit.text,
              syncedAt,
            },
            summary,
            log,
            "readme"
          );
        } else if (hit && hit.notFound) {
          // 上游明确 404（README 被删/改名/移动，或显式 readmeUrl 过期）：
          // 删掉旧静态快照，让详情页自然回退到 GitHub raw 兜底，不再长期展示过期自述。
          await rm(readmeFile, { force: true });
          expectedReadmes.delete(id);
          summary.readmeNotFound += 1;
          log(`[drop] readme ${id} 上游 404，已删除旧快照`);
        }
      } catch (err) {
        // 临时网络失败 / 5xx / 429：保留上一次成功的旧快照，不拿波动清掉已有内容。
        summary.readmeFailed += 1;
        log(`[keep] readme ${id} ${err instanceof Error ? err.message : String(err)}`);
      }
    }

    if (hasReleases) {
      if (!releasesByRepo.has(ownerRepo)) {
        if (!first && delayMs > 0) await sleep(delayMs);
        first = false;
        try {
          const releases = await fetchReleasesForRepo(ownerRepo, token, fetchImpl);
          releasesByRepo.set(ownerRepo, { ok: true, releases });
        } catch (err) {
          releasesByRepo.set(ownerRepo, {
            ok: false,
            notFound: Boolean(err && err.notFound),
            error: err instanceof Error ? err.message : String(err),
          });
        }
      }
      const rel = releasesByRepo.get(ownerRepo);
      const releasesFile = join(releasesOut, `${id}.json`);
      if (rel && rel.ok) {
        const previous = await readJsonMaybe(releasesFile);
        // 只合并同一仓库的旧快照：模块换了源码仓库时，旧仓库的 Release 不能混进新仓库。
        const previousReleases =
          previous && previous.ok !== false && previous.repo === ownerRepo && Array.isArray(previous.releases)
            ? previous.releases
            : [];
        const mergedReleases = mergeReleaseHistory(rel.releases, previousReleases);
        await writeIfChanged(
          releasesFile,
          {
            ok: true,
            schema: RELEASES_SCHEMA_VERSION,
            id,
            repo: ownerRepo,
            releases: mergedReleases,
            syncedAt,
          },
          summary,
          log,
          "releases"
        );
      } else if (rel && rel.notFound) {
        // 上游明确 404/410：仓库已不存在，旧 Release 快照一并删除。
        await rm(releasesFile, { force: true });
        expectedReleases.delete(id);
        summary.releasesNotFound += 1;
        log(`[drop] releases ${id} 上游 404，已删除旧快照`);
      } else if (rel) {
        summary.releasesFailed += 1;
        log(`[keep] releases ${id} ${rel.error || "GitHub API 请求失败"}`);
      }
    }
  }

  if (!only && index.modules.length > 0) {
    await pruneDir(readmeOut, expectedReadmes, summary, log);
    await pruneDir(releasesOut, expectedReleases, summary, log);
  }

  log(
    `README / Release 同步完成：${summary.modules} 个模块，` +
      `README 更新 ${summary.readmeUpdated} / 未变 ${summary.readmeUnchanged} / 失败 ${summary.readmeFailed} / 上游 404 ${summary.readmeNotFound}，` +
      `Releases 更新 ${summary.releasesUpdated} / 未变 ${summary.releasesUnchanged} / 失败 ${summary.releasesFailed} / 上游 404 ${summary.releasesNotFound}，` +
      `清理 ${summary.pruned}`
  );
  return summary;
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const { indexUrl, readmeOut, releasesOut, delayMs, only } = parseArgs(process.argv.slice(2));
  syncModuleExtras({ indexUrl, readmeOut, releasesOut, delayMs, only }).catch((err) => {
    console.error(err instanceof Error ? err.message : err);
    process.exitCode = 1;
  });
}