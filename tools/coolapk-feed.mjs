// 酷安原帖 → 站点静态 JSON 的抓取与清洗。
//
// 与 contrib/worker/src/coolapk.ts 里的读取/清洗逻辑保持同一口径：
// 1. 优先用移动 UA + 原始分享链接（保留 ?s= 凭证）抓酷安网页，从内嵌 JSON 的
//    responseData.data 取帖子数据；
// 2. 拿不到再回落到桌面 UA 的 https://www.coolapk.com/feed/<id> XHR 信封；
// 3. 把正文整理成「文字 / 图片」块列表，供前端用 textContent / 受控节点渲染。
// 这个脚本只在 GitHub Actions 或本地同步时运行，不部署到 Cloudflare Worker。

const MAX_FEED_BODY_BYTES = 2 * 1024 * 1024;
const COOLAPK_FEED_TIMEOUT_MS = 15000;
const COOLAPK_FEED_BASE = "https://www.coolapk.com/feed/";
const FEED_ID_SHAPE = /^\d{4,12}$/;

const FEED_VIEW_MAX_TEXT_BLOCKS = 120;
const FEED_VIEW_MAX_BLOCK_CHARS = 8000;
const FEED_VIEW_MAX_IMAGES = 40;

const HTML_TAG_RE = /<[^>]*>/g;
const FEED_ENTITIES = { amp: "&", lt: "<", gt: ">", quot: '"', apos: "'", nbsp: " " };

const COOLAPK_HTML_MOBILE_UA =
  "Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Mobile Safari/537.36";

function isAbortLike(err) {
  return err && (err.name === "TimeoutError" || err.name === "AbortError");
}

function feedStr(v) {
  return typeof v === "string" ? v.trim() : "";
}

function feedPlainText(raw) {
  return String(raw ?? "")
    .replace(/<!--[\s\S]*?-->/g, " ")
    .replace(HTML_TAG_RE, " ")
    .replace(/&(#x?[0-9a-f]+|#\d+|[a-z]+);/gi, (all, name) => {
      if (name[0] === "#") {
        const hex = name[1].toLowerCase() === "x";
        const cp = Number.parseInt(hex ? name.slice(2) : name.slice(1), hex ? 16 : 10);
        return Number.isFinite(cp) ? String.fromCodePoint(cp) : all;
      }
      return FEED_ENTITIES[name.toLowerCase()] ?? all;
    })
    .replace(/\s+/g, " ")
    .trim();
}

/** 从出处链接里取帖子号；酷安主页链接 / 网盘链接返回 ''。 */
export function feedIdFromSource(source) {
  const v = String(source ?? "").trim();
  if (!v) return "";
  let u;
  try {
    u = new URL(/^https?:\/\//i.test(v) ? v : `https://${v}`);
  } catch {
    return "";
  }
  const host = u.hostname.toLowerCase();
  if (host !== "coolapk.com" && !host.endsWith(".coolapk.com")) return "";
  const m = /^\/feed\/(\d{1,12})(?:[/?#]|$)/.exec(u.pathname);
  return m ? m[1] : "";
}

function coolapkFeedHeaders() {
  return {
    "user-agent":
      "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36",
    accept: "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
    "accept-language": "zh-CN,zh;q=0.9",
    referer: "https://www.coolapk.com/",
    "x-requested-with": "XMLHttpRequest",
  };
}

function coolapkHtmlFeedHeaders() {
  return {
    "user-agent": COOLAPK_HTML_MOBILE_UA,
    accept: "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
    "accept-language": "zh-CN,zh;q=0.9",
    referer: "https://www.coolapk.com/",
    "x-requested-with": "XMLHttpRequest",
  };
}

export function classifyCoolapkFeed(body) {
  if (!body || typeof body !== "object" || Array.isArray(body)) return null;
  const ms = typeof body.messageStatus === "string" ? body.messageStatus : "";
  const msg = typeof body.message === "string" ? body.message : "";
  if (ms.startsWith("err_") || /captcha|verify|checkcode/i.test(ms) || msg.includes("验证码")) return null;
  if (ms !== "" && ms !== "0") return null;

  if (Number(body.status) === 400 || body.messageCode === "400") {
    return msg.includes("不存在") || msg.includes("删除") ? { kind: "not_found" } : null;
  }
  const data = body.data;
  if (Number(body.status) === 0 && data && typeof data === "object" && !Array.isArray(data)) {
    if (data.id === undefined || data.id === null) return null;
    return { kind: "ok", data };
  }
  return null;
}

export function extractJsonObjectAfter(text, key) {
  const marker = `"${key}"`;
  let idx = text.indexOf(marker);
  if (idx < 0) return null;
  const colon = text.indexOf(":", idx + marker.length);
  if (colon < 0) return null;
  let i = colon + 1;
  while (i < text.length && /\s/.test(text[i])) i += 1;
  if (text[i] !== "{") return null;
  let depth = 0;
  let inStr = false;
  let esc = false;
  for (let j = i; j < text.length; j += 1) {
    const c = text[j];
    if (inStr) {
      if (esc) esc = false;
      else if (c === "\\") esc = true;
      else if (c === '"') inStr = false;
      continue;
    }
    if (c === '"') {
      inStr = true;
      continue;
    }
    if (c === "{") depth += 1;
    else if (c === "}") {
      depth -= 1;
      if (depth === 0) {
        try {
          return JSON.parse(text.slice(i, j + 1));
        } catch {
          return null;
        }
      }
    }
  }
  return null;
}

function decodeFeedEntities(s) {
  return s.replace(/&(#x?[0-9a-f]+|#\d+|[a-z]+);/gi, (all, name) => {
    if (name[0] === "#") {
      const hex = name[1].toLowerCase() === "x";
      const cp = Number.parseInt(hex ? name.slice(2) : name.slice(1), hex ? 16 : 10);
      return Number.isFinite(cp) ? String.fromCodePoint(cp) : all;
    }
    return FEED_ENTITIES[name.toLowerCase()] ?? all;
  });
}

function feedAttr(tag, name) {
  const re = new RegExp(`\\b${name}\\s*=\\s*("([^"]*)"|'([^']*)'|([^\\s>]+))`, "i");
  const m = re.exec(tag);
  return m ? decodeFeedEntities(m[2] ?? m[3] ?? m[4] ?? "") : "";
}

function feedImageUrl(raw) {
  const s = feedStr(raw).replace(/^&amp;/, "&");
  if (!s) return "";
  try {
    const u = new URL(s, "https://www.coolapk.com/");
    const host = u.hostname.toLowerCase();
    const coolapkHost = host === "coolapk.com" || host.endsWith(".coolapk.com");
    if (u.protocol === "http:" && coolapkHost) u.protocol = "https:";
    if (u.protocol !== "https:") return "";
    return u.href;
  } catch {
    return "";
  }
}

function feedAvatarUrl(raw) {
  const s = feedStr(raw);
  if (!s) return "";
  try {
    const u = new URL(s, "https://www.coolapk.com/");
    const host = u.hostname.toLowerCase();
    if (u.protocol === "http:" && (host === "coolapk.com" || host.endsWith(".coolapk.com"))) u.protocol = "https:";
    return u.protocol === "https:" ? u.href : "";
  } catch {
    return "";
  }
}

function feedDateStringMs(raw) {
  const s = feedStr(raw);
  if (!/^\d{4}-\d{2}-\d{2}/.test(s)) return 0;
  const iso = s.includes("T") || s.includes(" ") ? s.replace(" ", "T") : `${s}T00:00:00`;
  const withZone = /(?:Z|[+-]\d{2}:?\d{2})$/i.test(iso) ? iso : `${iso}+08:00`;
  const ms = Date.parse(withZone);
  return Number.isFinite(ms) && ms > 0 ? ms : 0;
}

/** 酷安发帖时间：优先 create_time 等发帖时间戳；不能拿 lastupdate（最后修改时间）冒充发帖时间。 */
function feedTimestamp(data) {
  for (const key of ["create_time", "createTime", "post_time", "published_at", "pubdate", "dateline"]) {
    const raw = data[key];
    if (raw === undefined || raw === null || raw === "") continue;
    const n = Number(raw);
    if (Number.isFinite(n) && n > 0) return n < 1e12 ? Math.round(n * 1000) : Math.round(n);
  }
  for (const key of ["dateline", "date", "publish_date", "created_at"]) {
    const ms = feedDateStringMs(data[key]);
    if (ms) return ms;
  }
  return 0;
}

function feedPicList(data) {
  const out = [];
  const arr = data.picArr ?? data.pic_arr;
  if (Array.isArray(arr)) {
    for (const item of arr) {
      if (typeof item === "string") out.push(item);
      else if (item && typeof item === "object") {
        const u = feedStr(item.url) || feedStr(item.src) || feedStr(item.pic);
        if (u) out.push(u);
      }
    }
  } else if (typeof arr === "string" && arr.trim().startsWith("[")) {
    try {
      const parsed = JSON.parse(arr);
      if (Array.isArray(parsed)) {
        for (const item of parsed) if (typeof item === "string") out.push(item);
      }
    } catch {
      // 非法 JSON 当没有
    }
  }
  return out;
}

/** 把酷安网页版 data 收成前端可安全渲染的块列表。纯函数，不出网。 */
export function buildCoolapkFeedView(data, feedId) {
  const rawTitle = feedStr(data.message_title) || feedStr(data.ttitle) || feedStr(data.title);
  const title = feedPlainText(rawTitle).slice(0, 200);

  const userInfo =
    data.userInfo && typeof data.userInfo === "object" && !Array.isArray(data.userInfo) ? data.userInfo : null;
  const uidRaw = data.uid ?? (userInfo ? userInfo.uid : undefined);
  const uid = uidRaw === undefined || uidRaw === null ? "" : String(uidRaw).replace(/\D/g, "").slice(0, 12);
  const nickname = feedStr(data.username) || (userInfo ? feedStr(userInfo.username) : "") || feedStr(data.nickname);
  const avatar = feedAvatarUrl(
    feedStr(data.userAvatar) || (userInfo ? feedStr(userInfo.avatar) : "") || feedStr(data.avatar)
  );

  const blocks = [];
  const seenImages = new Set();
  let imageCount = 0;
  let textCount = 0;
  let truncated = false;

  const pushImage = (raw) => {
    const url = feedImageUrl(raw);
    if (!url || seenImages.has(url)) return;
    if (imageCount >= FEED_VIEW_MAX_IMAGES) {
      truncated = true;
      return;
    }
    seenImages.add(url);
    imageCount += 1;
    blocks.push({ type: "image", url });
  };
  const pushText = (raw) => {
    const text = raw.replace(/\s+/g, " ").trim();
    if (!text) return;
    if (textCount >= FEED_VIEW_MAX_TEXT_BLOCKS) {
      truncated = true;
      return;
    }
    textCount += 1;
    const clipped = text.length > FEED_VIEW_MAX_BLOCK_CHARS ? text.slice(0, FEED_VIEW_MAX_BLOCK_CHARS) : text;
    if (clipped.length < text.length) truncated = true;
    blocks.push({ type: "text", text: clipped });
  };

  for (const key of ["message_cover", "messageCover", "pic"]) {
    const cover = feedStr(data[key]);
    if (cover) pushImage(cover);
  }

  const rawMessage = typeof data.message === "string" ? data.message : "";
  const consumeHtml = (htmlIn) => {
    let html = htmlIn
      .replace(/<!--[\s\S]*?-->/g, " ")
      .replace(/<(script|style|noscript|iframe)\b[^>]*>[\s\S]*?<\/\1\s*>/gi, " ");
    const inlineImgs = [];
    html = html.replace(/<img\b[^>]*>/gi, (tag) => {
      if (/feed-emoji|emoticons\//i.test(tag)) {
        const alt = feedAttr(tag, "alt").trim().replace(/^\[+|\]+$/g, "");
        return alt ? `[${alt.slice(0, 24)}]` : " ";
      }
      const src = feedAttr(tag, "src") || feedAttr(tag, "data-original") || feedAttr(tag, "data-src");
      const url = feedImageUrl(src);
      if (!url) return " ";
      inlineImgs.push(url);
      return `\n[[CPIMG:${inlineImgs.length - 1}]]\n`;
    });
    html = html.replace(/<a\b([^>]*)>([\s\S]*?)<\/a>/gi, (_all, attrs, inner) => {
      const href = feedAttr(`<a ${attrs}>`, "href");
      const text = feedPlainText(inner);
      if (/^https?:\/\//i.test(href) && text && !text.includes(href)) return `${text} (${href})`;
      if (/^https?:\/\//i.test(href) && !text) return href;
      return text;
    });
    html = html
      .replace(/<\s*br\s*\/?>/gi, "\n")
      .replace(/<\/\s*(p|div|h[1-6]|li|blockquote|tr|pre|section|article)\s*>/gi, "\n")
      .replace(/<[^>]*>/g, " ");
    const decoded = decodeFeedEntities(html);
    for (const rawLine of decoded.split(/\n+/)) {
      const line = rawLine.trim();
      if (!line) continue;
      const parts = line.split(/(\[\[CPIMG:\d+\]\])/g);
      for (const part of parts) {
        if (!part) continue;
        const m = /^\[\[CPIMG:(\d+)\]\]$/.exec(part);
        if (m) pushImage(inlineImgs[Number(m[1])] || "");
        else pushText(part);
      }
    }
    return decoded;
  };

  const rawBlocks =
    Array.isArray(data.message_raw_output) && data.message_raw_output.length
      ? data.message_raw_output
      : Array.isArray(data.messageRawOutput)
        ? data.messageRawOutput
        : null;
  let decoded = "";
  if (rawBlocks) {
    for (const item of rawBlocks) {
      if (!item || typeof item !== "object" || Array.isArray(item)) continue;
      const type = feedStr(item.type).toLowerCase();
      if (type === "image") {
        pushImage(feedStr(item.url) || feedStr(item.pic) || feedStr(item.src));
        const cap = feedStr(item.description);
        if (cap) pushText(cap);
        continue;
      }
      const text = feedStr(item.message) || feedStr(item.text) || feedStr(item.title);
      if (text) decoded += consumeHtml(text) + "\n";
      else if (feedStr(item.url)) pushText(feedStr(item.url));
    }
  } else if (rawMessage) {
    decoded = consumeHtml(rawMessage);
  }
  for (const pic of feedPicList(data)) pushImage(pic);

  const tags = [];
  const seenTags = new Set();
  const addTag = (raw) => {
    const t = feedPlainText(raw).replace(/^#+/, "").replace(/#+$/, "").trim();
    if (!t || seenTags.has(t) || tags.length >= 12) return;
    seenTags.add(t);
    tags.push(t.slice(0, 30));
  };
  for (const t of String(data.tags ?? "").split(",")) addTag(t);
  if (!tags.length) {
    for (const m of decoded.matchAll(/#([^#\s]{1,20})#/g)) addTag(m[1]);
  }

  return {
    ok: true,
    id: feedId,
    sourceUrl: `https://www.coolapk.com/feed/${feedId}`,
    title,
    author: { uid, nickname: nickname.slice(0, 40), avatar },
    publishedAt: feedTimestamp(data),
    blocks,
    tags,
    truncated,
  };
}

function normalizeFeedSource(source, feedId) {
  const raw = String(source ?? "").trim();
  if (!raw) return "";
  let u;
  try {
    u = new URL(raw);
  } catch {
    return "";
  }
  if (u.protocol !== "https:" && u.protocol !== "http:") return "";
  if (feedIdFromSource(u.href) !== feedId) return "";
  return u.href;
}

async function fetchCoolapkHtmlFeed(source, feedId, fetchImpl, timeoutMs) {
  const src = normalizeFeedSource(source, feedId);
  if (!src) return null;
  let res;
  try {
    res = await fetchImpl(src, { headers: coolapkHtmlFeedHeaders(), signal: AbortSignal.timeout(timeoutMs) });
  } catch {
    return null;
  }
  if (!res.ok || res.status === 567) return null;
  let text;
  try {
    text = await res.text();
  } catch {
    return null;
  }
  if (!text || text.length > MAX_FEED_BODY_BYTES) return null;
  const trimmed = text.trim();
  if (trimmed.startsWith("{")) {
    try {
      const classified = classifyCoolapkFeed(JSON.parse(trimmed));
      if (classified?.kind === "ok") return { kind: "ok", data: classified.data };
      if (classified?.kind === "not_found") return { kind: "not_found" };
    } catch {
      // 继续按页面里嵌的 responseData 找
    }
  }
  const responseData = extractJsonObjectAfter(text, "responseData");
  if (responseData && typeof responseData === "object" && !Array.isArray(responseData)) {
    const data = responseData.data;
    if (data && typeof data === "object" && !Array.isArray(data) && data.id !== undefined && data.id !== null) {
      return { kind: "ok", data };
    }
  }
  if (/内容不存在|已被删除/.test(text) && !/扫码查看详情/.test(text)) return { kind: "not_found" };
  return null;
}

async function fetchCoolapkXhrFeed(feedId, fetchImpl, timeoutMs) {
  if (!FEED_ID_SHAPE.test(feedId)) return { kind: "unavailable", reason: "出处链接里没有可用的帖子号" };
  let res;
  try {
    res = await fetchImpl(COOLAPK_FEED_BASE + feedId, {
      headers: coolapkFeedHeaders(),
      signal: AbortSignal.timeout(timeoutMs),
    });
  } catch (e) {
    return {
      kind: "unavailable",
      reason: isAbortLike(e)
        ? `酷安应答超时（${timeoutMs}ms 内没回）`
        : `酷安不可达（${e instanceof Error ? e.message : String(e)}）`,
    };
  }
  if (res.status === 567) return { kind: "unavailable", reason: "酷安把这次读取当机器请求拦掉了（HTTP 567）" };
  if (!res.ok) return { kind: "unavailable", reason: `酷安返回 HTTP ${res.status}` };
  let body;
  try {
    const len = Number(res.headers.get("content-length") ?? "");
    if (Number.isFinite(len) && len > MAX_FEED_BODY_BYTES) return { kind: "unavailable", reason: "酷安应答过大" };
    const text = await res.text();
    if (text.length > MAX_FEED_BODY_BYTES) return { kind: "unavailable", reason: "酷安应答过大" };
    body = JSON.parse(text);
  } catch (e) {
    return {
      kind: "unavailable",
      reason: isAbortLike(e)
        ? `酷安应答超时（正文在 ${timeoutMs}ms 内没读完）`
        : `酷安应答读不懂（${e instanceof Error ? e.message : String(e)}）`,
    };
  }
  const c = classifyCoolapkFeed(body);
  if (!c) return { kind: "unavailable", reason: "酷安应答里没有读得懂的帖子正文" };
  if (c.kind === "not_found") return { kind: "not_found" };
  return { kind: "ok", data: c.data };
}

/**
 * 抓取并清洗一篇酷安帖子。
 * 返回 { ok:true, ...view }；失败返回 { ok:false, code:'bad_source'|'not_found'|'unavailable', error }。
 */
export async function fetchCoolapkFeedView(source, fetchImpl = globalThis.fetch, timeoutMs = COOLAPK_FEED_TIMEOUT_MS) {
  const src = String(source ?? "").trim();
  const feedId = feedIdFromSource(src);
  if (!FEED_ID_SHAPE.test(feedId)) {
    return { ok: false, code: "bad_source", error: "出处链接里没有可用的帖子号" };
  }
  let res = await fetchCoolapkHtmlFeed(src, feedId, fetchImpl, timeoutMs);
  if (!res) res = await fetchCoolapkXhrFeed(feedId, fetchImpl, timeoutMs);
  if (res.kind === "not_found") {
    return { ok: false, code: "not_found", error: "这篇帖子在酷安已经读不到了（已删除或审核中）" };
  }
  if (res.kind !== "ok") {
    return { ok: false, code: "unavailable", error: res.reason || "酷安暂时没有应答" };
  }
  return buildCoolapkFeedView(res.data, feedId);
}