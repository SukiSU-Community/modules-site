// 酷安原帖 → 站点静态 JSON 的抓取与清洗。
//
// 抓取按「成功率优先」依次尝试（只在 GitHub Actions 或本地同步时运行，不部署到 Worker）：
// 1. 移动 UA（Android）+ 原始分享链接（保留 ?s= 凭证）+ XHR 头：大部分能直接拿到 JSON 包装；
// 2. 参考 coolapk-desktop 的网页版兜底：iPhone UA + XHR + X-App-Id: com.coolapk.market；
// 3. 带 s 的原始链接用普通移动网页抓一次，兼容上游直接返回服务端渲染 HTML 的情况；
// 4. 最后回落到桌面 UA 的 https://www.coolapk.com/feed/<id> XHR 信封。
// 5. 把正文整理成「文字 / 图片」块列表，供前端用 textContent / 受控节点渲染。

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
// coolapk-desktop 的 fetch_external_page 使用的移动 UA；与 XHR + X-App-Id 组合作为第二路兜底。
const COOLAPK_HTML_IPHONE_UA =
  "Mozilla/5.0 (iPhone; CPU iPhone OS 17_4 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.4 Mobile/15E148 Safari/604.1";
const COOLAPK_DESKTOP_UA =
  "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36";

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

function coolapkFeedHeaders(ua = COOLAPK_DESKTOP_UA) {
  return {
    "user-agent": ua,
    accept: "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
    "accept-language": "zh-CN,zh;q=0.9",
    referer: "https://www.coolapk.com/",
    "x-requested-with": "XMLHttpRequest",
  };
}

function coolapkHtmlFeedHeaders(ua = COOLAPK_HTML_MOBILE_UA, xhr = true) {
  const headers = {
    "user-agent": ua,
    accept: "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
    "accept-language": "zh-CN,zh;q=0.9",
    referer: "https://www.coolapk.com/",
  };
  if (xhr) headers["x-requested-with"] = "XMLHttpRequest";
  return headers;
}

// 与 coolapk-desktop 的 fetch_external_page 保持同一种网页版识别方式：
// 移动 UA + XHR + X-App-Id，可以让网页端按动态接口口径返回完整 JSON。
function coolapkIphoneWebFeedHeaders() {
  return {
    "user-agent": COOLAPK_HTML_IPHONE_UA,
    accept: "text/html,application/xhtml+xml;q=0.9,*/*;q=0.8",
    "accept-language": "zh-CN,zh;q=0.9",
    referer: "https://www.coolapk.com/",
    "x-requested-with": "XMLHttpRequest",
    "x-app-id": "com.coolapk.market",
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

const FEED_VOID_TAGS = new Set([
  "area",
  "base",
  "br",
  "col",
  "embed",
  "hr",
  "img",
  "input",
  "link",
  "meta",
  "param",
  "source",
  "track",
  "wbr",
]);
const FEED_BLOCK_TAGS = new Set([
  "p",
  "div",
  "section",
  "article",
  "figure",
  "figcaption",
  "blockquote",
  "ul",
  "ol",
  "li",
  "pre",
  "hr",
  "h1",
  "h2",
  "h3",
  "h4",
  "h5",
  "h6",
  "table",
  "thead",
  "tbody",
  "tr",
  "td",
  "th",
]);
const FEED_INLINE_STYLE_TAGS = {
  strong: "bold",
  b: "bold",
  em: "italic",
  i: "italic",
  u: "underline",
  ins: "underline",
  s: "strike",
  del: "strike",
  strike: "strike",
  code: "code",
  sub: "sub",
  sup: "sup",
};
const FEED_RUN_STYLE_KEYS = ["bold", "italic", "underline", "strike", "code", "sub", "sup"];

/** 轻量 HTML 树：只保留标签、属性串和子节点，用于把酷安正文还原成块 / 行内片段。 */
function parseFeedHtmlFragment(htmlIn) {
  const html = String(htmlIn ?? "")
    .replace(/<!--[\s\S]*?-->/g, " ")
    .replace(/<(script|style|noscript|iframe)\b[^>]*>[\s\S]*?<\/\1\s*>/gi, " ");
  const root = { tag: "#root", attrs: "", children: [] };
  const stack = [root];
  const tagRe = /<\s*\/\s*([a-zA-Z][\w:-]*)\s*>|<\s*([a-zA-Z][\w:-]*)((?:"[^"]*"|'[^']*'|[^'">])*)>/g;
  let last = 0;
  let m;
  const pushText = (text) => {
    if (text) stack[stack.length - 1].children.push({ tag: "#text", text, attrs: "", children: [] });
  };
  while ((m = tagRe.exec(html))) {
    if (m.index > last) pushText(html.slice(last, m.index));
    last = m.index + m[0].length;
    if (m[1]) {
      const tag = m[1].toLowerCase();
      for (let i = stack.length - 1; i >= 1; i -= 1) {
        if (stack[i].tag === tag) {
          stack.length = i;
          break;
        }
      }
      continue;
    }
    const tag = m[2].toLowerCase();
    const rawAttrs = m[3] || "";
    const selfClosing = /\/\s*$/.test(rawAttrs) || FEED_VOID_TAGS.has(tag);
    const node = { tag, attrs: rawAttrs.replace(/\/\s*$/, " "), children: [] };
    stack[stack.length - 1].children.push(node);
    if (!selfClosing) stack.push(node);
  }
  if (last < html.length) pushText(html.slice(last));
  return root;
}

function feedNodeAttr(node, name) {
  if (!node || !node.attrs) return "";
  return feedAttr(`<x ${node.attrs}>`, name);
}

function feedNodeClass(node) {
  return feedNodeAttr(node, "class").toLowerCase();
}

function feedNodeText(node) {
  if (!node) return "";
  if (node.tag === "#text") return decodeFeedEntities(node.text);
  let out = "";
  for (const c of node.children || []) out += feedNodeText(c);
  return out;
}

function findFeedNode(node, pred) {
  if (!node) return null;
  if (pred(node)) return node;
  for (const c of node.children || []) {
    const hit = findFeedNode(c, pred);
    if (hit) return hit;
  }
  return null;
}

function feedLinkHref(raw) {
  const s = feedStr(raw);
  if (!s || /^(?:javascript|data|vbscript):/i.test(s)) return "";
  if (s.startsWith("#")) return "";
  try {
    const u = new URL(s, "https://www.coolapk.com/");
    const host = u.hostname.toLowerCase();
    if (u.protocol === "http:" && (host === "coolapk.com" || host.endsWith(".coolapk.com"))) u.protocol = "https:";
    return u.protocol === "http:" || u.protocol === "https:" ? u.href : "";
  } catch {
    return "";
  }
}

function isFeedEmojiImg(node) {
  if (!node || node.tag !== "img") return false;
  const cls = feedNodeClass(node);
  const src = feedNodeAttr(node, "src");
  return /\bfeed-emoji\b/.test(cls) || /emoticons?\//i.test(src);
}

function feedImageBlockFromImg(node, captionNode) {
  const src =
    feedNodeAttr(node, "src") || feedNodeAttr(node, "data-original") || feedNodeAttr(node, "data-src");
  const url = feedImageUrl(src);
  if (!url) return null;
  let caption = "";
  if (captionNode) caption = feedPlainText(feedNodeText(captionNode));
  else {
    const alt = feedNodeAttr(node, "alt").trim();
    if (alt && alt.length <= 140) caption = alt;
  }
  return { type: "image", url, caption: caption.slice(0, 200) };
}

function pushFeedInlineText(out, text, style, link) {
  if (!text) return;
  const next = { text };
  for (const key of FEED_RUN_STYLE_KEYS) if (style && style[key]) next[key] = true;
  if (link && link.href) {
    next.href = link.href;
    if (link.kind && link.kind !== "link") next.kind = link.kind;
  }
  const last = out[out.length - 1];
  const same =
    last &&
    last.type !== "image" &&
    last.href === next.href &&
    last.kind === next.kind &&
    FEED_RUN_STYLE_KEYS.every((key) => Boolean(last[key]) === Boolean(next[key]));
  if (same) last.text += text;
  else out.push(next);
}

/** 行内解析：保留链接（话题 / [链接] / @）、粗体斜体下划线删除线、行内代码、上下标和表情短码。 */
function parseFeedInlineNodes(nodes) {
  const out = [];
  const walk = (node, style, link) => {
    if (!node) return;
    if (node.tag === "#text") {
      // 酷安 text 片段里的原始换行就是排版换行：单换行是行内折行，空行分段。
      let s = decodeFeedEntities(node.text)
        .replace(/\r\n?/g, "\n")
        .replace(/\u00a0/g, " ")
        .replace(/[ \t\f]+/g, " ")
        .replace(/[ \t]+\n/g, "\n")
        .replace(/\n[ \t]+/g, "\n")
        .replace(/\n{3,}/g, "\n\n");
      if (!s) return;
      const prev = out[out.length - 1];
      const prevText = prev && prev.type !== "image" ? prev.text : "";
      if (s.startsWith(" ") && (!prevText || prevText.endsWith(" ") || prevText.endsWith("\n"))) {
        s = s.replace(/^ +/, "");
      }
      if (s) pushFeedInlineText(out, s, style, link);
      return;
    }
    const tag = node.tag;
    if (tag === "br") {
      pushFeedInlineText(out, "\n", style, link);
      return;
    }
    if (tag === "img") {
      if (isFeedEmojiImg(node)) {
        const alt = feedNodeAttr(node, "alt").trim().replace(/^\[+|\]+$/g, "");
        if (alt) pushFeedInlineText(out, `[${alt.slice(0, 24)}]`, style, link);
      } else {
        const img = feedImageBlockFromImg(node);
        if (img) out.push(img);
      }
      return;
    }
    if (tag === "a") {
      const cls = feedNodeClass(node);
      if (/\bcp-link-card\b/.test(cls)) return;
      const href = feedLinkHref(feedNodeAttr(node, "href"));
      let kind = "link";
      if (/\bfeed-link-tag\b/.test(cls)) kind = "topic";
      else if (/\bfeed-link-url\b/.test(cls)) kind = "url";
      else if (/\bfeed-link-uname\b/.test(cls)) kind = "mention";
      const nextLink = link || (href ? { href, kind } : null);
      const before = out.length;
      for (const c of node.children || []) walk(c, style, nextLink);
      if (out.length === before && nextLink) pushFeedInlineText(out, nextLink.href, style, nextLink);
      return;
    }
    const flag = FEED_INLINE_STYLE_TAGS[tag];
    const nextStyle = flag ? { ...style, [flag]: true } : style;
    for (const c of node.children || []) walk(c, nextStyle, link);
  };
  for (const node of nodes || []) walk(node, {}, null);
  return out;
}

function feedRunsText(runs) {
  return (runs || []).map((r) => (r.type === "image" ? "" : r.text || "")).join("");
}

/** 把空行（\n\n）拆成独立段落，保留单换行在段内。 */
function splitFeedParagraphRuns(runs) {
  const paragraphs = [[]];
  const pushPart = (run, text) => {
    if (!text) return;
    const list = paragraphs[paragraphs.length - 1];
    const last = list[list.length - 1];
    if (last && last.href === run.href && last.kind === run.kind && FEED_RUN_STYLE_KEYS.every((k) => Boolean(last[k]) === Boolean(run[k]))) {
      last.text += text;
    } else {
      list.push({ ...run, text });
    }
  };
  for (const run of runs || []) {
    if (!run || run.type === "image") continue;
    const parts = String(run.text || "").split(/\n{2,}/);
    parts.forEach((part, idx) => {
      if (idx > 0) paragraphs.push([]);
      pushPart(run, part);
    });
  }
  return paragraphs;
}

function trimFeedRuns(runs) {
  const out = [];
  for (const run of runs || []) {
    if (!run || run.type === "image") {
      if (run && run.type === "image") out.push(run);
      continue;
    }
    let text = String(run.text || "")
      .replace(/[ \t]+\n/g, "\n")
      .replace(/\n[ \t]+/g, "\n")
      .replace(/\n{3,}/g, "\n\n");
    if (!text) continue;
    const next = { ...run, text };
    const last = out[out.length - 1];
    const same =
      last &&
      last.type !== "image" &&
      last.href === next.href &&
      last.kind === next.kind &&
      FEED_RUN_STYLE_KEYS.every((key) => Boolean(last[key]) === Boolean(next[key]));
    if (same) last.text += text;
    else out.push(next);
  }
  while (out.length) {
    const first = out[0];
    if (first.type === "image") break;
    first.text = first.text.replace(/^\s+/, "");
    if (first.text) break;
    out.shift();
  }
  while (out.length) {
    const last = out[out.length - 1];
    if (last.type === "image") break;
    last.text = last.text.replace(/\s+$/, "");
    if (last.text) break;
    out.pop();
  }
  return out.filter((r) => r.type === "image" || r.text);
}

function feedHasBlockStructure(node) {
  for (const c of node.children || []) {
    if (!c.tag || c.tag === "#text") continue;
    const cls = feedNodeClass(c);
    if (cls.includes("message-image-item") || cls.includes("cp-cover-item") || cls.includes("cp-link-card")) return true;
    if (FEED_BLOCK_TAGS.has(c.tag)) return true;
    if (c.tag === "img" && !isFeedEmojiImg(c)) return true;
  }
  return false;
}

function parseFeedList(node, ordered, level, items) {
  let index = 1;
  for (const child of node.children || []) {
    if (child.tag !== "li") continue;
    const inlineNodes = (child.children || []).filter((c) => c.tag !== "ul" && c.tag !== "ol");
    const runs = trimFeedRuns(parseFeedInlineNodes(inlineNodes)).filter((r) => r.type !== "image");
    const text = feedRunsText(runs);
    if (text.trim()) {
      items.push({
        marker: ordered ? `${index}.` : "•",
        depth: level,
        text,
        runs,
      });
    }
    if (ordered) index += 1;
    for (const nested of child.children || []) {
      if (nested.tag === "ul" || nested.tag === "ol") parseFeedList(nested, nested.tag === "ol", level + 1, items);
    }
  }
}

function parseFeedLinkCard(node) {
  const url = feedLinkHref(feedNodeAttr(node, "href"));
  if (!url) return null;
  const strong = findFeedNode(node, (n) => n.tag === "strong");
  const spans = [];
  const collect = (n) => {
    if (!n) return;
    if (n.tag === "span") {
      const t = feedPlainText(feedNodeText(n));
      if (t) spans.push(t);
    }
    for (const c of n.children || []) collect(c);
  };
  collect(node);
  const urlText = spans.length ? spans[spans.length - 1] : url;
  const subtitle = spans.length >= 2 ? spans[spans.length - 2] : "";
  const title = (strong ? feedPlainText(feedNodeText(strong)) : "") || urlText || url;
  return {
    type: "linkcard",
    url,
    title: title.slice(0, 140),
    subtitle: subtitle.slice(0, 200),
    urlText: urlText.slice(0, 180),
  };
}

/** 把酷安正文 HTML 解析成富文本块（文字片段 / 图片 / 标题 / 引用 / 列表 / 代码 / 分割线 / 链接卡片）。 */
function parseFeedRichBlocks(htmlIn) {
  const root = parseFeedHtmlFragment(htmlIn);
  const out = [];

  const emitInline = (nodes, target) => {
    const runs = parseFeedInlineNodes(nodes);
    let cur = [];
    const flush = () => {
      const cleaned = trimFeedRuns(cur);
      cur = [];
      if (!cleaned.length) return;
      for (const paragraph of splitFeedParagraphRuns(cleaned)) {
        const para = trimFeedRuns(paragraph);
        if (!para.length) continue;
        const text = feedRunsText(para);
        if (!text.trim()) continue;
        target.push({ type: "text", text, runs: para });
      }
    };
    for (const r of runs) {
      if (r.type === "image") {
        flush();
        if (r.url) target.push(r);
      } else cur.push(r);
    }
    flush();
  };

  const parseContainer = (children, target) => {
    const pending = [];
    const flushPending = () => {
      if (!pending.length) return;
      const batch = pending.splice(0);
      emitInline(batch, target);
    };
    for (const node of children || []) {
      if (!node) continue;
      if (node.tag === "#text") {
        // 空白节点也要进 pending：两个行内标签之间用来分词的单个空格就藏在里面。
        pending.push(node);
        continue;
      }
      const tag = node.tag;
      const cls = feedNodeClass(node);
      if (tag === "img") {
        if (isFeedEmojiImg(node)) {
          pending.push(node);
          continue;
        }
        flushPending();
        const img = feedImageBlockFromImg(node);
        if (img) target.push(img);
        continue;
      }
      if (cls.includes("message-image-item") || cls.includes("cp-cover-item")) {
        flushPending();
        const imgNode = findFeedNode(node, (n) => n.tag === "img" && !isFeedEmojiImg(n));
        const capNode = findFeedNode(node, (n) => feedNodeClass(n).includes("image-caption"));
        const img = imgNode ? feedImageBlockFromImg(imgNode, capNode) : null;
        if (img) target.push(img);
        continue;
      }
      if (/\bcp-link-card\b/.test(cls)) {
        flushPending();
        const card = parseFeedLinkCard(node);
        if (card) target.push(card);
        continue;
      }
      if (tag === "br") {
        pending.push(node);
        continue;
      }
      if (tag === "blockquote") {
        flushPending();
        const inner = [];
        parseContainer(node.children || [], inner);
        if (inner.length) target.push({ type: "quote", blocks: inner });
        continue;
      }
      if (tag === "ul" || tag === "ol") {
        flushPending();
        const items = [];
        parseFeedList(node, tag === "ol", 0, items);
        if (items.length) target.push({ type: "list", ordered: tag === "ol", items });
        continue;
      }
      if (tag === "pre") {
        flushPending();
        const text = feedNodeText(node).replace(/\r\n?/g, "\n").replace(/^\n+|\n+$/g, "");
        if (text.trim()) target.push({ type: "code", text });
        continue;
      }
      if (tag === "hr") {
        flushPending();
        target.push({ type: "hr" });
        continue;
      }
      if (/^h[1-6]$/.test(tag)) {
        flushPending();
        const runs = trimFeedRuns(parseFeedInlineNodes(node.children || [])).filter((r) => r.type !== "image");
        const text = feedRunsText(runs);
        if (text.trim()) target.push({ type: "heading", level: Number(tag[1]), text, runs });
        continue;
      }
      if (["p", "div", "section", "article", "figure", "figcaption", "center", "main"].includes(tag)) {
        flushPending();
        if (feedHasBlockStructure(node)) parseContainer(node.children || [], target);
        else emitInline(node.children || [], target);
        continue;
      }
      if (["table", "thead", "tbody", "tr", "td", "th"].includes(tag)) {
        flushPending();
        parseContainer(node.children || [], target);
        continue;
      }
      pending.push(node);
    }
    flushPending();
  };

  parseContainer(root.children, out);
  return out;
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

  const pushImage = (raw, caption = "", target = blocks) => {
    const url = feedImageUrl(raw);
    if (!url || seenImages.has(url)) return;
    if (imageCount >= FEED_VIEW_MAX_IMAGES) {
      truncated = true;
      return;
    }
    seenImages.add(url);
    imageCount += 1;
    const block = { type: "image", url };
    const cap = feedPlainText(caption || "").slice(0, 200);
    if (cap) block.caption = cap;
    target.push(block);
  };
  const clipRuns = (runs) => {
    let remaining = FEED_VIEW_MAX_BLOCK_CHARS;
    const out = [];
    for (const run of runs || []) {
      if (!run || typeof run.text !== "string" || !run.text) continue;
      if (remaining <= 0) {
        truncated = true;
        break;
      }
      let text = run.text;
      if (text.length > remaining) {
        text = text.slice(0, remaining);
        truncated = true;
      }
      remaining -= text.length;
      out.push({ ...run, text });
    }
    return out;
  };
  const commitRichBlocks = (rawBlocksIn, target) => {
    for (const raw of rawBlocksIn || []) {
      if (!raw || typeof raw !== "object") continue;
      if (raw.type === "image") {
        pushImage(raw.url, raw.caption || "", target);
        continue;
      }
      if (raw.type === "text") {
        if (textCount >= FEED_VIEW_MAX_TEXT_BLOCKS) {
          truncated = true;
          continue;
        }
        const runs = clipRuns(raw.runs || [{ text: raw.text || "" }]);
        const text = feedRunsText(runs);
        if (!text.trim()) continue;
        textCount += 1;
        const block = { type: "text", text };
        if (runs.length > 1 || runs.some((r) => r.href || FEED_RUN_STYLE_KEYS.some((k) => r[k]))) block.runs = runs;
        target.push(block);
        continue;
      }
      if (raw.type === "heading") {
        if (textCount >= FEED_VIEW_MAX_TEXT_BLOCKS) {
          truncated = true;
          continue;
        }
        const runs = clipRuns(raw.runs || [{ text: raw.text || "" }]);
        const text = feedRunsText(runs);
        if (!text.trim()) continue;
        textCount += 1;
        const level = Math.min(6, Math.max(1, Number(raw.level) || 2));
        const block = { type: "heading", level, text };
        if (runs.length > 1 || runs.some((r) => r.href || FEED_RUN_STYLE_KEYS.some((k) => r[k]))) block.runs = runs;
        target.push(block);
        continue;
      }
      if (raw.type === "quote") {
        const inner = [];
        commitRichBlocks(raw.blocks || [], inner);
        if (inner.length) target.push({ type: "quote", blocks: inner });
        continue;
      }
      if (raw.type === "list") {
        const items = [];
        for (const rawItem of raw.items || []) {
          if (!rawItem) continue;
          const runs = clipRuns(rawItem.runs || [{ text: rawItem.text || "" }]);
          const text = feedRunsText(runs);
          if (!text.trim()) continue;
          const item = { marker: String(rawItem.marker || "•").slice(0, 8), depth: Math.max(0, Math.min(3, Number(rawItem.depth) || 0)), text };
          if (runs.length > 1 || runs.some((r) => r.href || FEED_RUN_STYLE_KEYS.some((k) => r[k]))) item.runs = runs;
          items.push(item);
        }
        if (items.length) target.push({ type: "list", ordered: Boolean(raw.ordered), items });
        continue;
      }
      if (raw.type === "code") {
        const text = String(raw.text || "").slice(0, FEED_VIEW_MAX_BLOCK_CHARS);
        if (text.trim()) target.push({ type: "code", text });
        continue;
      }
      if (raw.type === "hr") {
        target.push({ type: "hr" });
        continue;
      }
      if (raw.type === "linkcard") {
        const url = feedLinkHref(raw.url);
        if (!url) continue;
        target.push({
          type: "linkcard",
          url,
          title: String(raw.title || url).slice(0, 140),
          subtitle: String(raw.subtitle || "").slice(0, 200),
          urlText: String(raw.urlText || url).slice(0, 180),
        });
      }
    }
  };

  for (const key of ["message_cover", "messageCover", "pic"]) {
    const cover = feedStr(data[key]);
    if (cover) pushImage(cover);
  }

  const rawMessage = typeof data.message === "string" ? data.message : "";
  const rawBlocks =
    Array.isArray(data.message_raw_output) && data.message_raw_output.length
      ? data.message_raw_output
      : Array.isArray(data.messageRawOutput)
        ? data.messageRawOutput
        : null;
  if (rawBlocks) {
    for (const item of rawBlocks) {
      if (!item || typeof item !== "object" || Array.isArray(item)) continue;
      const type = feedStr(item.type).toLowerCase();
      if (type === "image") {
        pushImage(feedStr(item.url) || feedStr(item.pic) || feedStr(item.src), feedStr(item.description));
        continue;
      }
      const text = feedStr(item.message) || feedStr(item.text) || feedStr(item.title);
      if (text) commitRichBlocks(parseFeedRichBlocks(text), blocks);
      else if (feedStr(item.url)) pushImage(feedStr(item.url));
    }
  } else if (rawMessage) {
    commitRichBlocks(parseFeedRichBlocks(rawMessage), blocks);
  }
  for (const pic of feedPicList(data)) pushImage(pic);

  const collectText = (list) => {
    let out = "";
    for (const b of list || []) {
      if (!b) continue;
      if (b.type === "text" || b.type === "heading") out += `${b.text || ""}\n`;
      else if (b.type === "quote") out += collectText(b.blocks);
      else if (b.type === "list") out += (b.items || []).map((i) => i.text || "").join("\n") + "\n";
      else if (b.type === "code") out += `${b.text || ""}\n`;
      else if (b.type === "linkcard") out += `${b.title || ""} ${b.url || ""}\n`;
    }
    return out;
  };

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
    const decodedText = collectText(blocks);
    for (const m of decodedText.matchAll(/#([^#\s]{1,20})#/g)) addTag(m[1]);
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
    u = new URL(/^https?:\/\//i.test(raw) ? raw : `https://${raw}`);
  } catch {
    return "";
  }
  if (u.protocol !== "https:" && u.protocol !== "http:") return "";
  if (feedIdFromSource(u.href) !== feedId) return "";
  // 统一到 www 主站，避免 m 子域重定向时把 ?s= 分享参数丢掉。
  const canonical = new URL(COOLAPK_FEED_BASE + feedId);
  canonical.search = u.search;
  return canonical.href;
}

function serializeFeedNode(node) {
  if (!node) return "";
  if (node.tag === "#text") return node.text || "";
  if (node.tag === "#root") return (node.children || []).map(serializeFeedNode).join("");
  const attrs = node.attrs ? ` ${String(node.attrs).trim()}` : "";
  if (FEED_VOID_TAGS.has(node.tag)) return `<${node.tag}${attrs}>`;
  return `<${node.tag}${attrs}>${(node.children || []).map(serializeFeedNode).join("")}</${node.tag}>`;
}

function collectFeedNodesByTag(node, tag, out = []) {
  if (!node) return out;
  if (node.tag === tag) out.push(node);
  for (const c of node.children || []) collectFeedNodesByTag(c, tag, out);
  return out;
}

function findFeedNodeByClass(root, className) {
  const re = new RegExp(`(?:^|\\s)${className}(?:\\s|$)`);
  return findFeedNode(root, (n) => n.tag !== "#text" && re.test(feedNodeClass(n)));
}

/** 解析酷安服务端渲染的帖子页（某些出口 / 非 XHR 请求会直接返回完整 HTML）。 */
export function parseCoolapkFeedHtml(html, feedId) {
  const text = String(html ?? "");
  if (!text || !/id\s*=\s*["']feed-detail["']/i.test(text)) return null;
  const root = parseFeedHtmlFragment(text);
  const detail = findFeedNode(root, (n) => feedNodeAttr(n, "id").trim() === "feed-detail");
  if (!detail) return null;
  const messageNode = findFeedNodeByClass(detail, "feed-article-message");
  if (!messageNode) return null;
  const message = (messageNode.children || []).map(serializeFeedNode).join("");
  if (!message || (!feedPlainText(message) && !/<img\b/i.test(message))) return null;

  const titleNode = findFeedNodeByClass(detail, "message-title");
  const title = titleNode ? feedPlainText(feedNodeText(titleNode)) : "";

  let username = "";
  let dateline = "";
  const userNode = findFeedNodeByClass(detail, "username-item");
  if (userNode) {
    const ps = collectFeedNodesByTag(userNode, "p");
    username = ps[0] ? feedPlainText(feedNodeText(ps[0])) : "";
    const dateText = ps[1] ? feedNodeText(ps[1]) : feedNodeText(userNode);
    const m = /(\d{4}-\d{2}-\d{2})/.exec(dateText);
    if (m) dateline = m[1];
  }
  const avatarNode = findFeedNodeByClass(detail, "avatar-item");
  const avatarImg = avatarNode ? findFeedNode(avatarNode, (n) => n.tag === "img") : null;
  const coverNode = findFeedNodeByClass(detail, "message-cover");
  const coverImg = coverNode ? findFeedNode(coverNode, (n) => n.tag === "img") : null;

  return {
    id: feedId,
    message_title: title,
    message,
    username,
    userAvatar: avatarImg ? feedNodeAttr(avatarImg, "src") : "",
    dateline,
    pic: coverImg ? feedNodeAttr(coverImg, "src") : "",
  };
}

function feedDataFromJsonValue(value, feedId) {
  if (!value || typeof value !== "object" || Array.isArray(value)) return null;
  const direct = classifyCoolapkFeed(value);
  if (direct) return direct;
  for (const candidate of [value.responseData, value.data]) {
    if (!candidate || typeof candidate !== "object" || Array.isArray(candidate)) continue;
    const classified = classifyCoolapkFeed(candidate);
    if (classified) return classified;
    const data =
      candidate.data && typeof candidate.data === "object" && !Array.isArray(candidate.data)
        ? candidate.data
        : candidate;
    if (data && typeof data === "object" && !Array.isArray(data) && data.id !== undefined && data.id !== null) {
      if (String(data.id) === String(feedId) || data.message || data.message_title) return { kind: "ok", data };
    }
  }
  return null;
}

function parseCoolapkFeedPayload(text, feedId) {
  const trimmed = String(text ?? "").trim();
  if (!trimmed) return { kind: "unavailable", reason: "酷安返回了空页面", retryable: false };
  if (trimmed.startsWith("{")) {
    try {
      const fromJson = feedDataFromJsonValue(JSON.parse(trimmed), feedId);
      if (fromJson) return fromJson;
    } catch {
      // 不是完整 JSON，继续按页面里嵌的 responseData / HTML 找
    }
  }
  const responseData = extractJsonObjectAfter(trimmed, "responseData");
  if (responseData && typeof responseData === "object" && !Array.isArray(responseData)) {
    const fromEmbedded = feedDataFromJsonValue(responseData, feedId);
    if (fromEmbedded) return fromEmbedded;
  }
  const htmlData = parseCoolapkFeedHtml(trimmed, feedId);
  if (htmlData) return { kind: "ok", data: htmlData };
  if (/扫码查看详情|请用酷安手机APP扫码查看|请用酷安APP查看/.test(trimmed)) {
    return {
      kind: "unavailable",
      reason: "这篇酷安帖子需要有效的 s 分享参数（请从酷安 App 重新分享获取完整链接）",
      retryable: false,
      shareRequired: true,
    };
  }
  if (/内容不存在|已被删除/.test(trimmed)) return { kind: "not_found" };
  if (/验证码|captcha|verify|checkcode/i.test(trimmed) && trimmed.length < 300000) {
    return { kind: "unavailable", reason: "酷安要求验证码或触发了风控拦截", retryable: false };
  }
  return { kind: "unavailable", reason: "酷安返回了读不懂的页面", retryable: false };
}

async function fetchCoolapkCandidate(url, headers, feedId, fetchImpl, timeoutMs) {
  let res;
  try {
    res = await fetchImpl(url, { headers, signal: AbortSignal.timeout(timeoutMs) });
  } catch (e) {
    return {
      kind: "unavailable",
      reason: isAbortLike(e)
        ? `酷安应答超时（${timeoutMs}ms 内没回）`
        : `酷安不可达（${e instanceof Error ? e.message : String(e)}）`,
      retryable: true,
    };
  }
  if (res.status === 567) {
    return { kind: "unavailable", reason: "酷安把这次读取当机器请求拦掉了（HTTP 567）", retryable: false };
  }
  if (res.status === 429 || res.status >= 500) {
    return { kind: "unavailable", reason: `酷安返回 HTTP ${res.status}`, retryable: true };
  }
  if (!res.ok) return { kind: "unavailable", reason: `酷安返回 HTTP ${res.status}`, retryable: false };

  let text;
  try {
    const len = Number(res.headers.get("content-length") ?? "");
    if (Number.isFinite(len) && len > MAX_FEED_BODY_BYTES) {
      return { kind: "unavailable", reason: "酷安应答过大", retryable: false };
    }
    text = await res.text();
    if (text.length > MAX_FEED_BODY_BYTES) {
      return { kind: "unavailable", reason: "酷安应答过大", retryable: false };
    }
  } catch (e) {
    return {
      kind: "unavailable",
      reason: isAbortLike(e)
        ? `酷安应答超时（正文在 ${timeoutMs}ms 内没读完）`
        : `酷安应答读不懂（${e instanceof Error ? e.message : String(e)}）`,
      retryable: true,
    };
  }
  return parseCoolapkFeedPayload(text, feedId);
}

/**
 * 抓取并清洗一篇酷安帖子。
 * 返回 { ok:true, ...view }；失败返回 { ok:false, code:'bad_source'|'not_found'|'unavailable', error }。
 */
export async function fetchCoolapkFeedView(
  source,
  fetchImpl = globalThis.fetch,
  timeoutMs = COOLAPK_FEED_TIMEOUT_MS,
  options = {}
) {
  const src = String(source ?? "").trim();
  const feedId = feedIdFromSource(src);
  if (!FEED_ID_SHAPE.test(feedId)) {
    return { ok: false, code: "bad_source", error: "出处链接里没有可用的帖子号" };
  }
  const canonical = COOLAPK_FEED_BASE + feedId;
  const sourceUrl = normalizeFeedSource(src, feedId) || canonical;
  const attempts = [
    // 1. 原来的主路径：Android 移动 UA + 原始链接（保留 s）+ XHR
    { url: sourceUrl, headers: coolapkHtmlFeedHeaders(COOLAPK_HTML_MOBILE_UA, true) },
    // 2. coolapk-desktop 的网页版兜底头部：iPhone UA + XHR + X-App-Id
    { url: sourceUrl, headers: coolapkIphoneWebFeedHeaders() },
    // 3. 某些出口不认 XHR 头也仍会回完整服务端渲染 HTML，交给 parseCoolapkFeedHtml
    { url: sourceUrl, headers: coolapkHtmlFeedHeaders(COOLAPK_HTML_MOBILE_UA, false) },
    // 4. 最后才回落到不带 s 的 www 帖子地址（桌面 UA + XHR，兼容旧网页接口行为）
    { url: canonical, headers: coolapkFeedHeaders() },
  ];
  const seen = new Set();
  const candidates = attempts.filter(({ url, headers }) => {
    const key = [url, headers["user-agent"], headers["x-requested-with"] || "", headers["x-app-id"] || ""].join("\n");
    if (seen.has(key)) return false;
    seen.add(key);
    return true;
  });

  const retries = Number.isInteger(options.retries) && options.retries >= 0 ? options.retries : 1;
  const retryDelayMs =
    Number.isFinite(options.retryDelayMs) && options.retryDelayMs >= 0 ? options.retryDelayMs : 600;
  let last = null;

  for (const candidate of candidates) {
    for (let attempt = 0; attempt <= retries; attempt += 1) {
      const res = await fetchCoolapkCandidate(candidate.url, candidate.headers, feedId, fetchImpl, timeoutMs);
      if (res.kind === "ok") return buildCoolapkFeedView(res.data, feedId);
      if (res.kind === "not_found") {
        return { ok: false, code: "not_found", error: "这篇帖子在酷安已经读不到了（已删除或审核中）" };
      }
      last = res;
      // 遇到「必须用 App 扫码」的分享墙时，换 UA / 去 XHR 头都不会变出正文，直接给出明确原因。
      if (res.shareRequired) {
        return { ok: false, code: "unavailable", error: res.reason || "这篇酷安帖子需要带 s 分享参数的完整链接才能读取" };
      }
      if (!res.retryable || attempt >= retries) break;
      if (retryDelayMs > 0) await new Promise((r) => setTimeout(r, retryDelayMs));
    }
  }
  return { ok: false, code: "unavailable", error: last?.reason || "酷安暂时没有应答" };
}