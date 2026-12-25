/**
 * Markdown → HTML 的纯字符串渲染器（从 app.js 抽出）。
 * 不碰 DOM、不碰 window，Node 单测（tools/markdown.test.mjs）可直接 import 做 XSS 输出级回归。
 * 调用方负责把返回值塞进容器；唯一允许进入 HTML 的属性/地址都经 escHtml / resolveMdUrl / sanitizeInlineHtmlTag 过滤。
 */

export function escHtml(s) {
  return String(s == null ? "" : s).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
}

/**
 * 把 Markdown 里的 URL 解析成绝对地址并过白名单：
 * 只放行 http(s)；图片在 https 页面上只认 https，避免混合内容被浏览器拦掉。
 * 相对路径按 README 所在的 raw 目录解析，这样 `./img/a.png` 也能显示。
 */
export function resolveMdUrl(raw, baseUrl, isImage) {
  const v = String(raw || "").trim().replace(/^<|>$/g, "");
  if (!v) return "";
  try {
    const u = new URL(v, baseUrl || (typeof location !== "undefined" ? location.href : "about:blank"));
    if (u.protocol !== "https:" && u.protocol !== "http:") return "";
    if (isImage && u.protocol !== "https:") return "";
    return u.href;
  } catch {
    return "";
  }
}

export function unescHtml(s) {
  return String(s || "")
    .replace(/&amp;/g, "&")
    .replace(/&lt;/g, "<")
    .replace(/&gt;/g, ">")
    .replace(/&quot;/g, '"')
    .replace(/&#39;/g, "'");
}

export function parseHtmlAttrs(raw) {
  const out = Object.create(null);
  const re = /([a-zA-Z_:][\w:.-]*)(?:\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'=<>`]+)))?/g;
  let m;
  while ((m = re.exec(String(raw || "")))) {
    out[m[1].toLowerCase()] = m[2] !== undefined ? m[2] : m[3] !== undefined ? m[3] : m[4] !== undefined ? m[4] : "";
  }
  return out;
}

/**
 * 只放行 README 里常见的无害 HTML 标签（徽章 <img>/<a>、快捷键 <kbd>、<sub>/<sup>、
 * 折叠 <details>/<summary>、居中容器等），属性走站点同一套 URL 白名单。
 * 其它标签一律去掉，不把原始 HTML 直接塞进页面。
 */
export function sanitizeInlineHtmlTag(raw, baseUrl, linkBaseUrl) {
  const m = /^<\s*(\/?)\s*([a-zA-Z][a-zA-Z0-9]*)\b([^>]*)>$/.exec(String(raw || "").trim());
  if (!m) return "";
  const closing = m[1] === "/";
  const tag = m[2].toLowerCase();
  const attrs = closing ? Object.create(null) : parseHtmlAttrs(m[3] || "");
  if (closing) {
    if (tag === "center") return "</div>";
    const closable = new Set([
      "kbd", "sub", "sup", "b", "strong", "i", "em", "code", "del", "s", "mark",
      "small", "span", "u", "abbr", "a", "details", "summary", "p", "div",
    ]);
    return closable.has(tag) ? `</${tag}>` : "";
  }
  if (tag === "br") return "<br>";
  if (tag === "img") {
    const src = resolveMdUrl(attrs.src || "", baseUrl, true);
    if (!src) return "";
    const dims = [];
    for (const key of ["width", "height"]) {
      const val = String(attrs[key] || "").trim();
      if (/^\d{1,4}(?:px)?$/i.test(val)) dims.push(` ${key}="${escHtml(val)}"`);
    }
    return `<img src="${escHtml(src)}" alt="${escHtml(attrs.alt || "")}"${dims.join("")} loading="lazy" decoding="async" referrerpolicy="no-referrer">`;
  }
  if (tag === "a") {
    const href = resolveMdUrl(attrs.href || "", linkBaseUrl || baseUrl, false);
    return href ? `<a href="${escHtml(href)}" target="_blank" rel="noopener noreferrer">` : "<a>";
  }
  if (tag === "center") return '<div class="md-align-center">';
  if (tag === "p" || tag === "div") {
    const align = String(attrs.align || "").toLowerCase();
    return /^(center|left|right)$/.test(align) ? `<${tag} class="md-align-${align}">` : `<${tag}>`;
  }
  if (tag === "details") return attrs.open !== undefined ? '<details class="md__details" open>' : '<details class="md__details">';
  if (tag === "summary") return "<summary>";
  const allowed = new Set(["kbd", "sub", "sup", "b", "strong", "i", "em", "code", "del", "s", "mark", "small", "span", "u", "abbr"]);
  if (!allowed.has(tag)) return "";
  if (tag === "abbr" && attrs.title) return `<abbr title="${escHtml(attrs.title)}">`;
  return `<${tag}>`;
}

/** 处理行内 Markdown 与白名单 HTML；原始文本先转义，再只把受控标签拼回去，所以 README 里的脚本不会被执行。 */
export function mdInline(text, baseUrl, linkBaseUrl) {
  const slots = [];
  const keep = (html) => {
    slots.push(html);
    return `\u0000${slots.length - 1}\u0000`;
  };
  let s = String(text == null ? "" : text);
  // 行内代码先藏起来，免得里面的星号/下划线/尖括号被当成语法。
  s = s.replace(/`([^`\n]+)`/g, (_, code) => keep(`<code>${escHtml(code)}</code>`));
  // 裸链接 <https://...>
  s = s.replace(/<(https?:\/\/[^\s<>]+)>/g, (_, url) => {
    const href = resolveMdUrl(unescHtml(url), linkBaseUrl || baseUrl, false);
    if (!href) return escHtml(url);
    return keep(`<a href="${escHtml(href)}" target="_blank" rel="noopener noreferrer">${escHtml(unescHtml(url))}</a>`);
  });
  // 常见 HTML 标签先收进占位符；不认识的标签去掉，不把原始标签塞进 innerHTML。
  s = s.replace(/<\/?[a-zA-Z][^>\n]*>/g, (tag) => {
    const safe = sanitizeInlineHtmlTag(tag, baseUrl, linkBaseUrl);
    return safe === "" ? "" : keep(safe);
  });
  s = escHtml(s);
  // 徽章：[![alt](图片)](链接) —— 必须先于普通图片/链接处理，否则嵌套的链接目标会乱掉。
  s = s.replace(/\[!\[([^\]]*)\]\(([^)\s]+)(?:\s+"[^"]*")?\)\]\(([^)\s]+)(?:\s+"[^"]*")?\)/g, (_, alt, imgUrl, linkUrl) => {
    const src = resolveMdUrl(unescHtml(imgUrl), baseUrl, true);
    if (!src) return keep(alt);
    const img = `<img class="md-badge-img" src="${escHtml(src)}" alt="${alt}" loading="lazy" decoding="async" referrerpolicy="no-referrer">`;
    const href = resolveMdUrl(unescHtml(linkUrl), linkBaseUrl || baseUrl, false);
    if (!href) return keep(img);
    return keep(`<a class="md-badge" href="${escHtml(href)}" target="_blank" rel="noopener noreferrer">${img}</a>`);
  });
  // 图片：![alt](url "title")
  s = s.replace(/!\[([^\]]*)\]\(([^)\s]+)(?:\s+"[^"]*")?\)/g, (_, alt, url) => {
    const href = resolveMdUrl(unescHtml(url), baseUrl, true);
    if (!href) return keep(alt);
    return keep(`<img src="${escHtml(href)}" alt="${alt}" loading="lazy" decoding="async" referrerpolicy="no-referrer">`);
  });
  // 链接：[text](url)。链接文字里允许粗体/删除线，但不允许再嵌一层链接。
  // 相对链接按 GitHub 网页地址解析（raw 目录只用于图片，点相对文档链接不该看到源码原文）。
  s = s.replace(/\[([^\]]+)\]\(([^)\s]+)(?:\s+"[^"]*")?\)/g, (_, label, url) => {
    const href = resolveMdUrl(unescHtml(url), linkBaseUrl || baseUrl, false);
    const inner = label.replace(/\*\*([^*]+)\*\*/g, "<strong>$1</strong>").replace(/~~([^~]+)~~/g, "<del>$1</del>");
    if (!href) return keep(inner);
    return keep(`<a href="${escHtml(href)}" target="_blank" rel="noopener noreferrer">${inner}</a>`);
  });
  // 强调 / 删除线
  s = s.replace(/\*\*([^*\n]+)\*\*/g, "<strong>$1</strong>");
  s = s.replace(/__([^_\n]+)__/g, "<strong>$1</strong>");
  s = s.replace(/~~([^~\n]+)~~/g, "<del>$1</del>");
  s = s.replace(/(^|[^*])\*([^*\n]+)\*/g, "$1<em>$2</em>");
  s = s.replace(/(^|[^\w])_([^_\n]+)_/g, "$1<em>$2</em>");
  // 占位符可能嵌套（例如链接文字里有 <kbd> 或行内代码），多还原几轮直到没有占位符。
  for (let pass = 0; pass < 6 && /\u0000\d+\u0000/.test(s); pass += 1) {
    s = s.replace(/\u0000(\d+)\u0000/g, (_, i) => slots[Number(i)] || "");
  }
  return s;
}

export function splitTableRow(line) {
  let s = String(line || "").trim();
  if (s.startsWith("|")) s = s.slice(1);
  if (s.endsWith("|") && !s.endsWith("\\|")) s = s.slice(0, -1);
  const cells = [];
  let cur = "";
  let code = false;
  for (let i = 0; i < s.length; i += 1) {
    const ch = s[i];
    if (ch === "\\" && s[i + 1] === "|") {
      cur += "|";
      i += 1;
      continue;
    }
    if (ch === "`") code = !code;
    if (ch === "|" && !code) {
      cells.push(cur.trim());
      cur = "";
      continue;
    }
    cur += ch;
  }
  cells.push(cur.trim());
  return cells;
}

export function isTableDelimiterLine(line) {
  if (!line || !line.includes("|") || !line.includes("-")) return false;
  const cells = splitTableRow(line);
  return cells.length > 0 && cells.every((c) => /^:?-{1,}:?$/.test(c));
}

/** 段落/引用内的多行合并：软换行按 GitHub 口径合成空格，硬换行（行尾两空格或反斜杠）才换行。 */
export function joinMdSoftLines(buf, baseUrl, linkBaseUrl) {
  let html = "";
  buf.forEach((raw, idx) => {
    const hard = /(?: {2,}|\\)$/.test(raw);
    const text = hard ? raw.replace(/(?: {2,}|\\)$/, "") : raw;
    const prevHard = idx > 0 && /(?: {2,}|\\)$/.test(buf[idx - 1]);
    if (idx > 0) html += prevHard ? "<br>" : " ";
    html += mdInline(text, baseUrl, linkBaseUrl);
  });
  return html;
}

/** Markdown 块级渲染：标题、表格、折叠块、居中容器、段落、围栏代码、引用、列表、分割线。 */
export function renderMdBlocks(lines, baseUrl, linkBaseUrl) {
  const out = [];
  let i = 0;
  const isHtmlTagLine = (line) => /^\s*<\/?[a-zA-Z][\w-]*(\s[^>]*)?\/?>\s*$/.test(line);
  const inlineTagLineNames = new Set(["img", "a", "span", "kbd", "sub", "sup", "b", "strong", "i", "em", "code", "del", "s", "small", "mark", "u", "abbr"]);
  while (i < lines.length) {
    const line = lines[i];
    if (!line.trim()) {
      i += 1;
      continue;
    }
    // 折叠块：<details>…<summary>…</summary>…</details>
    const detOpen = /^\s*<details\b([^>]*)>\s*$/i.exec(line);
    if (detOpen) {
      let j = i + 1;
      let depth = 1;
      while (j < lines.length) {
        if (/^\s*<details\b/i.test(lines[j])) depth += 1;
        else if (/^\s*<\/details\s*>\s*$/i.test(lines[j])) {
          depth -= 1;
          if (depth === 0) break;
        }
        j += 1;
      }
      if (j < lines.length) {
        const inner = lines.slice(i + 1, j);
        i = j + 1;
        const openAttr = /\bopen\b/i.test(detOpen[1] || "") ? " open" : "";
        let summaryHtml = "";
        let rest = inner;
        const firstSummary = /^\s*<summary\b[^>]*>(.*?)<\/summary>\s*$/i.exec(inner[0] || "");
        if (firstSummary) {
          summaryHtml = mdInline(firstSummary[1], baseUrl, linkBaseUrl);
          rest = inner.slice(1);
        }
        out.push(`<details class="md__details"${openAttr}>${summaryHtml ? `<summary>${summaryHtml}</summary>` : ""}${renderMdBlocks(rest, baseUrl, linkBaseUrl)}</details>`);
        continue;
      }
    }
    // 单行居中/对齐容器：<p align="center"><img ...></p>
    const oneLineBox = /^\s*<(p|div|center)(?:\s+align\s*=\s*["']?(center|left|right)["']?)?\s*>([\s\S]+?)<\/\1\s*>\s*$/i.exec(line);
    if (oneLineBox) {
      const tag = oneLineBox[1].toLowerCase();
      const align = String(oneLineBox[2] || (tag === "center" ? "center" : "")).toLowerCase();
      const inner = mdInline(oneLineBox[3], baseUrl, linkBaseUrl);
      out.push(align ? `<div class="md-align-${align}">${inner}</div>` : `<p>${inner}</p>`);
      i += 1;
      continue;
    }
    // 多行容器：<p align="center"> / <div align="center"> / <center>
    const boxOpen = /^\s*<(p|div|center)(?:\s+align\s*=\s*["']?(center|left|right)["']?)?\s*>\s*$/i.exec(line);
    if (boxOpen) {
      const tag = boxOpen[1].toLowerCase();
      const closeRe = new RegExp(`^\\s*</${tag}\\s*>\\s*$`, "i");
      let j = i + 1;
      while (j < lines.length && !closeRe.test(lines[j])) j += 1;
      if (j < lines.length) {
        const inner = lines.slice(i + 1, j);
        const align = String(boxOpen[2] || (tag === "center" ? "center" : "")).toLowerCase();
        i = j + 1;
        out.push(`<div${align ? ` class="md-align-${align}"` : ""}>${renderMdBlocks(inner, baseUrl, linkBaseUrl)}</div>`);
        continue;
      }
    }
    // 单行 <h2>标题</h2> 这种简单 HTML 标题按标题文字渲染。
    const htmlHeading = /^\s*<h([1-6])(?:\s[^>]*)?>(.*?)<\/h\1>\s*$/i.exec(line);
    if (htmlHeading) {
      const level = Number(htmlHeading[1]);
      out.push(`<h${level}>${mdInline(htmlHeading[2], baseUrl, linkBaseUrl)}</h${level}>`);
      i += 1;
      continue;
    }
    // 独占一行的 <img> 等行内标签要保留渲染；其余未知块级标签行直接跳过，避免露出标签源码。
    if (isHtmlTagLine(line)) {
      const tagName = (/^\s*<\/?([a-zA-Z][\w-]*)/.exec(line) || [])[1] || "";
      if (inlineTagLineNames.has(tagName.toLowerCase())) {
        out.push(`<p>${mdInline(line, baseUrl, linkBaseUrl)}</p>`);
      }
      i += 1;
      continue;
    }
    if (/^\s*```/.test(line)) {
      const lang = line.replace(/^\s*```\s*/, "").trim();
      const buf = [];
      i += 1;
      while (i < lines.length && !/^\s*```/.test(lines[i])) {
        buf.push(lines[i]);
        i += 1;
      }
      i += 1; // 吃掉结束围栏（没有结束围栏也照常收尾）
      out.push(`<pre class="md__pre"${lang ? ` data-lang="${escHtml(lang)}"` : ""}><code>${escHtml(buf.join("\n"))}</code></pre>`);
      continue;
    }
    const h = /^(#{1,6})\s+(.*)$/.exec(line);
    if (h) {
      const level = Math.min(6, h[1].length);
      out.push(`<h${level}>${mdInline(h[2].replace(/\s+#+\s*$/, ""), baseUrl, linkBaseUrl)}</h${level}>`);
      i += 1;
      continue;
    }
    if (/^\s*([-*_])(\s*\1){2,}\s*$/.test(line)) {
      out.push("<hr>");
      i += 1;
      continue;
    }
    if (/^\s*>/.test(line)) {
      const buf = [];
      while (i < lines.length && /^\s*>/.test(lines[i])) {
        buf.push(lines[i].replace(/^\s*>\s?/, ""));
        i += 1;
      }
      out.push(`<blockquote>${joinMdSoftLines(buf, baseUrl, linkBaseUrl)}</blockquote>`);
      continue;
    }
    // GitHub 风格的管道表格：表头 + | --- | :---: | 分隔行 + 数据行
    if (line.includes("|") && i + 1 < lines.length && isTableDelimiterLine(lines[i + 1])) {
      const headers = splitTableRow(line);
      const delims = splitTableRow(lines[i + 1]);
      const aligns = delims.map((d) => (/^:-+:$/.test(d) ? "center" : /-+:$/.test(d) ? "right" : /^:-+/.test(d) ? "left" : ""));
      let j = i + 2;
      const rows = [];
      while (j < lines.length && lines[j].trim() && lines[j].includes("|")) {
        rows.push(splitTableRow(lines[j]));
        j += 1;
      }
      i = j;
      const alignClass = (k) => (aligns[k] ? ` class="md-align-${aligns[k]}"` : "");
      const head = headers.map((cell, k) => `<th${alignClass(k)}>${mdInline(cell, baseUrl, linkBaseUrl)}</th>`).join("");
      const bodyRows = rows
        .map((row) => `<tr>${headers.map((_, k) => `<td${alignClass(k)}>${mdInline(row[k] || "", baseUrl, linkBaseUrl)}</td>`).join("")}</tr>`)
        .join("");
      out.push(`<div class="md__table-wrap"><table><thead><tr>${head}</tr></thead><tbody>${bodyRows}</tbody></table></div>`);
      continue;
    }
    if (/^\s*([-*+]|\d+[.)])\s+/.test(line)) {
      const ordered = /^\s*\d+[.)]\s+/.test(line);
      const items = [];
      while (i < lines.length && /^\s*([-*+]|\d+[.)])\s+/.test(lines[i])) {
        items.push(lines[i].replace(/^\s*([-*+]|\d+[.)])\s+/, ""));
        i += 1;
      }
      const tag = ordered ? "ol" : "ul";
      out.push(`<${tag}>${items.map((it) => `<li>${mdInline(it, baseUrl, linkBaseUrl)}</li>`).join("")}</${tag}>`);
      continue;
    }
    // 普通段落：与 GitHub 一致，单个换行是软换行（合成空格），行尾两空格或反斜杠才是硬换行。
    // 徽章分行写时会按宽度自然排在同一行，不再一枚占一行。
    const buf = [];
    while (
      i < lines.length &&
      lines[i].trim() &&
      !isHtmlTagLine(lines[i]) &&
      !/^\s*```/.test(lines[i]) &&
      !/^(#{1,6})\s+/.test(lines[i]) &&
      !/^\s*>/.test(lines[i]) &&
      !/^\s*([-*+]|\d+[.)])\s+/.test(lines[i]) &&
      !/^\s*([-*_])(\s*\1){2,}\s*$/.test(lines[i])
    ) {
      buf.push(lines[i]);
      i += 1;
    }
    out.push(`<p>${joinMdSoftLines(buf, baseUrl, linkBaseUrl)}</p>`);
  }
  return out.join("");
}

/** 安全的 GitHub 风格 Markdown 渲染器：表格、徽章、<kbd>/<details> 等常见 README 结构。 */
