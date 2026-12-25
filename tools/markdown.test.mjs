// Markdown 渲染器（public/scripts/markdown.js）的输出级回归测试（P2-22 × P2-23）。
// 以前这种断言只靠「源码里有没有一句 escHtml」看着；这里直接喂恶意/畸形输入看真实 HTML 输出。
// 运行：node --test tools/markdown.test.mjs
import test from "node:test";
import assert from "node:assert/strict";
import {
  escHtml,
  resolveMdUrl,
  unescHtml,
  parseHtmlAttrs,
  sanitizeInlineHtmlTag,
  mdInline,
  splitTableRow,
  isTableDelimiterLine,
  joinMdSoftLines,
  renderMdBlocks,
} from "../public/scripts/markdown.js";

const IMG_BASE = "https://raw.githubusercontent.com/o/r/HEAD/";
const LINK_BASE = "https://github.com/o/r/blob/HEAD/";
const render = (lines) => renderMdBlocks(lines, IMG_BASE, LINK_BASE);

test("escHtml：五个特殊字符全部转义", () => {
  assert.equal(escHtml(`<a href="x" title='y'>&</a>`), "&lt;a href=&quot;x&quot; title=&#39;y&#39;&gt;&amp;&lt;/a&gt;");
  assert.equal(escHtml(null), "");
});

test("resolveMdUrl：只放行 http/https；图片只认 https；相对路径按 base 解析；javascript:/data: 一律空", () => {
  assert.equal(resolveMdUrl("https://example.com/a", LINK_BASE, false), "https://example.com/a");
  assert.equal(resolveMdUrl("http://example.com/a", LINK_BASE, false), "http://example.com/a");
  assert.equal(resolveMdUrl("http://example.com/a.png", IMG_BASE, true), "");
  assert.equal(resolveMdUrl("https://example.com/a.png", IMG_BASE, true), "https://example.com/a.png");
  assert.equal(resolveMdUrl("javascript:alert(1)", LINK_BASE, false), "");
  assert.equal(resolveMdUrl("data:text/html,<script>alert(1)</script>", LINK_BASE, false), "");
  assert.equal(resolveMdUrl("img/a.png", IMG_BASE, true), "https://raw.githubusercontent.com/o/r/HEAD/img/a.png");
  assert.equal(resolveMdUrl("docs/a.md", LINK_BASE, false), "https://github.com/o/r/blob/HEAD/docs/a.md");
  assert.equal(resolveMdUrl("", LINK_BASE, false), "");
  // vbscript / file / chrome 扩展等其它协议也进不来
  assert.equal(resolveMdUrl("file:///etc/passwd", LINK_BASE, false), "");
  assert.equal(resolveMdUrl("chrome://settings", LINK_BASE, false), "");
});

test("输出级 XSS：脚本标签、事件属性、javascript: 链接、iframe 都进不了输出", () => {
  const out = render([
    "<script>alert('x')</script>",
    "",
    "[bad](javascript:alert(1)) [ok](https://example.com/a)",
    "",
    "![http](http://example.com/a.png) ![https](https://example.com/b.png)",
    "",
    "<img src=x onerror=alert(1)>",
    "<a href=\"javascript:alert(1)\">raw</a>",
    "<iframe src=\"https://evil.example\"></iframe>",
    "",
    "<svg onload=alert(1)>",
  ]);
  assert.doesNotMatch(out, /<script/i);
  assert.doesNotMatch(out, /onerror/i);
  assert.doesNotMatch(out, /onload/i);
  assert.doesNotMatch(out, /href="javascript:/i);
  assert.doesNotMatch(out, /<iframe/i);
  assert.doesNotMatch(out, /<img[^>]+src="http:\/\//i);
  assert.match(out, /<img[^>]+src="https:\/\/example\.com\/b\.png"/);
  assert.match(out, /<a href="https:\/\/example\.com\/a"/);
  // 文本里的尖括号变成实体，不会变成标签（用不适合当标签的文本验证转义本身）
  assert.match(render(["a < b & c > d"]), /a &lt; b &amp; c &gt; d/);
});

test("行内 Markdown：粗体/斜体/删除线/行内代码，代码里的星号与尖括号不参与语法", () => {
  assert.match(mdInline("**粗** *斜* ~~删~~", LINK_BASE, LINK_BASE), /<strong>粗<\/strong> <em>斜<\/em> <del>删<\/del>/);
  const code = mdInline("`a <b> *x*`", LINK_BASE, LINK_BASE);
  assert.match(code, /<code>a &lt;b&gt; \*x\*<\/code>/);
  assert.doesNotMatch(code, /<b>/);
  // 裸链接
  assert.match(mdInline("<https://example.com/x>", LINK_BASE, LINK_BASE), /<a href="https:\/\/example\.com\/x"/);
  // 非 http(s) 的裸链接协议文本不被变成可点链接
  assert.doesNotMatch(mdInline("<javascript:alert(1)>", LINK_BASE, LINK_BASE), /href=/);
});

test("白名单内联 HTML：<kbd>/<sub>/<sup>/<details>/<summary>/居中容器保留，脚本与事件属性剥掉", () => {
  assert.equal(sanitizeInlineHtmlTag("<kbd>Ctrl</kbd>", LINK_BASE, LINK_BASE), "");
  assert.equal(sanitizeInlineHtmlTag("<kbd>", LINK_BASE, LINK_BASE), "<kbd>");
  assert.equal(sanitizeInlineHtmlTag("<KBD>", LINK_BASE, LINK_BASE), "<kbd>");
  assert.equal(sanitizeInlineHtmlTag("<details open>", LINK_BASE, LINK_BASE), '<details class="md__details" open>');
  assert.equal(sanitizeInlineHtmlTag("<details>", LINK_BASE, LINK_BASE), '<details class="md__details">');
  assert.equal(sanitizeInlineHtmlTag("<center>", LINK_BASE, LINK_BASE), '<div class="md-align-center">');
  assert.equal(sanitizeInlineHtmlTag("</center>", LINK_BASE, LINK_BASE), "</div>");
  assert.equal(sanitizeInlineHtmlTag('<a href="javascript:alert(1)">', LINK_BASE, LINK_BASE), "<a>");
  assert.equal(sanitizeInlineHtmlTag('<img src="http://x/y.png">', LINK_BASE, LINK_BASE), "");
  assert.match(
    sanitizeInlineHtmlTag('<img src="https://x/y.png" width="120" onerror="alert(1)">', LINK_BASE, LINK_BASE),
    /^<img src="https:\/\/x\/y\.png" alt="" width="120" loading="lazy" decoding="async" referrerpolicy="no-referrer">$/
  );
  assert.equal(sanitizeInlineHtmlTag("<script>", LINK_BASE, LINK_BASE), "");
  assert.equal(sanitizeInlineHtmlTag('<div onclick="alert(1)">', LINK_BASE, LINK_BASE), "<div>");
  assert.equal(sanitizeInlineHtmlTag("<unknown>", LINK_BASE, LINK_BASE), "");
});

test("GB 风格表格：分隔行判定与转义竖线切分", () => {
  assert.equal(isTableDelimiterLine("|---|:---:|---:|"), true);
  assert.equal(isTableDelimiterLine("| a | b |"), false);
  assert.deepEqual(splitTableRow("| a | b \\| c | `x|y` |"), ["a", "b | c", "`x|y`"]);
  const html = render(["| 名称 | 值 |", "| --- | --- |", "| **A** | `<b>` |"]);
  assert.match(html, /md__table-wrap/);
  assert.match(html, /<th>名称<\/th>/);
  assert.match(html, /<strong>A<\/strong>/);
  assert.match(html, /<code>&lt;b&gt;<\/code>/);
});

test("徽章嵌套链接：![alt](img) 外套链接生成 md-badge，链接/图片协议各自过白名单", () => {
  const html = render([
    "[![Build](https://img.example/badge.svg)](https://ci.example/run)",
    "[![Bad](http://img.example/badge.svg)](https://ci.example/run)",
    "[![Evil](https://img.example/b.svg)](javascript:alert(1))",
  ]);
  assert.match(html, /<a class="md-badge" href="https:\/\/ci\.example\/run"[^>]*><img class="md-badge-img" src="https:\/\/img\.example\/badge\.svg"/);
  // http 图片被拦：只留 alt 文本，不生成 <img>
  assert.doesNotMatch(html, /src="http:\/\/img\.example/);
  assert.match(html, /Bad/);
  // javascript: 链接被拦：保留图片但不带 href
  assert.doesNotMatch(html, /href="javascript:/i);
});

test("<details> 折叠块与软换行合并", () => {
  const html = render(["<details>", "<summary>点开看</summary>", "", "里面一段话", "</details>"]);
  assert.match(html, /md__details/);
  assert.match(html, /<summary>点开看<\/summary>/);
  assert.match(html, /里面一段话/);
  // 软换行：同一段落里的两行合成一行（中间空格），不截成两个 <p>
  assert.equal(joinMdSoftLines(["第一行", "第二行"], LINK_BASE, LINK_BASE), "第一行 第二行");
});

test("HTML 注释不解析：按普通文本转义成实体（真正的注释剥离在 app.js renderMarkdown 入口做）；段落/标题/列表/引用照常输出", () => {
  const html = render(["<!-- 隐藏注释 -->", "", "# 标题", "", "- 一", "- 二", "", "> 引用", "", "普通 <b>粗</b> 文本"]);
  // 渲染器本身不产出 < 开头的注释节点（也没有 DOCTYPE/注释形式）；尖括号被转义
  assert.doesNotMatch(html, /<!--/);
  assert.match(html, /&lt;!-- 隐藏注释 --&gt;/);
  assert.match(html, /<h1>标题<\/h1>/);
  assert.match(html, /<li>一<\/li>/);
  assert.match(html, /<blockquote>引用<\/blockquote>/);
  assert.match(html, /<b>粗<\/b>/);
});

test("parseHtmlAttrs / unescHtml 基础行为", () => {
  assert.deepEqual(
    { ...parseHtmlAttrs(`src="a" alt='b' width=10 disabled`) },
    { src: "a", alt: "b", width: "10", disabled: "" }
  );
  assert.equal(unescHtml("&lt;a&gt;&amp;&lt;/a&gt;"), "<a>&</a>");
});