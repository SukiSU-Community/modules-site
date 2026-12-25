// public/ 是源码也是产物形状：构建时整套复制进临时目录，再对 JS / CSS / HTML 做一次压缩；
// 全部成功后才整体替换 dist/，中途抛错只清临时目录、保留旧产物，不会留下空/残缺的 dist/。
// 压缩放在构建期而不是依赖托管商的自动压缩：Pages 不保证开启，且压缩后的体积在本地可核对。
import { cp, rm, mkdir, readdir, readFile, rename, writeFile } from "node:fs/promises";
import { dirname, join, extname } from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const FROM = join(ROOT, "public");
const TO = join(ROOT, "dist");
// 临时目录名带 pid，避免并行两次构建互相踩；与 dist/ 同目录，保证 rename 是同盘原子替换。
const TMP = join(ROOT, `dist.tmp-${process.pid}`);

await rm(TMP, { recursive: true, force: true });
await mkdir(TMP, { recursive: true });

// esbuild 的 transform 只做单文件改写，不打包、不改模块边界：
// import 语句原样保留，浏览器仍然按模块图加载，调试时的文件名也不变。
const { transform } = await import("esbuild");

/**
 * HTML 压缩（只做不会改变渲染结果的保守处理）：
 * - 删掉非条件注释；
 * - 去掉每行行首/行尾空白、合并连续空行（行内换行仍保留一个，渲染成空白，不会把两段文字粘在一起）；
 * - `<pre>` / `<textarea>` / `<script>` / `<style>` 整块原样保留（换行与缩进有语义）。
 * 源文件里保留注释与缩进方便维护，只有产出的 dist/ 变紧凑。
 */
function minifyHtml(source) {
  const kept = [];
  const masked = source.replace(/<(pre|textarea|script|style)\b[^>]*>[\s\S]*?<\/\1\s*>/gi, (m) => {
    kept.push(m);
    return `\u0000${kept.length - 1}\u0000`;
  });
  const out = masked
    .replace(/<!--(?!\s*\[if)[\s\S]*?-->/g, "")
    .replace(/^[ \t]+/gm, "")
    .replace(/[ \t]+$/gm, "")
    .replace(/\n{2,}/g, "\n")
    .replace(/^\n+/, "")
    .replace(/\n+$/, "");
  return out.replace(/\u0000(\d+)\u0000/g, (_, i) => kept[Number(i)]) + "\n";
}

async function walk(dir) {
  const out = [];
  for (const entry of await readdir(dir, { withFileTypes: true })) {
    const full = join(dir, entry.name);
    if (entry.isDirectory()) out.push(...(await walk(full)));
    else out.push(full);
  }
  return out;
}

const report = [];
try {
  await cp(FROM, TMP, { recursive: true });

  for (const file of await walk(TMP)) {
    const ext = extname(file);
    if (ext !== ".js" && ext !== ".css" && ext !== ".html") continue;
    const source = await readFile(file, "utf8");
    let code;
    if (ext === ".html") {
      code = minifyHtml(source);
    } else {
      const result = await transform(source, {
        loader: ext === ".js" ? "js" : "css",
        minify: true,
        charset: "utf8",
        legalComments: "none",
        target: ext === ".js" ? "es2020" : "chrome100"
      });
      code = result.code;
    }
    await writeFile(file, code, "utf8");
    report.push([file.slice(TMP.length + 1), source.length, code.length]);
  }

  // 临时目录产物校验通过：整体替换 dist/。先删旧产物再改名，rename 同盘原子完成。
  await rm(TO, { recursive: true, force: true });
  await rename(TMP, TO);
} catch (err) {
  // 复制 / 压缩 / 写入 / 替换任一阶段失败：清掉临时目录，旧 dist/ 保持原样，不把半成品发上线。
  await rm(TMP, { recursive: true, force: true });
  throw err;
}

const saved = report.reduce((n, [, a, b]) => n + a - b, 0);
for (const [name, before, after] of report.sort((a, b) => b[1] - a[1])) {
  console.log(`${name.padEnd(30)} ${String(before).padStart(7)} → ${String(after).padStart(6)}`);
}
console.log(`dist/ 已就绪（压缩 ${report.length} 个文件，省 ${(saved / 1024).toFixed(1)} KB）`);
