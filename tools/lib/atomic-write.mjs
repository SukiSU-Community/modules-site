// 静态 JSON 落盘的原子化小工具：先写到同目录临时文件，成功后再 rename 覆盖目标，
// 避免写一半（磁盘满、进程中断、压缩/序列化抛错）在目标目录留下半成品 JSON。
//
// 三个同步脚本（sync-module-data / sync-module-extras / sync-coolapk-feeds）共用这一份，
// 口径保持一致；rename 在 POSIX 与 Windows 上都能覆盖已存在的目标文件。

import { writeFile, rename, rm } from "node:fs/promises";
import { dirname, join, basename } from "node:path";

let tmpSeq = 0;

/**
 * 把文本原子写入 `file`：先写同目录隐藏临时文件，fsync 由宿主保证，成功后改名覆盖。
 * 中途失败会清理临时文件，目标文件保持原样。
 * @param {string} file 目标文件绝对路径
 * @param {string} text 已序列化好的文本（调用方负责 JSON.stringify）
 */
export async function writeJsonAtomic(file, text) {
  const dir = dirname(file);
  const tmp = join(
    dir,
    `.${basename(file)}.tmp-${process.pid}-${Date.now()}-${tmpSeq++}`
  );
  try {
    await writeFile(tmp, text, "utf8");
    await rename(tmp, file);
  } catch (err) {
    await rm(tmp, { force: true });
    throw err;
  }
}
