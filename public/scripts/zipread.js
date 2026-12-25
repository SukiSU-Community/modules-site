// 在浏览器里读 zip：解析中央目录，解压单个条目，只用原生能力（DecompressionStream）。
// 为什么要在前端解包：服务端要求「module.prop 必须在 zip 根目录」，且 id / name / version /
// versionCode / author / description 全部来自它。前端先解一次，既能在用户传大包之前
// 就告诉他格式不对，也能把那六个输入框自动填掉。
// 依赖 DecompressionStream('deflate-raw')：Chrome 80+ / Edge 84+ / Firefox 113+ / Safari 16.4+。
// 不支持时不报错中断，只退回「手动填表」，功能不因此消失。

export class ZipError extends Error {
  constructor(code, message) {
    super(message);
    this.name = "ZipError";
    this.code = code;
  }
}

const EOCD_SIG = 0x06054b50;
const EOCD64_LOCATOR_SIG = 0x07064b50;
const EOCD64_SIG = 0x06064b50;
const CD_SIG = 0x02014b50;
const LOCAL_SIG = 0x04034b50;
const MAX_COMMENT = 65535;

// 前端只解压根目录的 module.prop，正常只有几百字节。给解压后字节数一道上界，
// 防一条高压缩比条目在浏览器端把内存撑爆；后端另有流内大小闸，这只是前端预填路径的兜底。
const MAX_ENTRY_BYTES = 1024 * 1024;

// 通用标志位 bit 11：条目名/注释是 UTF-8（ZIP 规范 4.4.4）。
const FLAG_UTF8 = 0x0800;
// 加密标记：bit 0 = 传统 ZipCrypto 加密；bit 6 = 强加密（AES 等）。两者都意味着条目内容读不了。
const FLAG_ENCRYPTED = 0x0001;
const FLAG_STRONG_ENCRYPTION = 0x0040;

/** 条目是否带加密标志位。 */
function isEncrypted(flags) {
  return Boolean((flags & FLAG_ENCRYPTED) || (flags & FLAG_STRONG_ENCRYPTION));
}

export function canInflateRaw() {
  return (
    typeof DecompressionStream !== "undefined" &&
    typeof Response !== "undefined" &&
    typeof Blob !== "undefined"
  );
}

/** 找 EOCD（压缩包结束记录），返回其起始偏移；zip64 时返回真实条目数与目录偏移。 */
function readEocd(view) {
  const size = view.byteLength;
  if (size < 22) throw new ZipError("too-small", "文件太小，不是有效的 zip 包");
  const floor = Math.max(0, size - 22 - MAX_COMMENT);
  let eocd = -1;
  for (let i = size - 22; i >= floor; i--) {
    if (view.getUint32(i, true) === EOCD_SIG) {
      eocd = i;
      break;
    }
  }
  if (eocd < 0) {
    throw new ZipError("not-zip", "没找到 zip 结束标记：这个文件可能不是 zip，或者已经损坏");
  }

  let total = view.getUint16(eocd + 10, true);
  let cdOffset = view.getUint32(eocd + 16, true);

  // 0xFFFF / 0xFFFFFFFF 是 zip64 的哨兵值，真实数字在 EOCD64 里。
  if (total === 0xffff || cdOffset === 0xffffffff) {
    const locator = eocd - 20;
    if (locator >= 0 && view.getUint32(locator, true) === EOCD64_LOCATOR_SIG) {
      const eocd64 = Number(view.getBigUint64(locator + 8, true));
      if (!Number.isSafeInteger(eocd64) || eocd64 < 0 || eocd64 + 56 > size) {
        throw new ZipError("zip64", "zip64 记录损坏，前端读不了，请重新打包后再上传");
      }
      if (view.getUint32(eocd64, true) !== EOCD64_SIG) {
        throw new ZipError("zip64", "zip64 记录损坏，前端读不了，请重新打包后再上传");
      }
      total = Number(view.getBigUint64(eocd64 + 32, true));
      cdOffset = Number(view.getBigUint64(eocd64 + 48, true));
    }
  }
  return { total, cdOffset };
}

/**
 * 解析条目级 ZIP64 extra field（tag 0x0001）。
 * 字段是否出现取决于中央目录里对应字段是不是哨兵值；顺序固定为
 * 原始大小 → 压缩大小 → 本地头偏移 → 磁盘号。
 */
function parseZip64Extra(extra, { uncomp, comp, offset }) {
  const out = {};
  let p = 0;
  while (p + 4 <= extra.length) {
    const tag = extra.getUint16(p, true);
    const size = extra.getUint16(p + 2, true);
    p += 4;
    if (p + size > extra.length) break; // extra 长度越界：按畸形尾部停止解析
    if (tag === 0x0001) {
      const need = (uncomp ? 8 : 0) + (comp ? 8 : 0) + (offset ? 8 : 0);
      if (need > size || p + need > extra.length) {
        throw new ZipError("zip64", "条目的 zip64 扩展字段损坏，前端读不了，请重新打包后再上传");
      }
      let q = p;
      if (uncomp) {
        out.uncompSize = Number(extra.getBigUint64(q, true));
        q += 8;
      }
      if (comp) {
        out.compSize = Number(extra.getBigUint64(q, true));
        q += 8;
      }
      if (offset) {
        out.localOffset = Number(extra.getBigUint64(q, true));
        q += 8;
      }
      break;
    }
    if (size === 0) break; // 畸形零长 extra 不能前进，停住避免死循环
    p += size;
  }
  return out;
}

function decodeName(bytes, flags) {
  if (flags & FLAG_UTF8) return new TextDecoder("utf-8").decode(bytes);
  // 非 UTF-8 标志位的旧包常见为 GBK/GB2312；引擎不支持该编码时退回 UTF-8 兜底。
  try {
    return new TextDecoder("gbk").decode(bytes);
  } catch {
    return new TextDecoder("utf-8").decode(bytes);
  }
}

/** 列出所有条目：{ name, method, crc, compSize, uncompSize, dataOffset, flags } */
export function listEntries(arrayBuffer) {
  const view = new DataView(arrayBuffer);
  const { total, cdOffset } = readEocd(view);
  const entries = [];
  let p = cdOffset;

  for (let i = 0; i < total; i++) {
    if (p + 46 > view.byteLength) {
      throw new ZipError("truncated", "中央目录在文件尾部被截断，前端读不了，请重新打包后再上传");
    }
    if (view.getUint32(p, true) !== CD_SIG) {
      throw new ZipError("corrupt", `中央目录第 ${i + 1} 条记录签名不符，包可能已损坏`);
    }

    const flags = view.getUint16(p + 8, true);
    const method = view.getUint16(p + 10, true);
    const crc = view.getUint32(p + 16, true);
    let compSize = view.getUint32(p + 20, true);
    let uncompSize = view.getUint32(p + 24, true);
    const nameLen = view.getUint16(p + 28, true);
    const extraLen = view.getUint16(p + 30, true);
    const commentLen = view.getUint16(p + 32, true);
    let localOffset = view.getUint32(p + 42, true);
    if (p + 46 + nameLen + extraLen + commentLen > view.byteLength) {
      throw new ZipError("truncated", "中央目录条目在文件尾部被截断，前端读不了，请重新打包后再上传");
    }

    // 条目级 ZIP64：哨兵值在 extra field 里取真实 64 位值。
    const extra = new DataView(arrayBuffer, p + 46 + nameLen, extraLen);
    const z64 = parseZip64Extra(extra, {
      uncomp: uncompSize === 0xffffffff,
      comp: compSize === 0xffffffff,
      offset: localOffset === 0xffffffff,
    });
    if (z64.uncompSize !== undefined) uncompSize = z64.uncompSize;
    if (z64.compSize !== undefined) compSize = z64.compSize;
    if (z64.localOffset !== undefined) localOffset = z64.localOffset;

    const name = decodeName(new Uint8Array(arrayBuffer, p + 46, nameLen), flags);
    // 加密条目单独报「不支持加密」，不能落到后面按「损坏」处理（用户会以为是坏包）。
    if (isEncrypted(flags)) {
      throw new ZipError(
        "encrypted",
        `包内条目 ${name} 已加密：本站不支持带密码的 zip，请去掉加密后重新打包上传`
      );
    }
    const isDir = name.endsWith("/") || name.endsWith("\\");

    // 数据真正的位置由「本地文件头」决定，它的名字/扩展长度可以和中央目录不同。
    let dataOffset = -1;
    if (!isDir) {
      if (localOffset < 0 || localOffset + 30 > view.byteLength) {
        throw new ZipError("corrupt", `条目 ${name} 的本地文件头偏移损坏`);
      }
      const sig = view.getUint32(localOffset, true);
      if (sig !== LOCAL_SIG) throw new ZipError("corrupt", `条目 ${name} 的本地文件头损坏`);
      const lName = view.getUint16(localOffset + 26, true);
      const lExtra = view.getUint16(localOffset + 28, true);
      dataOffset = localOffset + 30 + lName + lExtra;
    }

    entries.push({ name, method, crc, compSize, uncompSize, dataOffset, flags, isDir });
    p += 46 + nameLen + extraLen + commentLen;
  }
  return entries;
}

// ── CRC32（与 ZIP 中央目录里存的校验值比对用）─────────────────────────────────────
const CRC_TABLE = (() => {
  const table = new Uint32Array(256);
  for (let n = 0; n < 256; n++) {
    let c = n;
    for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    table[n] = c;
  }
  return table;
})();

function crc32(bytes) {
  let c = ~0;
  for (let i = 0; i < bytes.length; i++) c = CRC_TABLE[(c ^ bytes[i]) & 0xff] ^ (c >>> 8);
  return (c ^ ~0) >>> 0;
}

/** 按条目自己的标志位解码文本（module.prop 内容同理）。 */
export function decodeEntryText(entry, bytes) {
  if (entry.flags & FLAG_UTF8) return new TextDecoder("utf-8").decode(bytes);
  try {
    return new TextDecoder("gbk").decode(bytes);
  } catch {
    return new TextDecoder("utf-8").decode(bytes);
  }
}

/** 取出一个条目的字节；method 8 走原生 raw-deflate 解压。 */
export async function readEntry(arrayBuffer, entry) {
  if (entry.isDir) return new Uint8Array(0);
  if (isEncrypted(entry.flags || 0)) {
    throw new ZipError("encrypted", `条目 ${entry.name} 已加密：本站不支持带密码的 zip，请去掉加密后重新打包上传`);
  }
  if (entry.dataOffset < 0 || entry.dataOffset + entry.compSize > arrayBuffer.byteLength) {
    throw new ZipError("corrupt", `条目 ${entry.name} 的数据区间越界`);
  }
  const bytes = new Uint8Array(arrayBuffer, entry.dataOffset, entry.compSize);

  if (entry.method === 0) {
    // stored：未压缩，先过一道解压后大小上界。
    if (bytes.byteLength > MAX_ENTRY_BYTES) {
      throw new ZipError("entry-too-large", `条目 ${entry.name} 超过前端预填大小上限`);
    }
    verifyCrc(entry, bytes);
    return bytes;
  }
  if (entry.method !== 8) {
    throw new ZipError(
      "unsupported-method",
      `条目 ${entry.name} 用了前端不支持的压缩算法（method ${entry.method}）`
    );
  }
  if (!canInflateRaw()) {
    throw new ZipError("no-inflate", "这个浏览器不支持 zip 解压，请手动填写模块信息");
  }

  // 流式解压并累计字节数：超过上界即中止，不让整段炸弹先落进内存。
  const stream = new Blob([bytes])
    .stream()
    .pipeThrough(new DecompressionStream("deflate-raw"));
  const reader = stream.getReader();
  const chunks = [];
  let total = 0;
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      total += value.byteLength;
      if (total > MAX_ENTRY_BYTES) {
        await reader.cancel();
        throw new ZipError("entry-too-large", `条目 ${entry.name} 解压后超过前端预填大小上限`);
      }
      chunks.push(value);
    }
  } catch (err) {
    if (err instanceof ZipError) throw err;
    throw new ZipError("corrupt", `条目 ${entry.name} 解压失败，包可能已损坏`);
  }

  const out = concatChunks(chunks);
  verifyCrc(entry, out);
  return out;
}

function concatChunks(chunks) {
  if (chunks.length === 1) return chunks[0];
  const total = chunks.reduce((n, c) => n + c.byteLength, 0);
  const out = new Uint8Array(total);
  let p = 0;
  for (const c of chunks) {
    out.set(c, p);
    p += c.byteLength;
  }
  return out;
}

function verifyCrc(entry, bytes) {
  // CRC 为 0 视为包内未提供校验值（部分打包工具留空），不做强比对；正常包都带 CRC。
  if (entry.crc !== 0 && crc32(bytes) !== entry.crc) {
    throw new ZipError("crc", `条目 ${entry.name} 校验值不符，包可能已损坏`);
  }
}

/**
 * 上传要求的规范形态：根目录直接含 module.prop。
 * 返回 { ok, rootEntry, nestedPaths, entryCount }
 */
export function inspectEntries(entries) {
  const root = entries.find((e) => !e.isDir && e.name === "module.prop");
  // 反斜杠分隔符的包（少数 Windows 打包工具）也要给出提示，尽管它本身同样不合格。
  const nested = entries
    .filter((e) => !e.isDir && /(^|[\\/])module\.prop$/i.test(e.name) && e.name !== "module.prop")
    .map((e) => e.name);
  return {
    ok: Boolean(root),
    rootEntry: root || null,
    nestedPaths: nested,
    entryCount: entries.length,
  };
}
