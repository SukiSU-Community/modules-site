// zip 解析与 module.prop 预填的自检：手搓真实字节喂给浏览器端的解析代码。
// Node ≥22.6（package.json engines.node）有 DecompressionStream / Blob / Response，并有类型擦除，所以 public/scripts 里的
// 实现可以原样在这里跑，不需要为测试另写一份。
// 用法：node tools/selftest.mjs [--require-backend]
//   --require-backend 把「找不到后端源码」从跳过升级为失败，CI 用这个。
//   带这个开关时要 Node ≥ 22.6：跨仓库那组直接 import worker/src/proof.ts，靠类型擦除；
//   package.json 的 engines.node 钉的就是这条下限（接 CI 时 node-version 别抄 20）。
import zlib from "node:zlib";
import { createHash } from "node:crypto";
import { existsSync, readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { CONFIG } from "../public/scripts/config.js";
import {
  ZipError,
  canInflateRaw,
  listEntries,
  readEntry,
  inspectEntries,
} from "../public/scripts/zipread.js";
import { parseModuleProp, missingRequired } from "../public/scripts/moduleprop.js";
import { COOLAPK_EMOJI_FILES, coolapkEmojiAsset } from "../public/scripts/coolapk-emoji.js";
import {
  sha256Hex,
  sha256HexBytes,
  proofPrefixFor,
  buildProofString,
  makeNonce,
  proofPrefixV2,
  buildProofStringV2,
  canonicalProofSet,
  identityCommitment,
  identitySecret,
  IDENTITY_COMMIT_LEN,
  PROOF_PREFIX_LEN_V2,
} from "../public/scripts/proof.js";
import {
  decideRepoImportRetry,
  REPO_IMPORT_RETRY_ACTION,
  BackendError,
} from "../public/scripts/api.js";

const REQUIRE_BACKEND = process.argv.includes("--require-backend");

/* ----------------------------------------------------------------- 口令黄金值
   公式（设计文档 §14.1，三处实现必须逐字符一致）：
     proofPrefix = sha256(UTF-8(`${模块id}:${整包sha256}`)) 的十六进制前 8 位
     proofString = proofPrefix + "-" + nonce，nonce 是 6 位小写字母数字，整串 15 字符

   下面这些期望值由 node:crypto 与 coreutils sha256sum 各自独立推得，**不是从被测实现里算的**：
   拿实现自己生成的串去断言实现，红了也只是自我循环，什么都判不出来。

   为什么要把它抄进本文件，而不是只留「前后端两份实现同值」那条：跨仓库那组要
   ../../sukisu/contrib/worker/src/proof.ts 在场才跑得起来，而公开模板仓库的 fork 里它永远是
   skip —— 于是 fork 里「公式」一条都不钉，谁改错拼接顺序都不会红，直到真投稿时把每个口令
   判成假的。有了这张表，public/scripts/proof.js 单独就能被逐条判死。
   两边同值那条照旧保留：在装了 contrib 的机器上它更硬（它判的是「两份拷贝锁在一起」）。 */
const ZIP_SHA_A = "e37287b0ddbda7edb55845acc6de4244cd82e14df5824bdd71007a452a7cbaab"; // = sha256("zip-a")
const ZIP_SHA_B = "2898d907fba3a01bbe9e078e73fb9c20c33a69fc322d062c61e826f2798e3621"; // = sha256("zip-b")
const ZIP_SHA_CN = "4c0811ae6205a89d3a741861d8883c9c58687f1a268f7cffd028e37c5ca202e4"; // = sha256("包体内容")
const ZIP_SHA_ZERO = "0".repeat(64); // 形状合法的占位：不是任何真实包的摘要

const PROOF_GOLDENS = [
  // (id, zipSha) -> proofPrefix。第 4、5 行是同一条占位哈希配两个不同 id：
  // 只绑包体不绑 id 的话这两行会算出同一个前缀，id 那一半就白绑了。
  { id: "demo", zipSha: ZIP_SHA_A, prefix: "4f91ceb8" },
  { id: "sukisu_proof_vector_1", zipSha: ZIP_SHA_B, prefix: "e66e7d33" },
  { id: "含中文的模块id", zipSha: ZIP_SHA_CN, prefix: "002be46d" }, // 非 ASCII：钉的是 UTF-8 字节序
  { id: "x", zipSha: ZIP_SHA_ZERO, prefix: "cbaaf85b" },
  { id: "demo", zipSha: ZIP_SHA_ZERO, prefix: "4fd67254" },
];

/* 口令 v2 的黄金值表（设计文档 §15 第 4 条 + §17.3）—— 一串覆盖「这一次投稿的整套」：
     canon  = 各枚按 id 升序（同 id 再按整包 sha 升序）逐枚写 `id:zipSha`，用 `,` 连接
     prefix = sha256(UTF-8("sukisu-proof-v2:" + canon)) 的十六进制前 12 位
     proof  = prefix + "-" + nonce  ⇒ 恒 19 字符，与枚数无关
   下面五个期望值不是从被测实现里算的：它们与 contrib/worker/src/proof.test.ts 那五条
   「v2 黄金值 / 少一枚 / 换字节」逐字相同，而那两个仓库各自独立内嵌、各自命中同一批 node:crypto
   推出来的数。为什么这张表要抄进本文件（而不只靠跨仓库那条对跑）：fork 里没有 contrib 时
   跨仓库那组永远是 skip，于是 v2 的公式在 fork 里一条都不钉 —— 谁改了排序键或前缀串都不会红。
   这五条挑的是**集合语义**那一面：单枚 / 两枚 / 少一枚 / 换字节 / 非 ASCII id。
   少一枚与换字节那两条是 §16 等价性论证的两条路（口令绑整套 ⇒ 换一套就是另一个前缀），
   它们判的是「多一枚、少一枚必须算出另一串」，这是 v1 那批向量完全判不到的新覆盖面。 */
const PROOF_V2_GOLDENS = [
  { name: "单枚", items: [{ id: "demo", zipSha: ZIP_SHA_A }], prefix: "ffa3c61131d2" },
  {
    name: "两枚",
    items: [
      { id: "aaa", zipSha: ZIP_SHA_A },
      { id: "bbb", zipSha: ZIP_SHA_B },
    ],
    prefix: "c9bdcc965344",
  },
  {
    name: "少一枚",
    items: [{ id: "aaa", zipSha: ZIP_SHA_A }],
    prefix: "7fb2c80c863a",
  },
  {
    name: "换字节",
    items: [
      { id: "aaa", zipSha: ZIP_SHA_B },
      { id: "bbb", zipSha: ZIP_SHA_B },
    ],
    prefix: "271699b8bbd7",
  },
  { name: "中文 id", items: [{ id: "含中文的模块id", zipSha: ZIP_SHA_CN }], prefix: "4ce4c553abc5" },
];

/* 身份承诺的黄金值（设计文档 v2 §1.1 / §2）：
     commit = sha256(UTF-8("sukisu-identity-v2:" + secret)) 的十六进制前 24 位
   secret 是本地生成的 32 位小写十六进制（128 bit）；填进酷安签名的是 commit，不是 secret。
   签名是公开可读的字段，所以那边只有承诺 —— 冒充要反推 sha256 的原像（2^128），抄不走。
   期望值同样由 node:crypto 独立推得、不从被测实现里取：两条向量分别钉「换 secret 就换一串」
   与「不是全零输入」两个面。 */
const IDENTITY_GOLDENS = [
  { secret: "0123456789abcdef0123456789abcdef", commit: "1c081f9de97c937b5cb5dc80" },
  { secret: "fedcba9876543210fedcba9876543210", commit: "383aeebacf4976b539f12c77" },
];
const identityCommitOracle = (secret) =>
  createHash("sha256").update(`sukisu-identity-v2:${secret}`, "utf8").digest("hex").slice(0, 24);

/** 规范串的第二份算法，写在测试里是故意的（上面那条「公式形状独立复算」同一个理由）：
 *  拿 canonicalProofSet 自己去复算 canon，改了排序键也测不出来。 */
function canonOracle(items) {
  return [...items]
    .sort((a, b) => (a.id === b.id ? (a.zipSha < b.zipSha ? -1 : a.zipSha > b.zipSha ? 1 : 0) : a.id < b.id ? -1 : 1))
    .map((i) => `${i.id}:${i.zipSha}`)
    .join(",");
}
const prefixV2Oracle = (items) =>
  createHash("sha256").update(`sukisu-proof-v2:${canonOracle(items)}`, "utf8").digest("hex").slice(0, 12);

/* 「口令已用过」的兜底文案判据，本文件复写一份（app.js 里那份没法 import：模块一加载就碰 DOM）。
   下面第一条先要求两边字面逐字符相同，才拿这份复写跑正反例 —— 否则过了我的例子也证明不了它。
   Worker 源码里那条判据的机器可读码已经是 code: 'proof_used'（contrib/worker/src/index.ts:2318
   的 used-nonce 分支，--require-backend 那组跨仓库核对的就是它）；码到达线上部署之前文案仍是
   唯一信号，之后它是退路。第二支 `可能已…提交成功` 今天没有任何可发的后端文案与之对应，是前向
   兼容钩子 —— 客户端侧真正的「可能已提交」（网络失败/中断/读不懂）按判据刻意不轮换。
   写进检查名的理由：后端只改一次措辞，前端就会静默停止重掷随机段。 */
const SPENT_TEXT_RE_FALLBACK = /口令已(?:经)?用过|可能已(?:经)?提交成功/;

let pass = 0;
let fail = 0;
let skipped = 0;
function check(name, ok, extra) {
  if (ok) {
    pass++;
    console.log(`  ok   ${name}`);
  } else {
    fail++;
    console.log(`  FAIL ${name}${extra ? " —— " + extra : ""}`);
  }
}

/**
 * 跳过的检查必须出现在总结里。
 * 上一版把「后端源码不在本机」做成静默跳过，结果 contrib 目录一搬家，
 * 6 条跨仓库字段名校验（当时是 5 条）就再也不跑了，而输出仍然写着「全部通过」——
 * 这正是最坏的一种绿：契约检查消失了，而没人看见它消失。
 *
 * count 传这组里**本来会跑几条**：只报「跳过 1 组」的话，一组十条和一组一条
 * 在总结行里长得一模一样，而 fork 里丢掉的恰恰是那组最硬的口令同值校验。
 */
function skip(name, why, count = 1) {
  skipped += count;
  console.log(`  SKIP ${name} —— ${why}（这组少 ${count} 条）`);
}

/**
 * 把整行注释与块注释摘掉，只留下会真的被执行 / 真的被画到屏幕上的那部分。
 * 为什么需要它：闸门与口令那几条钉的是「屏幕上说的那句话」，而那句话的边界恰好是最容易被
 * 一句解释性注释喂绿的地方 —— 变异实测过：把 gateItems 里那句「这道闸分不清是谁投的」从
 * 模板串里删掉，同一格的注释里还留着同一句话，钉子照样绿。那是假绿，不是覆盖。
 * 只用于「判据必须落在文案上」那几条；代码形状类的判据照旧在原图上比，免得把有用的注释也切掉。
 */
function painted(src) {
  return src.replace(/^[ \t]*\/\/.*$/gm, "").replace(/\/\*[\s\S]*?\*\//g, "");
}

const CRC_TABLE = (() => {
  const t = new Uint32Array(256);
  for (let i = 0; i < 256; i++) {
    let c = i;
    for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    t[i] = c >>> 0;
  }
  return t;
})();

function crc32(buf) {
  let c = 0xffffffff;
  for (let i = 0; i < buf.length; i++) c = CRC_TABLE[(c ^ buf[i]) & 0xff] ^ (c >>> 8);
  return (c ^ 0xffffffff) >>> 0;
}

/** 生成一个真正的 zip：本地头 + deflate/stored + 中央目录 + EOCD，可选尾部注释。 */
function makeZip(files, { comment = "" } = {}) {
  const parts = [];
  const central = [];
  let offset = 0;

  for (const file of files) {
    const name = Buffer.from(file.name, "utf8");
    const raw = Buffer.from(file.content, "utf8");
    const stored = file.stored === true;
    const comp = stored ? raw : zlib.deflateRawSync(raw);
    const sum = file.crcOverride ?? crc32(raw);

    const local = Buffer.alloc(30);
    local.writeUInt32LE(0x04034b50, 0);
    local.writeUInt16LE(20, 4);
    local.writeUInt16LE(0x0800, 6); // 文件名是 utf-8
    local.writeUInt16LE(stored ? 0 : 8, 8);
    local.writeUInt16LE(0x3000, 10);
    local.writeUInt16LE(0x5a1c, 12);
    local.writeUInt32LE(sum, 14);
    local.writeUInt32LE(comp.length, 18);
    local.writeUInt32LE(raw.length, 22);
    local.writeUInt16LE(name.length, 26);
    local.writeUInt16LE(0, 28);
    parts.push(local, name, comp);

    const dir = Buffer.alloc(46);
    dir.writeUInt32LE(0x02014b50, 0);
    dir.writeUInt16LE(20, 4);
    dir.writeUInt16LE(20, 6);
    dir.writeUInt16LE(0x0800, 8);
    dir.writeUInt16LE(stored ? 0 : 8, 10);
    dir.writeUInt16LE(0x3000, 12);
    dir.writeUInt16LE(0x5a1c, 14);
    dir.writeUInt32LE(sum, 16);
    dir.writeUInt32LE(comp.length, 20);
    dir.writeUInt32LE(raw.length, 24);
    dir.writeUInt16LE(name.length, 28);
    dir.writeUInt16LE(0, 30);
    dir.writeUInt16LE(0, 32);
    dir.writeUInt16LE(0, 34);
    dir.writeUInt16LE(0, 36);
    dir.writeUInt32LE(0, 38);
    dir.writeUInt32LE(offset, 42);
    central.push(dir, name);

    offset += local.length + name.length + comp.length;
  }

  const cd = Buffer.concat(central);
  const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(0x06054b50, 0);
  eocd.writeUInt16LE(0, 4);
  eocd.writeUInt16LE(0, 6);
  eocd.writeUInt16LE(files.length, 8);
  eocd.writeUInt16LE(files.length, 10);
  eocd.writeUInt32LE(cd.length, 12);
  eocd.writeUInt32LE(offset, 16);
  eocd.writeUInt16LE(Buffer.byteLength(comment, "utf8"), 20);

  return Buffer.concat([...parts, cd, eocd, Buffer.from(comment, "utf8")]);
}

function toArrayBuffer(buf) {
  return buf.buffer.slice(buf.byteOffset, buf.byteOffset + buf.byteLength);
}

const PROP = [
  "id=kernelsu-next",
  "name=KSU Next 加速模块",
  "version=v1.2.0",
  "versionCode=12",
  "author=some_coolapk_dev",
  "description=给 A15 优化动画=省电, 别和别家同用",
  "",
].join("\r\n");

async function main() {
  console.log(`DecompressionStream 可用：${canInflateRaw()}`);

  console.log("\n[1] 规范模块包（根目录 module.prop，deflate）");
  const good = makeZip([
    { name: "module.prop", content: PROP },
    { name: "customize.sh", content: "ui_print hello\n" },
    { name: "system/bin/tool", content: "binary-ish content ".repeat(60) },
  ]);
  const goodBuf = toArrayBuffer(good);
  const entries = listEntries(goodBuf);
  check("条目数 = 3", entries.length === 3, `实际 ${entries.length}`);
  const look = inspectEntries(entries);
  check("判定为可投稿（根目录有 module.prop）", look.ok === true);
  check("没有误报嵌套路径", look.nestedPaths.length === 0, JSON.stringify(look.nestedPaths));

  const text = new TextDecoder().decode(await readEntry(goodBuf, look.rootEntry));
  check("解压出来的内容与原文件逐字节一致", text === PROP);
  const prop = parseModuleProp(text);
  check("id 解析正确", prop.id === "kernelsu-next", prop.id);
  check("versionCode 解析正确", prop.versionCode === "12", prop.versionCode);
  check("描述里第二个 '=' 没被当成分隔符", prop.description === "给 A15 优化动画=省电, 别和别家同用", prop.description);
  check("必填项无缺失", missingRequired(prop).length === 0, missingRequired(prop).join(","));
  check("非 module.prop 条目也能定位", entries[1].dataOffset > 0);

  console.log("\n[2] module.prop 被套在一层文件夹里（服务端会拒）");
  const nestedBuf = toArrayBuffer(
    makeZip([
      { name: "MyModule/", content: "" },
      { name: "MyModule/module.prop", content: PROP },
    ])
  );
  const nested = inspectEntries(listEntries(nestedBuf));
  check("判定为不可投稿", nested.ok === false);
  check("报告出嵌套路径", nested.nestedPaths.includes("MyModule/module.prop"), JSON.stringify(nested.nestedPaths));

  console.log("\n[3] stored（未压缩）的 module.prop");
  const storedBuf = toArrayBuffer(makeZip([{ name: "module.prop", content: PROP, stored: true }]));
  const storedLook = inspectEntries(listEntries(storedBuf));
  const storedText = new TextDecoder().decode(await readEntry(storedBuf, storedLook.rootEntry));
  check("stored 条目原样读出", storedText === PROP);

  console.log("\n[3b] CRC32 不符的条目必须在解压后被拦下");
  const badCrcBuf = toArrayBuffer(
    makeZip([{ name: "module.prop", content: PROP, crcOverride: 1 }])
  );
  let crcThrew = null;
  try {
    const badLook = inspectEntries(listEntries(badCrcBuf));
    await readEntry(badCrcBuf, badLook.rootEntry);
  } catch (err) {
    crcThrew = err;
  }
  check(
    "CRC 不符抛 ZipError/crc，而不是把损坏文本交给表单",
    crcThrew instanceof ZipError && crcThrew.code === "crc",
    String(crcThrew && crcThrew.code)
  );

  console.log("\n[3c] 中央目录越界 / 不支持算法 / 零长 extra 不挂死");
  const oneZip = () => Buffer.from(makeZip([{ name: "module.prop", content: PROP }]));
  const cdInfo = (buf) => {
    const eocd = buf.lastIndexOf(Buffer.from([0x50, 0x4b, 0x05, 0x06]));
    return { cd: buf.readUInt32LE(eocd + 16), nameLen: buf.readUInt16LE(buf.readUInt32LE(eocd + 16) + 28) };
  };
  const truncBuf = oneZip();
  {
    const { cd } = cdInfo(truncBuf);
    truncBuf.writeUInt16LE(0xffff, cd + 28);
  }
  let truncThrew = null;
  try {
    listEntries(toArrayBuffer(truncBuf));
  } catch (err) {
    truncThrew = err;
  }
  check(
    "中央目录 nameLen 越界抛 ZipError/truncated（不抛原生 RangeError）",
    truncThrew instanceof ZipError && truncThrew.code === "truncated",
    `${truncThrew && truncThrew.name}/${truncThrew && truncThrew.code}`
  );

  const methodBuf = oneZip();
  {
    const { cd } = cdInfo(methodBuf);
    methodBuf.writeUInt16LE(12, cd + 10);
  }
  let methodThrew = null;
  try {
    const list = listEntries(toArrayBuffer(methodBuf));
    await readEntry(toArrayBuffer(methodBuf), list[0]);
  } catch (err) {
    methodThrew = err;
  }
  check(
    "不支持的压缩算法抛 ZipError/unsupported-method",
    methodThrew instanceof ZipError && methodThrew.code === "unsupported-method",
    String(methodThrew && methodThrew.code)
  );

  const extraBase = oneZip();
  let extraBuf;
  {
    const { cd, nameLen } = cdInfo(extraBase);
    extraBase.writeUInt16LE(4, cd + 30);
    const insertAt = cd + 46 + nameLen;
    extraBuf = Buffer.concat([
      extraBase.subarray(0, insertAt),
      Buffer.from([0x99, 0x99, 0x00, 0x00]),
      extraBase.subarray(insertAt),
    ]);
  }
  let extraEntries = null;
  let extraThrew = null;
  try {
    extraEntries = listEntries(toArrayBuffer(extraBuf));
  } catch (err) {
    extraThrew = err;
  }
  check(
    "extra field 里混入 size=0 的畸形 tag 时解析会前进并返回条目（不死循环）",
    extraEntries && extraEntries.length === 1,
    extraThrew ? String(extraThrew.message) : JSON.stringify(extraEntries)
  );

  console.log("\n[4] 带尾部注释的 zip（EOCD 要往回扫）");
  const cmtBuf = toArrayBuffer(makeZip([{ name: "module.prop", content: PROP }], { comment: "made by 7-Zip, plus a comment" }));
  check("仍然找到条目", listEntries(cmtBuf).length === 1);

  console.log("\n[5] 不是 zip");
  const junk = toArrayBuffer(Buffer.from("this is definitely not a zip file at all"));
  let threw = null;
  try {
    listEntries(junk);
  } catch (err) {
    threw = err;
  }
  check("抛出 ZipError/not-zip", threw instanceof ZipError && threw.code === "not-zip", String(threw && threw.code));
  check("报错文案是中文（会直接给用户看）", threw && /zip/.test(threw.message));

  console.log("\n[6] 空的 module.prop（缺必填）");
  const sparse = parseModuleProp("id=only-id\n");
  check("缺失必填项被点名", missingRequired(sparse).join(",") === "name,version,versionCode", missingRequired(sparse).join(","));
  const dupEmpty = parseModuleProp("id=first\nname=N\nversion=v1\nversionCode=1\nid=\n");
  check(
    "重复键以后出现者为准（空值同样覆盖前值，与后端同口径）",
    dupEmpty.id === "" && missingRequired(dupEmpty).includes("id"),
    JSON.stringify(dupEmpty)
  );
  const commentOnly = parseModuleProp("\uFEFF# only comments\n\n  # x\n");
  check("纯注释/空行/BOM 解析为空对象", Object.keys(commentOnly).length === 0, JSON.stringify(commentOnly));

  console.log("\n[7] MMRL 索引归一化（浏览页的数据层）");
  const { normalizeIndex, BackendError } = await import("../public/scripts/api.js");
  const mmrl = normalizeIndex({
    name: "人人共建模块索引",
    lastUpdate: 1760000000000,
    modules: [
      {
        id: "kernelsu-next",
        name: "KSU Next",
        author: "某作者",
        description: "描述",
        verified: false,
        versions: [
          { version: "v1.0.0", versionCode: 10, zipUrl: "https://dl/a.zip", size: 1200, time: 1750000000000 },
          { version: "v1.2.0", versionCode: 12, zipUrl: "https://dl/b.zip", size: 8000000, time: 1759000000000 },
          { version: "v1.1.0", versionCode: 11, zipUrl: "https://dl/c.zip", size: 40000, time: 1755000000000 },
        ],
      },
      { id: "no-versions", name: "没有版本数组" },
      { id: "empty-versions", name: "空数组", versions: [] },
    ],
  });
  check("索引名与更新时间读出", mmrl.name === "人人共建模块索引" && mmrl.lastUpdate === 1760000000000);
  check("模块数 3", mmrl.modules.length === 3);
  const first = mmrl.modules[0];
  check("versions 乱序也挑出版本号最大的作 latest", first.latest.versionCode === 12 && first.latest.version === "v1.2.0", JSON.stringify(first.latest));
  check("verified 归一成布尔", first.verified === false);
  check("缺字段不炸，name 回落 id", mmrl.modules[1].name === "没有版本数组" && mmrl.modules[2].name === "空数组");
  check("无 versions 时 latest 为 null", mmrl.modules[1].latest === null && mmrl.modules[2].latest === null);
  let bad = null;
  try {
    normalizeIndex({ name: "x" });
  } catch (err) {
    bad = err;
  }
  check("非 MMRL 结构报 BackendError", bad instanceof BackendError, String(bad && bad.name));

  /* 仓库字段是 §1 后加的、**可缺省**：历史索引一个都没有，读取端不许因为「少了一格」就炸，
     也不许把缺失猜成 true —— chip 与证据块全靠这几个布尔值，猜贵一次就等于替作者背书一次。 */
  const withRepo = normalizeIndex({
    name: "repo 索引",
    modules: [
      {
        id: "repo-mod",
        name: "带仓库的模块",
        author: "a",
        repoUrl: "  https://github.com/owner/repo  ",
        repoVerified: true,
        repoCheckedAt: 1760000000000,
        repoLicense: " Apache-2.0 ",
        versions: [{ version: "v2", versionCode: 2, zipUrl: "https://dl/a.zip", repoTag: "v2.0.0" }],
      },
      { id: "old-entry", name: "老条目", versions: [] },
      {
        id: "repo-untagged",
        name: "最新版没命中",
        repoUrl: "https://github.com/o/r",
        repoVerified: true,
        versions: [{ version: "v3", versionCode: 3, zipUrl: "https://dl/c.zip" }],
      },
      {
        id: "repo-derived",
        name: "最新版带 tag",
        repoUrl: "https://github.com/o/r2",
        versions: [{ version: "v4", versionCode: 4, zipUrl: "https://dl/d.zip", repoTag: "v4.0.0" }],
      },
    ],
  });
  const [rm, oldEntry, untaggedRepo, derivedRepo] = withRepo.modules;
  check(
    "仓库字段原样读出并 trim",
    rm.repoUrl === "https://github.com/owner/repo" && rm.repoLicense === "Apache-2.0",
    `${rm.repoUrl} / ${rm.repoLicense}`
  );
  check("repoVerified 缺失时是 false，不是 undefined", oldEntry.repoVerified === false);
  check("repoUrl / repoCheckedAt / repoLicense 缺字段时回落空值", oldEntry.repoUrl === "" && oldEntry.repoCheckedAt === 0 && oldEntry.repoLicense === "");
  check("repoCheckedAt 读成数字", rm.repoCheckedAt === 1760000000000, String(rm.repoCheckedAt));
  check("最新版没有 repoTag → repoCoversLatest 为 false", untaggedRepo.repoCoversLatest === false);
  check("repoCoversLatest 缺省时由最新版 repoTag 推导", derivedRepo.repoCoversLatest === true);
  check("版本级的 repoTag 原样留着（证据块要用）", derivedRepo.latest.repoTag === "v4.0.0");
  /* 契约 §1 的 prerelease：预发布版本进历史列表，但「最新版」默认取正式版；
     只有模块全是预发布时才退回预发布（卡片据此显示「预发布」标记）。 */
  const withPre = normalizeIndex({
    name: "预发布索引",
    modules: [
      {
        id: "has-stable",
        name: "有正式版",
        versions: [
          { version: "v2.2.3", versionCode: 7982, zipUrl: "https://dl/stable.zip", repoTag: "v2.2.3" },
          { version: "v2.2.3-log", versionCode: 7984, zipUrl: "https://dl/pre.zip", prerelease: true, repoTag: "ci-7984" },
        ],
      },
      {
        id: "pre-only",
        name: "只有预发布",
        versions: [{ version: "v2.0-pre", versionCode: 9, zipUrl: "https://dl/pre9.zip", prerelease: true }],
      },
    ],
  });
  const [hasStable, preOnly] = withPre.modules;
  check("有正式版时 latest 取正式版（不被更大的预发布 versionCode 顶掉）", hasStable.latest.versionCode === 7982, JSON.stringify(hasStable.latest));
  check("只有预发布时 latest 退回预发布且保留 prerelease 标记", preOnly.latest.versionCode === 9 && preOnly.latest.prerelease === true);
  /* 点赞/评论计数是 worker 索引里带下来的两格（契约 §1）：缺省、NaN、负数一律 0。
     这条读数的来源只有一个 —— 数据层不补这一刀，界面上的 engageOf 就恒读 undefined → 0，
     后端算出来的数一个也到不了屏幕上。 */
  check("模块带 likes / comments，缺省为 0 而不是 undefined", first.likes === 0 && first.comments === 0);
  const withEngage = normalizeIndex({
    name: "计数索引",
    modules: [
      { id: "e1", name: "带计数", likes: "7", comments: 3, versions: [] },
      { id: "e2", name: "脏计数", likes: "x", comments: -3, versions: [] },
    ],
  });
  check(
    "likes / comments 一律取非负整数：字符串能读，NaN 与负数归 0",
    withEngage.modules[0].likes === 7 &&
      withEngage.modules[0].comments === 3 &&
      withEngage.modules[1].likes === 0 &&
      withEngage.modules[1].comments === 0,
    JSON.stringify(withEngage.modules.map((m) => [m.likes, m.comments]))
  );

  /* 自动检查摘要（autoCheck）：缺省 / 畸形一律当作没有；合法形状里 features 按固定顺序排列。 */
  const withAuto = normalizeIndex({
    name: "自动检查索引",
    modules: [
      {
        id: "ac-ok", name: "有自动检查", versions: [],
        autoCheck: {
          schema: "sukisu-auto-check-v1",
          risk: "medium",
          features: ["exec", "network", "unknown"],
          counts: { high: 1, medium: 0, low: 0, info: 0 },
          checkedAt: 1797683838000,
        },
      },
      { id: "ac-old", name: "老条目", versions: [] },
      {
        id: "ac-bad", name: "坏摘要", versions: [],
        autoCheck: { schema: "wrong", risk: "medium", features: [], checkedAt: 1797683838000 },
      },
    ],
  });
  const [acOk, acOld, acBad] = withAuto.modules;
  check(
    "autoCheck 合法形状按固定顺序归一",
    acOk.autoCheck &&
      acOk.autoCheck.risk === "medium" &&
      JSON.stringify(acOk.autoCheck.features) === JSON.stringify(["network", "exec"]) &&
      acOk.autoCheck.checkedAt === 1797683838000,
    JSON.stringify(acOk.autoCheck)
  );
  check("autoCheck 缺省或畸形一律是 null，不猜风险等级", acOld.autoCheck === null && acBad.autoCheck === null);

  /* 模块商店筛选与排序：normalizeIndex 补出的 stars / submittedAt，以及 api.js 里的纯函数口径。
     app.js 只负责把 state 传给 selectModules 并画出来；规则在这里逐条钉死。 */
  console.log("\n[7a] 模块商店筛选与排序（api.js 数据层口径）");
  const { MODULE_RISKS, moduleHeat, moduleUpdatedAt, selectModules, moduleFacets } = await import(
    "../public/scripts/api.js"
  );
  const filterIndex = normalizeIndex({
    name: "筛选排序索引",
    modules: [
      {
        id: "m-low", name: "alpha", author: "作者甲", uploader: "上传者A",
        likes: 3, stars: 2, submittedAt: 1000,
        repoUrl: "https://github.com/o/a", repoVerified: true, repoCoversLatest: true,
        autoCheck: { schema: "sukisu-auto-check-v1", risk: "low", features: ["binary"], checkedAt: 1 },
        versions: [{ version: "v1", versionCode: 1, time: 2000, publishedAt: 3000 }],
      },
      {
        id: "m-med", name: "Beta", author: "作者乙", uploader: "上传者A",
        likes: 5, stars: 0, submittedAt: 5000,
        repoUrl: "https://github.com/o/b", repoVerified: true, repoCoversLatest: true,
        autoCheck: { schema: "sukisu-auto-check-v1", risk: "medium", features: ["network", "exec"], checkedAt: 1 },
        versions: [{ version: "v2", versionCode: 2, time: 1000, publishedAt: 2500 }],
      },
      {
        id: "m-high", name: "Gamma", author: "作者甲", uploader: "",
        likes: 20, stars: "30", submittedAt: "x",
        repoUrl: "https://github.com/o/c", repoVerified: true, repoCoversLatest: false,
        autoCheck: { schema: "sukisu-auto-check-v1", risk: "high", features: ["system"], checkedAt: 1 },
        versions: [{ version: "v3", versionCode: 3, time: 9000 }],
      },
      { id: "m-old", name: "老条目", author: "", uploader: "", likes: 0, versions: [] },
    ],
  });
  const [sLow, sMed, sHigh, sOld] = filterIndex.modules;
  const fIds = (list) => list.map((m) => m.id).join(",");
  check(
    "stars / submittedAt 读出并归一（脏值归 0）",
    sLow.stars === 2 && sLow.submittedAt === 1000 && sHigh.stars === 30 && sHigh.submittedAt === 0 && sOld.stars === 0,
    `${sLow.stars}/${sLow.submittedAt} ${sHigh.stars}/${sHigh.submittedAt} ${sOld.stars}`
  );
  check(
    "moduleHeat = likes + stars，缺失按 0",
    moduleHeat(sLow) === 5 && moduleHeat(sHigh) === 50 && moduleHeat(sOld) === 0,
    `${moduleHeat(sLow)} ${moduleHeat(sHigh)} ${moduleHeat(sOld)}`
  );
  check(
    "moduleUpdatedAt 取 submittedAt / publishedAt / time 最大值，都没有为 0",
    moduleUpdatedAt(sLow) === 3000 && moduleUpdatedAt(sMed) === 5000 && moduleUpdatedAt(sHigh) === 9000 && moduleUpdatedAt(sOld) === 0,
    `${moduleUpdatedAt(sLow)} ${moduleUpdatedAt(sMed)} ${moduleUpdatedAt(sHigh)} ${moduleUpdatedAt(sOld)}`
  );
  check("MODULE_RISKS 固定低→中→高", JSON.stringify(MODULE_RISKS) === JSON.stringify(["low", "medium", "high"]));

  const allMods = filterIndex.modules;
  const beforeSort = fIds(allMods);
  check("默认排序保持索引原顺序", fIds(selectModules(allMods, {})) === "m-low,m-med,m-high,m-old", fIds(selectModules(allMods, {})));
  check(
    "风险多选是 OR（低+中不含高），缺 autoCheck 的老模块被排除",
    fIds(selectModules(allMods, { risk: ["low", "medium"] })) === "m-low,m-med",
    fIds(selectModules(allMods, { risk: ["low", "medium"] }))
  );
  check(
    "能力特征是排除语义：不含 network 的只剩 m-low 与 m-high",
    fIds(selectModules(allMods, { feat: ["network"] })) === "m-low,m-high",
    fIds(selectModules(allMods, { feat: ["network"] }))
  );
  check(
    "风险或特征筛选启用时，缺 autoCheck 的模块一律不通过",
    fIds(selectModules(allMods, { feat: ["system"] })) === "m-low,m-med" &&
      fIds(selectModules(allMods, { risk: ["high"] })) === "m-high"
  );
  check(
    "只看开源 = 有仓库 + 校验通过 + 覆盖最新版",
    fIds(selectModules(allMods, { repoOnly: true })) === "m-low,m-med",
    fIds(selectModules(allMods, { repoOnly: true }))
  );
  check("作者精确匹配", fIds(selectModules(allMods, { author: "作者甲" })) === "m-low,m-high");
  check("上传者精确匹配，空上传者不会命中", fIds(selectModules(allMods, { uploader: "上传者A" })) === "m-low,m-med");
  check(
    "不同维度之间是 AND：低/中风险 + 只看开源 + 排除 network → 只剩 m-low",
    fIds(selectModules(allMods, { risk: ["low", "medium"], repoOnly: true, feat: ["network"] })) === "m-low"
  );
  check(
    "搜索词与筛选叠加（AND），搜索本身大小写不敏感",
    fIds(selectModules(allMods, { query: "作者甲", repoOnly: true })) === "m-low" &&
      fIds(selectModules(allMods, { query: "beta" })) === "m-med"
  );
  check(
    "热度降序：同分先比点赞（Beta 5 赞在 alpha 3 赞前），再看名称；缺失按 0 排最后",
    fIds(selectModules(allMods, { sort: "heat" })) === "m-high,m-med,m-low,m-old",
    fIds(selectModules(allMods, { sort: "heat" }))
  );
  check(
    "最近更新降序：取三者最大值，没有时间的排最后",
    fIds(selectModules(allMods, { sort: "recent" })) === "m-high,m-med,m-low,m-old",
    fIds(selectModules(allMods, { sort: "recent" }))
  );
  check(
    "名称 A→Z（中文按拼音排在英文前，英文不区分大小写）",
    fIds(selectModules(allMods, { sort: "name" })) === "m-old,m-low,m-med,m-high",
    fIds(selectModules(allMods, { sort: "name" }))
  );
  check("排序不改动原数组顺序", fIds(allMods) === beforeSort);
  const facets = moduleFacets(allMods);
  check(
    "作者选项去重、按模块数降序，空署名不进选项",
    JSON.stringify(facets.authors) === JSON.stringify([{ value: "作者甲", count: 2 }, { value: "作者乙", count: 1 }]),
    JSON.stringify(facets.authors)
  );
  check(
    "上传者选项去重，空上传者不进选项",
    JSON.stringify(facets.uploaders) === JSON.stringify([{ value: "上传者A", count: 2 }]),
    JSON.stringify(facets.uploaders)
  );

  /* 回源失败但本地还有旧缓存时不能提前 return：那会把筛选条藏掉、列表停在旧画面，
     筛选/排序/搜索全点不动。必须记下 staleError 走主路径，提示放进外壳与列表并存。 */
  const appForStale = readFileSync(resolve(dirname(fileURLToPath(import.meta.url)), "../public/scripts/app.js"), "utf8");
  const errBranchAt = appForStale.indexOf("if (state.indexError) {");
  const staleAssignAt = appForStale.indexOf("staleError = state.indexError;");
  const skeletonAt = appForStale.indexOf('$("#index-readout").textContent = "正在读取模块商店…";');
  const staleBetween = errBranchAt >= 0 && staleAssignAt > errBranchAt && skeletonAt > staleAssignAt
    ? appForStale.slice(staleAssignAt, skeletonAt)
    : "";
  check(
    "回源失败但有旧缓存：不提前 return，记 staleError 继续走筛选/排序/列表绘制",
    Boolean(staleBetween) &&
      !staleBetween.includes("return;") &&
      /if \(staleError\) paintStaleNotice\(\);\s*\n\s*else shell\.hidden = true;/.test(appForStale) &&
      /const paintStaleNotice = \(\) => \{\s*\n\s*if \(!staleError\) return;/.test(appForStale) &&
      /if \(staleError\) \{\s*\n\s*idxReadout\.textContent = "无法刷新模块商店 · 展示本地缓存，可能不是最新";/.test(appForStale)
  );


  /* 评论是本站唯一一处「任何人写、所有人读」的内容。数据层只钉类型与原样：正文一个字都不改，
     所以在数据层测「转义」是测错了地方；这里测的是**不做**转义、以及头像那一格只放行 http(s)。 */
  console.log("\n[7b] 评论与点赞的数据层");
  const { COMMENT_LIMITS, normalizeComment, normalizeCommentPage } = await import("../public/scripts/api.js");
  const apiForCommentLimits = readFileSync(resolve(dirname(fileURLToPath(import.meta.url)), "../public/scripts/api.js"), "utf8");
  check(
    "评论上限默认值与后端同档（1–500 码点、同人同模块 60 秒、每 UTC 日 50 条），且可在服务端自报后原地覆盖",
    COMMENT_LIMITS.maxChars === 500 &&
      COMMENT_LIMITS.minChars === 1 &&
      COMMENT_LIMITS.moduleIntervalSec === 60 &&
      COMMENT_LIMITS.dailyLimit === 50 &&
      /if \(mc !== null\) COMMENT_LIMITS\.maxChars = mc;/.test(apiForCommentLimits) &&
      /Array\.from\(body\)\.length/.test(apiForCommentLimits),
    JSON.stringify(COMMENT_LIMITS)
  );
  const one = normalizeComment({
    id: 12,
    uid: 99999999,
    nickname: "阿酷",
    avatar: "https://avatar.coolapk.com/a.png",
    content: "<script>alert(1)</script>\n第二行",
    created_at: "2026-01-02T03:04:05Z",
    replies: [{ id: 13, nickname: "乙", content: "楼中楼", created_at: 1760000000 }],
  });
  check("id 一律转成字符串", one.id === "12", typeof one.id);
  check(
    "正文原样保留（数据层不转义、不剥离 HTML）",
    one.content === "<script>alert(1)</script>\n第二行",
    JSON.stringify(one.content)
  );
  check("ISO 时间读成毫秒", one.createdAt === Date.parse("2026-01-02T03:04:05Z"), String(one.createdAt));
  check("秒级时间戳按秒放大", one.replies[0].createdAt === 1760000000000, String(one.replies[0].createdAt));
  check("楼内回复逐层归一化", one.replies.length === 1 && one.replies[0].content === "楼中楼");
  check(
    "头像只放行 http/https：javascript: / data: / 相对路径一律变空",
    normalizeComment({ id: "a", avatar: "javascript:alert(1)" }).avatar === "" &&
      normalizeComment({ id: "b", avatar: "data:image/png;base64,AA" }).avatar === "" &&
      normalizeComment({ id: "c", avatar: "/avatars/1.png" }).avatar === "",
  );
  check(
    "http 头像留着（https 由渲染侧的 secureAvatarUrl 抬）",
    normalizeComment({ id: "d", avatar: "http://x.test/a.png" }).avatar === "http://x.test/a.png"
  );
  check("读不懂的时间回落 0，不编一个时间", normalizeComment({ id: "e", created_at: "昨天" }).createdAt === 0);
  check("没有 id 的条目整条丢掉", normalizeComment({ content: "x" }) === null && normalizeComment(null) === null);
  check("replies 缺失或非数组 → 空数组", normalizeComment({ id: "f", replies: "x" }).replies.length === 0);
  /* 已删评论服务端只回 { deleted: true, content: "" }（契约 §4）：这一格要留成布尔，
     并且只有 true 才算已删 —— "yes" / 1 / 缺省都不许被当成删除，否则一条正常评论会凭空消失。 */
  check(
    "deleted 归一成布尔：只有 true 算已删",
    normalizeComment({ id: "g", deleted: true, content: "" }).deleted === true &&
      normalizeComment({ id: "h", deleted: "yes" }).deleted === false &&
      normalizeComment({ id: "i" }).deleted === false
  );
  const page = normalizeCommentPage({ comments: [{ id: 1 }, { content: "无 id" }], next_cursor: 1770000000000 });
  check("一页里只留能用的条目", page.comments.length === 1 && page.comments[0].id === "1", String(page.comments.length));
  check("next_cursor 数字转字符串（页面原样回传）", page.nextCursor === "1770000000000", page.nextCursor);
  check(
    "next_cursor 为 null 或空串都是「没有更多」",
    normalizeCommentPage({ next_cursor: null }).nextCursor === null && normalizeCommentPage({ next_cursor: "" }).nextCursor === null,
  );
  check("comments 不是数组时当空页", normalizeCommentPage(null).comments.length === 0 && normalizeCommentPage({ comments: "x" }).comments.length === 0);
  /* 面板头部那句「共 N 条」读的是服务端给的 total（deleted=0 的总数，契约 §1）：
     拿本页条数顶上去会在大评论区上永远显示 20。缺失就回 null，由调用方回落本页条数。 */
  check(
    "GET /comments 的 total 原样透传（缺失回落 null，不猜成 0）",
    normalizeCommentPage({ comments: [{ id: 1 }], total: 8 }).total === 8 &&
      normalizeCommentPage({ comments: [], total: "12" }).total === 12 &&
      normalizeCommentPage({ comments: [] }).total === null &&
      normalizeCommentPage({ comments: [], total: "x" }).total === null &&
      normalizeCommentPage({ comments: [], total: -1 }).total === 0,
    String(normalizeCommentPage({ comments: [] }).total)
  );

  /* 404 有两种（契约 §2 / §3）：网关兜底那句「接口不存在」= 端点还没部署，整页别再问；
     其余 404 = 这一枚模块没收录，只跳过这张卡。两者 status 一样，只能读正文分档 ——
     把这两种混成一档，一次「模块未收录」就会把整页点赞回填打死（V2/V3）。 */
  {
    const { fetchLikes, fetchMyLikes, setLike } = await import("../public/scripts/api.js");
    const realFetch = globalThis.fetch;
    const token = "a".repeat(64);
    const answer = async (body, status = 200) => {
      globalThis.fetch = async () =>
        new Response(typeof body === "string" ? body : JSON.stringify(body), {
          status,
          headers: { "content-type": "application/json" },
        });
      try {
        return {
          likes: await fetchLikes("com.example.mod", token),
          like: await setLike("com.example.mod", true, token),
        };
      } finally {
        globalThis.fetch = realFetch;
      }
    };
    const answerMyLikes = async (body, status = 200) => {
      globalThis.fetch = async () =>
        new Response(typeof body === "string" ? body : JSON.stringify(body), {
          status,
          headers: { "content-type": "application/json" },
        });
      try {
        return await fetchMyLikes(token);
      } finally {
        globalThis.fetch = realFetch;
      }
    };
    try {
      const off = await answer({ ok: false, error: "接口不存在" }, 404);
      const missing = await answer({ ok: false, error: "模块未收录", code: "module_not_found" }, 404);
      const live = await answer({ ok: true, liked: true, like_count: 7 });
      check(
        "404 + 网关兜底文案 ⇒ off（端点没部署，整页停止回填）",
        off.likes.code === "off" && off.like.code === "off",
        JSON.stringify([off.likes, off.like])
      );
      check(
        "404 + 模块未收录 ⇒ notfound（只跳过这一张卡）",
        missing.likes.code === "notfound" && missing.like.code === "notfound",
        JSON.stringify([missing.likes, missing.like])
      );
      check(
        "200 读出 liked / likeCount，两个入口同口径",
        live.likes.ok === true && live.likes.liked === true && live.likes.likeCount === 7 && live.like.likeCount === 7,
        JSON.stringify([live.likes, live.like])
      );
      const mine = await answerMyLikes({ ok: true, ids: ["mod.a", " mod.b ", "", "mod.a", 3] });
      const mine401 = await answerMyLikes({ ok: false, error: "unauthorized" }, 401);
      const mine404 = await answerMyLikes({ ok: false, error: "接口不存在" }, 404);
      check(
        "fetchMyLikes 归一化去重、401⇒auth、404⇒off（旧后端回落）",
        mine.ok === true &&
          JSON.stringify(mine.ids) === JSON.stringify(["mod.a", "mod.b"]) &&
          mine401.code === "auth" &&
          mine404.code === "off",
        JSON.stringify([mine, mine401, mine404])
      );
    } catch (e) {
      check("fetchLikes / fetchMyLikes / setLike 的 404 分档能跑起来", false, String((e && e.message) || e));
    }
  }

  /* 下列两条是源码门，不是行为门：评论区的昵称与正文百分百来自别人，写入方式只有 textContent
     这一条。把「渲染函数里没有 innerHTML」钉进测试，改的人就没法悄悄把它换成拼字符串 ——
     而 XSS 恰恰总是「悄悄换成拼字符串」那一下。 */
  const engageSrc = readFileSync(resolve(dirname(fileURLToPath(import.meta.url)), "../public/scripts/app.js"), "utf8");
  const sliceBetween = (from, to) => {
    const a = engageSrc.indexOf(from);
    const b = engageSrc.indexOf(to, a < 0 ? 0 : a + from.length);
    return a < 0 || b < 0 ? "" : engageSrc.slice(a, b);
  };
  const cmtSrc = sliceBetween("function commentItem(", "function commentAvatar(");
  check("评论条目渲染不拼 HTML（只用 textContent / 节点）", cmtSrc.length > 0 && !/innerHTML|outerHTML|insertAdjacentHTML/.test(cmtSrc));
  const avSrc = sliceBetween("function commentAvatar(", "function avatarFallback(");
  check("头像走 secureAvatarUrl，并带 no-referrer", /secureAvatarUrl\(/.test(avSrc) && /no-referrer/.test(avSrc));
  console.log("\n[8] 酷安 UID 与来源规则");
  const {
    isCoolapkUid,
    normalizeCoolapkUrl,
    normalizeRepoUrl,
    repoUrlFromUpdateJson,
    planResetUpdateRepo,
    planInheritRepoFromUpdate,
    clearRepoAutoMark,
    lookupCoolapkUser,
    USER_STATUS,
    fetchServiceLimits,
  } = await import("../public/scripts/api.js");
  check("99999999 是合法 UID", isCoolapkUid("99999999") === true);
  check("带空格也认", isCoolapkUid("  99999999 ") === true);
  check("拒绝带链接前缀", isCoolapkUid("https://www.coolapk.com/u/99999999") === false);
  check("拒绝非数字", isCoolapkUid("27a1460") === false);
  check("拒绝过短/过长", isCoolapkUid("123") === false && isCoolapkUid("1".repeat(13)) === false);

  check(
    "补协议：www.coolapk.com/feed/1 → https",
    normalizeCoolapkUrl("www.coolapk.com/feed/123456") === "https://www.coolapk.com/feed/123456",
    normalizeCoolapkUrl("www.coolapk.com/feed/123456")
  );
  check("m 子域接受", normalizeCoolapkUrl("https://m.coolapk.com/net/654321").length > 0);
  check("主域接受", normalizeCoolapkUrl("https://coolapk.com/u/1") === "https://coolapk.com/u/1");
  check("假域名拒绝", normalizeCoolapkUrl("https://coolapk.com.evil.tld/u/1") === "");
  check("路径里藏域名拒绝", normalizeCoolapkUrl("https://evil.tld/https://www.coolapk.com/u/1") === "");
  check("javascript 协议拒绝", normalizeCoolapkUrl("javascript:alert(1)//coolapk.com") === "");
  check("网盘链接不算来源", normalizeCoolapkUrl("https://pan.baidu.com/s/abc") === "");
  check("空输入返回空", normalizeCoolapkUrl("   ") === "");

  // 仓库地址是「机器人将来照着发版」的锚，所以比来源那格紧：https only、正好两段、不补协议。
  // 好的三个形状：标准、末尾斜杠、末尾 .git（后两个只是顺手吃掉，不算另一种地址）。
  check("仓库：标准地址原样", normalizeRepoUrl("https://github.com/a/b") === "https://github.com/a/b");
  check("仓库：末尾斜杠吃掉", normalizeRepoUrl("https://github.com/a/b/") === "https://github.com/a/b");
  check("仓库：.git 后缀吃掉", normalizeRepoUrl("https://github.com/a/b.git") === "https://github.com/a/b");
  check("仓库：保留 owner/repo 大小写", normalizeRepoUrl("https://github.com/Foo/Bar") === "https://github.com/Foo/Bar");
  check("仓库：http 拒绝", normalizeRepoUrl("http://github.com/a/b") === "");
  check("仓库：半截地址不补协议", normalizeRepoUrl("github.com/a/b") === "");
  check("仓库：只有 owner 一段拒绝", normalizeRepoUrl("https://github.com/a") === "");
  check("仓库：三段路径拒绝", normalizeRepoUrl("https://github.com/a/b/tree/main") === "");
  check(
    "仓库：query / hash 拒绝",
    normalizeRepoUrl("https://github.com/a/b?tab=readme") === "" && normalizeRepoUrl("https://github.com/a/b#readme") === ""
  );
  check(
    "仓库：userinfo / 非标端口拒绝",
    normalizeRepoUrl("https://user:pass@github.com/a/b") === "" &&
      normalizeRepoUrl("https://github.com:8080/a/b") === ""
  );
  check("仓库：显式默认端口 443 放行", normalizeRepoUrl("https://github.com:443/a/b") === "https://github.com/a/b");
  check("仓库：假域名拒绝", normalizeRepoUrl("https://github.com.evil.tld/a/b") === "");
  check("仓库：www 子域不认（主机必须正好 github.com）", normalizeRepoUrl("https://www.github.com/a/b") === "");
  check("仓库：空输入返回空", normalizeRepoUrl("   ") === "");

  // 更新地址（module.prop 的 updateJson / 模块页的「更新地址」）推断源码仓库：
  // 只认能明确看出 owner/repo 的 GitHub 系地址，其余一律空串（不猜、不发请求）。
  const pifRepo = "https://github.com/osm0sis/PlayIntegrityFork";
  check("更新地址：raw.githubusercontent.com 推出仓库", repoUrlFromUpdateJson("https://raw.githubusercontent.com/osm0sis/PlayIntegrityFork/main/update.json") === pifRepo);
  check("更新地址：raw 带 refs/heads 分支路径也认", repoUrlFromUpdateJson("https://raw.githubusercontent.com/osm0sis/PlayIntegrityFork/refs/heads/main/update.json") === pifRepo);
  check("更新地址：github.com 的 releases 下载地址推出仓库", repoUrlFromUpdateJson("https://github.com/osm0sis/PlayIntegrityFork/releases/latest/download/update.json") === pifRepo);
  check("更新地址：github.com 的 raw 路径推出仓库", repoUrlFromUpdateJson("https://github.com/osm0sis/PlayIntegrityFork/raw/main/update.json") === pifRepo);
  check("更新地址：api.github.com/repos 推出仓库", repoUrlFromUpdateJson("https://api.github.com/repos/osm0sis/PlayIntegrityFork/releases/latest") === pifRepo);
  check("更新地址：jsDelivr gh 路径推出仓库", repoUrlFromUpdateJson("https://cdn.jsdelivr.net/gh/osm0sis/PlayIntegrityFork@main/update.json") === pifRepo);
  check("更新地址：fastly.jsDelivr 同样认", repoUrlFromUpdateJson("https://fastly.jsdelivr.net/gh/osm0sis/PlayIntegrityFork@main/update.json") === pifRepo);
  check("更新地址：jsd.onmicrosoft.cn 镜像认", repoUrlFromUpdateJson("https://jsd.onmicrosoft.cn/gh/osm0sis/PlayIntegrityFork@main/update.json") === pifRepo);
  check("更新地址：raw.github.com 老域名认", repoUrlFromUpdateJson("https://raw.github.com/osm0sis/PlayIntegrityFork/main/update.json") === pifRepo);
  check("更新地址：raw.gitmirror.com 镜像认", repoUrlFromUpdateJson("https://raw.gitmirror.com/osm0sis/PlayIntegrityFork/main/update.json") === pifRepo);
  check("更新地址：raw.githack.com 镜像认", repoUrlFromUpdateJson("https://raw.githack.com/osm0sis/PlayIntegrityFork/main/update.json") === pifRepo);
  check("更新地址：rawcdn.githack.com 镜像认", repoUrlFromUpdateJson("https://rawcdn.githack.com/osm0sis/PlayIntegrityFork/main/update.json") === pifRepo);
  check("更新地址：raw.kkgithub.com 镜像认", repoUrlFromUpdateJson("https://raw.kkgithub.com/osm0sis/PlayIntegrityFork/main/update.json") === pifRepo);
  check("更新地址：cdn.statically.io/gh 镜像认", repoUrlFromUpdateJson("https://cdn.statically.io/gh/osm0sis/PlayIntegrityFork/main/update.json") === pifRepo);
  check("更新地址：gitcdn.link/repo 镜像认", repoUrlFromUpdateJson("https://gitcdn.link/repo/osm0sis/PlayIntegrityFork/main/update.json") === pifRepo);
  check("更新地址：ghproxy 整段内嵌原地址认", repoUrlFromUpdateJson("https://ghproxy.net/https://raw.githubusercontent.com/osm0sis/PlayIntegrityFork/main/update.json") === pifRepo);
  check("更新地址：查询参数里的 URL 编码地址认", repoUrlFromUpdateJson("https://mirror.example/?url=https%3A%2F%2Fraw.githubusercontent.com%2Fosm0sis%2FPlayIntegrityFork%2Fmain%2Fupdate.json") === pifRepo);
  check("更新地址：镜像省略协议的路径认", repoUrlFromUpdateJson("https://gh-proxy.com/raw.githubusercontent.com/osm0sis/PlayIntegrityFork/main/update.json") === pifRepo);
  check("更新地址：镜像路径里 github.com 地址认", repoUrlFromUpdateJson("https://gh-proxy.com/github.com/osm0sis/PlayIntegrityFork/releases/latest/download/update.json") === pifRepo);
  check("更新地址：截图形式 hma-uidfake releases 认", repoUrlFromUpdateJson("https://github.com/KodateMitsuru/hma-uidfake/releases/latest/download/update.json") === "https://github.com/KodateMitsuru/hma-uidfake");
  check("更新地址：github.com blob 带 query 认", repoUrlFromUpdateJson("https://github.com/osm0sis/PlayIntegrityFork/blob/main/update.json?raw=true") === pifRepo);
  check("更新地址：保留 owner/repo 大小写", repoUrlFromUpdateJson("https://raw.githubusercontent.com/Foo/Bar/main/x.json") === "https://github.com/Foo/Bar");
  // 仓库子路径白名单：tree / commits / actions / refs 都对应仓库本身
  check("更新地址：tree 子路径认", repoUrlFromUpdateJson("https://github.com/osm0sis/PlayIntegrityFork/tree/main/update.json") === pifRepo);
  check("更新地址：commits 子路径认", repoUrlFromUpdateJson("https://github.com/osm0sis/PlayIntegrityFork/commits/main") === pifRepo);
  check("更新地址：actions 子路径认", repoUrlFromUpdateJson("https://github.com/osm0sis/PlayIntegrityFork/actions/runs") === pifRepo);
  check("更新地址：refs 子路径认", repoUrlFromUpdateJson("https://github.com/osm0sis/PlayIntegrityFork/refs/heads/main") === pifRepo);
  check("更新地址：api.github.com/contents 认", repoUrlFromUpdateJson("https://api.github.com/repos/osm0sis/PlayIntegrityFork/contents/update.json") === pifRepo);
  check("更新地址：statically @ref 形式认", repoUrlFromUpdateJson("https://cdn.statically.io/gh/osm0sis/PlayIntegrityFork@main/update.json") === pifRepo);
  check("更新地址：raw 路径仓库名带 .git 后缀认", repoUrlFromUpdateJson("https://raw.githubusercontent.com/osm0sis/PlayIntegrityFork.git/main/update.json") === pifRepo);
  check("更新地址：releases 地址仓库名带 .git 后缀认", repoUrlFromUpdateJson("https://github.com/osm0sis/PlayIntegrityFork.git/releases/latest/download/update.json") === pifRepo);
  check("更新地址：github.kkgithub.com 镜像认", repoUrlFromUpdateJson("https://github.kkgithub.com/osm0sis/PlayIntegrityFork/releases/latest/download/update.json") === pifRepo);
  // 直接镜像：主站裸域与其余冷门直连镜像，路径形状与 github.com 一致
  check("更新地址：裸 kkgithub.com 认", repoUrlFromUpdateJson("https://kkgithub.com/osm0sis/PlayIntegrityFork/releases/latest/download/update.json") === pifRepo);
  check("更新地址：hub.fastgit.xyz 认", repoUrlFromUpdateJson("https://hub.fastgit.xyz/osm0sis/PlayIntegrityFork/releases/latest/download/update.json") === pifRepo);
  check("更新地址：github.com.cnpmjs.org 认", repoUrlFromUpdateJson("https://github.com.cnpmjs.org/osm0sis/PlayIntegrityFork/releases/latest/download/update.json") === pifRepo);
  check("更新地址：bgithub.xyz 认", repoUrlFromUpdateJson("https://bgithub.xyz/osm0sis/PlayIntegrityFork/releases/latest/download/update.json") === pifRepo);
  // jsDelivr 其余子域白名单：*.jsdelivr.net 都认
  check("更新地址：gcore.jsdelivr.net 子域认", repoUrlFromUpdateJson("https://gcore.jsdelivr.net/gh/osm0sis/PlayIntegrityFork@main/update.json") === pifRepo);
  check("更新地址：testing.jsdelivr.net 子域认", repoUrlFromUpdateJson("https://testing.jsdelivr.net/gh/osm0sis/PlayIntegrityFork@main/update.json") === pifRepo);
  // 双层镜像内嵌：外层 → 内层 → GitHub 原地址，递归深度内仍能认出
  check("更新地址：双层镜像内嵌认", repoUrlFromUpdateJson("https://ghproxy.net/https://gh-proxy.com/https://raw.githubusercontent.com/osm0sis/PlayIntegrityFork/main/update.json") === pifRepo);
  // 前缀代理（gh.llkk.cc）自身路径不带 owner/repo，靠内嵌的 GitHub 原地址认出
  check("更新地址：gh.llkk.cc 前缀代理内嵌认", repoUrlFromUpdateJson("https://gh.llkk.cc/https://github.com/osm0sis/PlayIntegrityFork/releases/latest/download/update.json") === pifRepo);
  check("更新地址：非 GitHub 域名不推（furkank.net）", repoUrlFromUpdateJson("https://furkank.net/hma_oss_update_checker.json") === "");
  check("更新地址：lsposed.zip 不推", repoUrlFromUpdateJson("https://lsposed.zip/update.json") === "");
  check("更新地址：Gitee 不算 GitHub 仓库", repoUrlFromUpdateJson("https://gitee.com/a/b/raw/master/update.json") === "");
  check("更新地址：http 拒绝", repoUrlFromUpdateJson("http://raw.githubusercontent.com/a/b/main/update.json") === "");
  check("更新地址：假域名拒绝", repoUrlFromUpdateJson("https://raw.githubusercontent.com.evil.tld/a/b/main/x.json") === "");
  check("更新地址：github.com 站点路径不误当仓库", repoUrlFromUpdateJson("https://github.com/settings/billing") === "");
  check("更新地址：raw 缺 ref/file 段拒绝", repoUrlFromUpdateJson("https://raw.githubusercontent.com/a/b/") === "");
  // userinfo / 非标端口与 normalize 同一口径：推断分支同样拒绝
  check("更新地址：github.com 带 userinfo 拒绝", repoUrlFromUpdateJson("https://USER:PASS@github.com/osm0sis/PlayIntegrityFork/releases/latest/download/update.json") === "");
  check("更新地址：raw 带 userinfo 拒绝", repoUrlFromUpdateJson("https://user@raw.githubusercontent.com/a/b/main/x.json") === "");
  check("更新地址：raw 带非标端口拒绝", repoUrlFromUpdateJson("https://raw.githubusercontent.com:8080/a/b/main/x.json") === "");
  check("更新地址：github.com 带非标端口拒绝", repoUrlFromUpdateJson("https://github.com:8443/a/b/releases/latest/download/update.json") === "");
  check("更新地址：raw 显式默认端口 443 放行", repoUrlFromUpdateJson("https://raw.githubusercontent.com:443/osm0sis/PlayIntegrityFork/main/update.json") === pifRepo);
  // 新镜像的冒名假域名：精确主机名匹配，endsWith 式宽松匹配会被放过
  check("更新地址：kkgithub 冒名域名拒绝", repoUrlFromUpdateJson("https://kkgithub.com.evil.tld/a/b/main/x.json") === "");
  check("更新地址：bgithub 冒名域名拒绝", repoUrlFromUpdateJson("https://bgithub.xyz.evil.tld/a/b/main/x.json") === "");
  check("更新地址：fastgit 冒名域名拒绝", repoUrlFromUpdateJson("https://hub.fastgit.xyz.evil.tld/a/b/main/x.json") === "");
  // 前缀代理自身路径不带 owner/repo：直接拼两段路径推不出仓库
  check("更新地址：gh.llkk.cc 直连路径拒绝", repoUrlFromUpdateJson("https://gh.llkk.cc/owner/repo") === "");
  check("更新地址：空输入返回空", repoUrlFromUpdateJson("   ") === "");

  // 换包撤销 / 按更新地址预填的状态判据：纯函数，直接喂入参断言各分支（不碰 DOM）。
  const R = "https://github.com/a/b";
  const R2 = "https://github.com/c/d";
  check("撤销判据：没有自动值 → none", planResetUpdateRepo({ prior: "", autoRepoUrl: false, valuesRepoUrl: "", next: R, indexRepo: "" }) === "none");
  check("撤销判据：格内值已偏离自动值 → clear-mark", planResetUpdateRepo({ prior: R, autoRepoUrl: true, valuesRepoUrl: R2, next: R, indexRepo: "" }) === "clear-mark");
  check("撤销判据：不是自动标记 → clear-mark", planResetUpdateRepo({ prior: R, autoRepoUrl: false, valuesRepoUrl: R, next: R, indexRepo: "" }) === "clear-mark");
  check("撤销判据：新推断值仍是旧值且索引没绑仓库 → keep", planResetUpdateRepo({ prior: R, autoRepoUrl: true, valuesRepoUrl: R, next: R, indexRepo: "" }) === "keep");
  check("撤销判据：索引登记同一仓库 → keep", planResetUpdateRepo({ prior: R, autoRepoUrl: true, valuesRepoUrl: R, next: R, indexRepo: R }) === "keep");
  check("撤销判据：索引登记了别的仓库 → reset", planResetUpdateRepo({ prior: R, autoRepoUrl: true, valuesRepoUrl: R, next: R, indexRepo: R2 }) === "reset");
  check("撤销判据：新推断值变了 → reset", planResetUpdateRepo({ prior: R, autoRepoUrl: true, valuesRepoUrl: R, next: R2, indexRepo: "" }) === "reset");
  check("撤销判据：新包推不出仓库 → reset", planResetUpdateRepo({ prior: R, autoRepoUrl: true, valuesRepoUrl: R, next: "", indexRepo: "" }) === "reset");
  check("预填判据：索引已绑仓库 → keep", planInheritRepoFromUpdate({ hasIndexRepo: true, derived: R, prior: "", valuesRepoUrl: "" }) === "keep");
  check("预填判据：推不出仓库 → keep", planInheritRepoFromUpdate({ hasIndexRepo: false, derived: "", prior: "", valuesRepoUrl: "" }) === "keep");
  check("预填判据：用户已手填且不是自动值 → keep", planInheritRepoFromUpdate({ hasIndexRepo: false, derived: R, prior: "", valuesRepoUrl: R2 }) === "keep");
  check("预填判据：空格子 → fill", planInheritRepoFromUpdate({ hasIndexRepo: false, derived: R, prior: "", valuesRepoUrl: "" }) === "fill");
  check("预填判据：仍是旧自动值 → fill（跟着新推断值走）", planInheritRepoFromUpdate({ hasIndexRepo: false, derived: R, prior: R, valuesRepoUrl: R }) === "fill");
  check("预填判据：已等于新推断值 → fill", planInheritRepoFromUpdate({ hasIndexRepo: false, derived: R, prior: R, valuesRepoUrl: R }) === "fill");
  // 清自动标记：只删仓库格的标记，不动其他格的 auto 与格内值
  const markCard = { auto: { repoUrl: true, source: true }, repoFromUpdate: R, values: { repoUrl: R } };
  clearRepoAutoMark(markCard);
  check(
    "清自动标记：repoFromUpdate 清空、auto.repoUrl 删除、其余 auto 保留",
    markCard.repoFromUpdate === "" && !("repoUrl" in markCard.auto) && markCard.auto.source === true && markCard.values.repoUrl === R
  );

  // 「后端未接线时走 off」这条**测不出行为**了：IS_UID_VERIFY_ON 是 config.js 加载时算好的
  // 派生值，而 API_BASE 现在填的是真地址 —— 测试进程里改 CONFIG 不会让它重算，硬调一次就是
  // 真发一个网络请求（本仓库的测试规矩是不联网）。所以钉三件真能钉的：
  // 派生规则、早退语句还在、以及形状不对时确实不发请求。
  const { IS_UID_VERIFY_ON } = await import("../public/scripts/config.js");
  check(
    "核实开关的派生规则：API_BASE 与核实路径都非空才算开着",
    IS_UID_VERIFY_ON === (CONFIG.API_BASE.trim() !== "" && CONFIG.COOLAPK_USER_PATH.trim() !== "")
  );
  const apiSrc = readFileSync(resolve(dirname(fileURLToPath(import.meta.url)), "../public/scripts/api.js"), "utf8");
  check(
    "未接线时核实走 off 而不是报错卡死（早退语句钉住）",
    /if \(!IS_UID_VERIFY_ON\) return \{ status: "off" \};/.test(apiSrc)
  );
  const realFetch = globalThis.fetch;
  globalThis.fetch = () => {
    throw new Error("这条测试不该发出任何请求");
  };
  let invalid;
  try {
    invalid = await lookupCoolapkUser("123"); // 位数不够，不是合法 UID
  } finally {
    globalThis.fetch = realFetch;
  }
  check("UID 形状不对时直接判 invalid，一个请求都不发", invalid.status === "invalid", JSON.stringify(invalid));

  // P3-56：核实结果的诚实口径 —— 只有 404 / 服务端原样回显 self_reported 时才是 self_reported；
  // 其它非 2xx（5xx / 429 / 403）是「这次没核实成」→ unavailable；任何情况下 self_reported 都不升格成 verified。
  {
    const callUid = async (responder) => {
      const saved = globalThis.fetch;
      globalThis.fetch = responder;
      try {
        return await lookupCoolapkUser("12345678");
      } finally {
        globalThis.fetch = saved;
      }
    };
    const jsonRes = (status, obj) =>
      new Response(JSON.stringify(obj), { status, headers: { "content-type": "application/json" } });
    const notFound = await callUid(async () => new Response("not found", { status: 404 }));
    const down = await callUid(async () => new Response("boom", { status: 500 }));
    const limited = await callUid(async () => new Response("slow", { status: 429 }));
    const echo = await callUid(async () =>
      jsonRes(200, { status: "self_reported", uid: "12345678", nickname: "n", avatar: "https://x/y.png" })
    );
    const verified = await callUid(async () => jsonRes(200, { status: "verified", uid: "12345678", nickname: "n" }));
    check(
      "UID 核实：404 / 服务端原样回显才是 self_reported，5xx/429 归 unavailable，self_reported 不升格成 verified（P3-56）",
      notFound.status === "self_reported" &&
        down.status === "unavailable" &&
        limited.status === "unavailable" &&
        echo.status === "self_reported" &&
        echo.nickname === undefined &&
        verified.status === "verified",
      JSON.stringify({ notFound, down, limited, echo, verified })
    );
  }

  console.log("\n[9] 处置公示（下架 / 拉黑）");
  const {
    normalizeDispositions,
    dispositionsUrl,
    byLink,
    bySeal,
    evidenceUrlFor,
    fetchEvidence,
    LEDGER_EVIDENCE_FILE_RE,
    LEDGER_SCHEMA,
    KNOWN_LEDGER_SCHEMAS,
    KIND_LABELS,
    REASON_LABELS,
    SELECTOR_KEYS,
  } = await import("../public/scripts/api.js");

  const ledger = normalizeDispositions({
    schema: LEDGER_SCHEMA,
    lastUpdate: 1791687753247,
    dispositions: [
      {
        kind: "revoke",
        reason: "test-probe",
        by: "gh:yufeng-liang@issuecomment-6104846280",
        at: "2026-10-11T03:02:31.612Z",
        note: "流水线验证留下的探针包",
        id: "e2e_probe_loop2",
      },
      {
        kind: "deny",
        reason: "malware",
        by: "gh:mod@example.com",
        at: "2026-10-12T00:00:00+08:00",
        coolapkUid: "99999999",
        id: "bad.module",
        versionCode: 3,
      },
    ],
  });
  check("公示条数读出", ledger.items.length === 2);
  check("schema 认得", ledger.schemaKnown === true);
  check("带时区偏移的 at 解析成同一个时刻", Number.isFinite(ledger.items[1].atMs) && ledger.items[1].atMs === Date.parse("2026-10-11T16:00:00Z"), String(ledger.items[1].atMs));
  check("选择器按固定顺序取出，id+versionCode 是一条而不是两条", ledger.items[1].selectors.map(([k]) => k).join(",") === "id,versionCode,coolapkUid", JSON.stringify(ledger.items[1].selectors));
  check("缺 note 不炸", ledger.items[1].note === "");

  // v2 的两个可选字段：读的一侧原样带过去，缺字段的历史条目仍然是完整的一条。
  const v2 = normalizeDispositions({
    schema: LEDGER_SCHEMA,
    lastUpdate: 1791687753247,
    dispositions: [
      {
        kind: "revoke", reason: "malware", by: "gh:b@1", at: "2026-10-17T00:00:00Z", id: "mod_x",
        subject: { coolapkUid: "99999999", username: "被处置的人" },
        evidence: [{ file: `evidence/${"f".repeat(64)}.json`, pr: 53 }],
      },
      { kind: "deny", reason: "policy", by: "gh:b@2", at: "2026-10-18T00:00:00Z", coolapkUid: "88888888" },
    ],
  });
  check("v2 认得，subject / evidence 原样带出来", v2.schemaKnown === true
    && v2.items[0].subject?.coolapkUid === "99999999" && v2.items[0].evidence.length === 1);
  check("v1 形状（没有这两个键）不被补出空壳，页面按缺字段降级渲染", v2.items[1].subject === null
    && Array.isArray(v2.items[1].evidence) && v2.items[1].evidence.length === 0);

  // 读取层的失效方向和 CI 那份相反，这条必须钉住：这里丢掉一条公示 == 公示漏一项处置。
  const weird = normalizeDispositions({
    schema: "sukisu-dispositions-v99",
    dispositions: [
      { kind: "quarantine", reason: "brand-new-case", at: "不是时间", id: "x" },
      { kind: "revoke", reason: "malware", by: "b", at: "2026-10-11T00:00:00Z", id: "y" },
      "不是对象",
    ],
  });
  check("未知 schema 标出来而不是当空公示", weird.schemaKnown === false);
  check("未知 kind / reason / 坏时间 / 非对象条目一条都不丢", weird.items.length === 3 && weird.items[0].atMs === null && (weird.items[2]?.selectors.length ?? -1) === 0, `${weird.items.length} 条`);
  let ledErr = null;
  try {
    normalizeDispositions({ schema: LEDGER_SCHEMA });
  } catch (e) {
    ledErr = e;
  }
  check("没有 dispositions 数组时报错而不是显示空公示", ledErr instanceof BackendError, String(ledErr && ledErr.name));

  // 公示页的数据源只有一个定义处：INDEX_URL。显式 DISPOSITIONS_URL 才覆盖它。
  // 存回去而不是清成空：config.js 现在填的是真地址，测试把它抹了会让后面的检查
  // 跑在一个「谁都没配置」的假现场上。
  const savedIndex = CONFIG.INDEX_URL;
  const savedDisp = CONFIG.DISPOSITIONS_URL;
  try {
    CONFIG.DISPOSITIONS_URL = "";
    CONFIG.INDEX_URL = "";
    check("两个地址都没填时不猜地址", dispositionsUrl() === "");
    CONFIG.INDEX_URL = "https://cdn.jsdelivr.net/gh/o/r@main/json/modules.json";
    check("按 INDEX_URL 同目录推导公示地址", dispositionsUrl() === "https://cdn.jsdelivr.net/gh/o/r@main/json/dispositions.json", dispositionsUrl());
    CONFIG.INDEX_URL = "https://raw.githubusercontent.com/o/r/main/json/modules.json?v=3";
    check("索引地址上的 query 保留（有些 CDN 靠它鉴权）", dispositionsUrl().endsWith("/json/dispositions.json?v=3"), dispositionsUrl());
    CONFIG.DISPOSITIONS_URL = "https://mirror.example.com/d.json";
    check("显式配置优先于推导", dispositionsUrl() === "https://mirror.example.com/d.json");
  } finally {
    CONFIG.INDEX_URL = savedIndex;
    CONFIG.DISPOSITIONS_URL = savedDisp;
  }

  // 指针只在形状确实是 GitHub 评论永久链接时才点得开；猜出来的链接等于公示页替一条
  // 它并不知道去向的证据背书。
  const PROOF = "https://github.com/o/r/issues/33#issuecomment-123456";
  check("永久链接形状的证据给链接", byLink(PROOF) === PROOF);
  check("旧形状 / 缺评论锚点 / 明文 / 假域名 / 只换 host 的钓鱼地址都不给链接",
    [
      "gh:me@issuecomment-123456",
      "https://github.com/o/r/issues/33",
      "http://github.com/o/r/issues/33#issuecomment-1",
      "https://github.com.evil.tld/o/r/issues/33#issuecomment-1",
      "https://evil.example.com/o/r/issues/33#issuecomment-1",
      "https://github.com/o/r/pull/33#issuecomment-1",
      "",
      undefined,
    ].every((v) => byLink(v) === ""),
    [
      "https://github.com/o/r/pull/33#issuecomment-1",
      "https://github.com.evil.tld/o/r/issues/33#issuecomment-1",
    ].map((v) => `${v}->${byLink(v)}`).join(" ")
  );
  // 机器章那一格：**不给链接**。`ci:audit@<sha>` 里不带 owner/repo，硬拼一个 commit 地址
  // 就是公示页在替一个它并不知道的仓库发跳转 —— 认得出 sha 是给人复验用的，不是用来点的。
  check("机器章认得出 sha，而 byLink 一律不给它编链接",
    bySeal("ci:audit@" + "ab".repeat(20)) === "ab".repeat(20) &&
      byLink("ci:audit@" + "ab".repeat(20)) === "" &&
      [
        "ci:audit@" + "ab".repeat(19),       // 39 位
        "ci:audit@" + "ab".repeat(21),       // 41 位
        "ci:audit@" + "AB".repeat(20),       // 大写
        "ci:audit@pending",                  // 待盖值不是章
        "CI:AUDIT@" + "ab".repeat(20),
        "",
        undefined,
      ].every((v) => bySeal(v) === ""),
    ["ci:audit@" + "ab".repeat(19), "ci:audit@pending"].map((v) => `${v}->${bySeal(v) || "(空)"}`).join(" ")
  );

  // 前端不判公示（判据在仓库那份），所以这里只钉两件事：视图接上了，
  // 以及浏览页搜不到时会去问公示 —— 那条「不是没被投过，是被下架了」是本页的意义。
  const appSrc = readFileSync(resolve(dirname(fileURLToPath(import.meta.url)), "../public/scripts/app.js"), "utf8");
  check(
    "举报与处置并成了同一个视图，两半由 URL 里的 tab 决定",
    /moderation: \{ el: "#view-moderation"/.test(appSrc) &&
      /const MOD_TABS = \["ledger", "report"\]/.test(appSrc) &&
      !/incidents: \{ el:/.test(appSrc) &&
      !/report: \{ el:/.test(appSrc)
  );
  check(
    "旧地址只做一次性入口：进来自动收敛成规范写法，且不往后退链里多塞一条",
    /const LEGACY_VIEWS = \{\s*\n\s*incidents: \{ tab: "ledger" \},\s*\n\s*report: \{ tab: "report" \},/.test(
      appSrc
    ) &&
      /history\.replaceState\(null, "", canonicalHash\(name, params\)\)/.test(appSrc) &&
      !/history\.pushState/.test(appSrc),
    "别名用 pushState 收敛的话，后退一次就退回别名，再自动收敛 —— 用户在两个地址间死循环"
  );
  // 索引与公示两处读取都必须绕本地缓存：jsDelivr 对 @分支 回 max-age=604800（七天），
  // 源站清完缓存之后浏览器里那份旧的还能留七天 —— 而「这个模块被下架了」最不能用旧数据答。
  check(
    "索引与公示读取：跨域仍带 cache: no-cache（不吃那七天的本地缓存），同源静态快照按 _headers 的 Cache-Control 走；静态快照失败时才退回同源 Worker 镜像",
    /const FRESH = \{ method: "GET", cache: "no-cache" \};/.test(apiSrc) &&
      /const CACHEABLE = \{ method: "GET" \};/.test(apiSrc) &&
      /function readCacheOpts\(target\) \{/.test(apiSrc) &&
      /new URL\(target, location\.href\)\.origin === location\.origin/.test(apiSrc) &&
      /const targets = \[CONFIG\.INDEX_URL\.trim\(\)\];/.test(apiSrc) &&
      /targets\.push\(url\("\/index\.json"\)\)/.test(apiSrc) &&
      /const targets = \[target\];/.test(apiSrc) &&
      /targets\.push\(url\("\/dispositions\.json"\)\)/.test(apiSrc) &&
      (apiSrc.match(/fetchWithTimeout\([a-zA-Z]+, readCacheOpts\([a-zA-Z]+\)/g) || []).length >= 2
  );
  check("浏览页搜不到时会去查公示，命中就说明是被处置了", /ledgerHitFor\(q\)/.test(appSrc) && /该模块并非未被上传，而是已被下架或拒收/.test(appSrc));

  check(
    "举报那一行错误有三个来源（本地形状 / 口令来源不齐 / 服务端原文），且 hidden 由内容决定",
    /const shown = local \|\| report\.error;[\s\S]{0,80}err\.hidden = !shown;/.test(appSrc) &&
      !/err\.hidden = true;/.test(appSrc) &&
      /!target\.ok && \$\("#rp-id"\)\.value\.trim\(\)/.test(appSrc),
    "浏览器里真撞过一次：无条件 hidden = true 让「索引给不出那一枚」那句真话永远不出现"
  );
  check(
    "服务端那一句失败活到下一次提交（写进 report.error，由重画统一显示），不许在重画路径之外另擦一次",
    /report\.busy = true;\s*\n\s*report\.error = "";\s*\n\s*\$\("#rp-submit"\)\.disabled = true;/.test(appSrc) &&
      /catch \(err\) \{\s*\n\s*report\.result = null;[\s\S]{0,120}report\.error =/.test(appSrc) &&
      (appSrc.match(/\$\("#rp-error"\)/g) || []).length === 1,
    "在 catch 里直接写那个节点、又在 finally 重画里清一遍，等于刚显示就擦掉"
  );

  /* ------------------------------------------------ 与后端的字段名/契约对齐     这一节防的是「两边各自改了常量，直到线上报错才发现」。曾经前端发 turnstile、
     后端读 cf-turnstile-response；前端写 8MB、后端实际 2MB。两个都是静默失效。 */

  check(
    "人机校验字段名在后端认的范围内",
    CONFIG.TURNSTILE_FIELD === "turnstile" || CONFIG.TURNSTILE_FIELD === "cf-turnstile-response",
    CONFIG.TURNSTILE_FIELD
  );
  check("酷安 UID 字段名与后端约定一致", CONFIG.COOLAPK_UID_FIELD === "coolapkUid", CONFIG.COOLAPK_UID_FIELD);
  check("前端不再自己写死上限：改由 fetchServiceLimits 读取静态 data/limits.json", typeof fetchServiceLimits === "function");
  check(
    "核实状态里有诚实的 self_reported（不拿「暂时无法核实」糊弄「这条能力没接」）",
    Boolean(USER_STATUS.self_reported) && USER_STATUS.self_reported.tone !== "ok"
  );

  /* ------------------------------------------------------- 投稿者昵称的来源
     昵称不是投稿人自己敲的，而是后端按酷安 UID 反查回来的结果 —— 这条改了就不是文案问题：
     它决定「UID 是 A、署名写 B」这种组合能不能进索引。所以显隐、锁定、退路三样都要钉住。 */
  const formHtml = readFileSync(
    resolve(dirname(fileURLToPath(import.meta.url)), "../public/index.html"),
    "utf8"
  );
  check(
    "昵称整行默认不出现，出现时叫「上传者酷安昵称」且不挂必填星号",
    /id="nick-field" hidden/.test(formHtml) &&
      /<label for="f-uploader">上传者酷安昵称<\/label>/.test(formHtml) &&
      !/for="f-uploader">上传者酷安昵称<span class="req">/.test(formHtml)
  );
  // 界面上只有「上传者」这一个称呼（术语表定的那一个），混用会让人以为是两个人
  check(
    "UID 那栏点名是「上传者酷安 UID」，且全站不再出现第二种称呼",
    /<label for="f-uid">上传者酷安 UID<span class="req">\*<\/span><\/label>/.test(formHtml) &&
      !formHtml.includes("投稿人") &&
      !appSrc.includes("投稿人") &&
      !formHtml.includes("上传人") &&
      !appSrc.includes("上传人")
  );
  // placeholder 是全站都会渲染出来的字符串，往里塞一个真实 UID 等于把它贴公开。
  check(
    "输入框 placeholder 里不许出现纯数字示例（UID 那栏写的是规则不是号码）",
    !/placeholder="\d{4,}"/.test(formHtml) && /id="f-uid"[^>]*placeholder="4-12 位数字"/.test(formHtml)
  );

  /* ------------------------------------------------------- 03 举报那一半
     这条路是站内第二个要「实名」的入口（第一个是上传）：它也会烧掉签名里那一串口令，但只在
     受理之后烧。它同时是第一个拿服务端自报门槛（一次几条引用、单条几字节起）驱动界面判据的屏，
     所以这一组钉子盯三件会静默坏掉的事：抄第二本账、派生值与来源脱钩、两种相反的失败糊成一句。 */
  const modHtml = (formHtml.match(/<section class="view" id="view-moderation"[\s\S]*?<\/section>/) || [""])[0];
  const rpPanel = (modHtml.match(/<div id="panel-report"[\s\S]*?<\/div>\s*\n\s*<div id="panel-ledger"/) || [""])[0];
  check(
    "举报那半的三处在位：nav 有一条合并后的入口、VIEWS 指对容器、面板自己有 aria-labelledby",
    /<a href="#\/moderation\?tab=ledger">举报与处置<\/a>/.test(formHtml) &&
      /moderation: \{ el: "#view-moderation"/.test(appSrc) &&
      /id="view-moderation" aria-labelledby="h-moderation"/.test(modHtml) &&
      /<h1 id="h-moderation">/.test(modHtml) &&
      /<div id="panel-report" role="tabpanel" aria-labelledby="tab-report"/.test(modHtml) &&
      /<div id="panel-ledger" role="tabpanel" aria-labelledby="tab-ledger"/.test(modHtml) &&
      (formHtml.match(/<i>0\d<\/i>/g) || []).length === 0,
    "nav/VIEWS/section 任一处缺就是这一屏进不去，或导航里又冒出 01 这类编号"
  );
  check(
    "切换器是真 tablist：两枚 role=tab、各带 aria-controls，选中态与键盘都靠 JS 收尾",
    /role="tablist"/.test(modHtml) &&
      (modHtml.match(/role="tab"/g) || []).length === 2 &&
      /aria-controls="panel-report"/.test(modHtml) &&
      /aria-controls="panel-ledger"/.test(modHtml) &&
      /btn\.tabIndex = isNow \? 0 : -1;/.test(appSrc) &&
      /if \(isNow && keepFocus\) btn\.focus\(\);/.test(appSrc),
    "「焦点在哪半就切哪半」靠的是焦点自己跟着走，只写 aria-selected 的话键盘一动焦点就丢了"
  );
  check(
    "切 tab 写一条历史（后退能回另一半），但同一个 tab 不重复写",
    /if \(location\.hash === next\) return;/.test(appSrc) && /location\.hash = next\.slice\(1\);/.test(appSrc)
  );
  /* 切 tab 要剪掉另一半看不懂的参数：留着 `?tab=ledger&id=…` 会读成「公示按这条记录过滤」，
     公示根本不认 id。剪掉不影响用户填过的东西（值在 DOM 里）。 */
  check(
    "切 tab 只保留这一半认识的参数（举报认 id/vc，公示认 q）",
    /const keep = tab === "report" \? \["id", "vc"\] : \["q"\];/.test(appSrc) &&
      /if \(k !== "tab" && !keep\.includes\(k\)\) params\.delete\(k\);/.test(appSrc),
    "不剪参数的话地址栏会写出一个公示读不懂的过滤条件，等于替它许了个愿"
  );
  /* 两条跨半的入口：02 页「举报这一枚」带 id+vc，公示每条（按 id 命中时）带 id 走默认那一版。 */
  check(
    "跨半的两个入口都在：02 页带 id+vc，公示每条按 id 命中时带 id 指向举报那一半",
    /rep\.href = `#\/moderation\?tab=report&id=\$\{encodeURIComponent\(m\.id\)\}&vc=\$\{encodeURIComponent\(latest\.versionCode\)\}`;/.test(
      appSrc
    ) &&
      /const hitId = \(item\.selectors \|\| \[\]\)\.find\(\(\[k\]\) => k === "id"\);/.test(appSrc) &&
      /rep\.href = `#\/moderation\?tab=report&id=\$\{encodeURIComponent\(hitId\[1\]\)\}`;/.test(appSrc),
    "举报的签名绑的就是「哪一枚的哪个 versionCode」——入口少带一格，用户就得手打，手打就会绑错"
  );
  /* 受理后留在举报这一半（自动跳过去会让人以为「怎么没有我这条」），所以出口得自己给。 */
  check(
    "举报受理后不自动跳公示，另给一个「去看处置公示」的切换按钮",
    /if \(r\.established\) \{[\s\S]{0,400}switchModerationTab\("ledger"\)/.test(appSrc),
    "自动跳走的话用户会以为「我这条怎么没出现」，而队列读数本来就不是「刚提交那一条」"
  );
  /* 这一格盯的不是「有没有写 \|\| 8」这种形状，而是那个函数体里**一个数字都不许出现**：
     抄一份默认值可以写成 `{ maxEvidenceItems: 8 }`、可以写成三元、也可以写成参数默认值 ——
     盯形状只会挡住我此刻想到的那一种写法。 */
  const rpLimitsBody = (appSrc.match(/function reportEvidenceLimits\(\) \{[\s\S]*?\n\}/) || [""])[0];
  check(
    "举报页不抄第二本账：条数与单条字节下界都从 state.limits.report 取，取值那一段里一个数字都没有",
    /state\.limits && state\.limits\.report/.test(appSrc) &&
      /maxEvidenceItems: pickIn\(rl, "maxEvidenceItems"\)/.test(apiSrc) &&
      /minQuoteBytes: pickIn\(rl, "minQuoteBytes"\)/.test(apiSrc) &&
      rpLimitsBody.length > 40 &&
      !/[0-9]/.test(rpLimitsBody.replace(/\/\*[\s\S]*?\*\/|\/\/[^\n]*/g, "")),
    `取值那一段=${rpLimitsBody.slice(0, 120) || "(切不到)"}`
  );
  check(
    "口令是派生值：每次渲染现算，异步回来时来源一动就丢弃（id / 那一版 / nonce 任一一动）",
    /buildProofString\(target\.id, target\.sha, report\.nonce\)/.test(appSrc) &&
      /if \(!now\.ok \|\| `\$\{now\.id\}\|\$\{now\.sha\}\|\$\{report\.nonce\}` !== expected\) return;/.test(appSrc) &&
      !/const report = \{[^}]*proof:/.test(appSrc),
    "把算出来的串存进 state 迟早和来源脱钩 —— 屏幕上是 A 的口令、发出去的是 B 的那一枚"
  );
  check(
    "索引里给不出那一枚就不许提交：enable 判据含 reportTarget().ok，缺哪一样说哪一样的真话",
    /const ok =\s*\n?\s*target\.ok &&/.test(appSrc) &&
      /\$\("#rp-submit"\)\.disabled = !ok;/.test(appSrc) &&
      /举报仅适用于已收录模块/.test(appSrc) &&
      /缺少完整校验值/.test(appSrc) &&
      /该版本不在模块商店中/.test(appSrc)
  );
  /* 「不许在失败那一支里轮换 nonce」这一条不能拿「往后数 400 个字符里没有 makeNonce」来判：
     窗口会漂到下一个函数（renderReport 里就有轮换），改了代码结构就假红。切那一段 catch 体本身。 */
  const rpCatchBody = (appSrc.match(/catch \(err\) \{[\s\S]*?\n  \} finally \{/) || [""])[0];
  check(
    "受理之后才换 nonce；没受理的那一次明说「不消耗你的口令」，且失败那一支里一个 nonce 都不生成",
    /report\.result = json;[\s\S]{0,160}report\.nonce = makeNonce\(\);/.test(appSrc) &&
      rpCatchBody.length > 40 &&
      !/makeNonce/.test(rpCatchBody) &&
      /它没消耗你的签名/.test(appSrc)
  );
  check(
    "举报只 POST /report，失败一律过那张码表（带 report 场景）；「不成立」留在 200 里当结论而不是当请求失败",
    /fetchWithTimeout\(\s*url\("\/report"\)/.test(apiSrc) &&
      /if \(!res\.ok\) throw backendFailure\(res\.status, json, text, "report"\);/.test(apiSrc) &&
      !/established === false[\s\S]{0,120}throw new BackendError/.test(apiSrc),
    "把「没有成立」做成 4xx 会让人以为没提交成功，而它其实是这条路上最常见、也最该被如实展示的那一条结论"
  );
  check(
    "举报入口只在索引给得出 64 位 sha256 时才出现（口令来源不齐就别许诺这枚报得了）",
    /const canReport = Boolean\(latest && SHA256_HEX_RE\.test\(String\(latest\.sha256 \|\| ""\)\)\);/.test(
      appSrc
    ) &&
      /if \(canReport\) \{[\s\S]{0,240}#\/moderation\?tab=report&id=/.test(
        appSrc.slice(appSrc.indexOf("function modMenu("), appSrc.indexOf("\n}", appSrc.indexOf("function modMenu(")))
      )
  );
  check(
    "举报页把「这一发不动索引」与「之后由逐字复验决定下架」都写在界面上，且不承诺有人在签",
    /提交本身不会改动模块商店/.test(rpPanel) &&
      // 页面上那个「逐字」是 <b> 强调，字面被标签切断 —— 按标记后的原文钉，仍是同一句话。
      /<b>逐字<\/b>核对引用内容是否确实存在于包中/.test(rpPanel) &&
      /以本人酷安账号署名举报，并且能在模块包中逐字找到所引用的内容/.test(rpPanel) &&
      /全程没有人工审批/.test(rpPanel) &&
      /举报的频率限制分别按 IP 与账号计算，与上传次数分开/.test(rpPanel)
  );
  // 反向那一格是这次改版的全部内容：那句话在上一版是真话，在这一版是假话（队列真的会被人摘下来）。
  check(
    "举报页不再说「举报不会让任何模块下架」，也不再把下一步写成内部路线图",
    !rpPanel.includes("举报不会让任何模块下架") &&
      !rpPanel.includes("下一步才是机器 seal") &&
      !appSrc.includes("下一步由机器 seal 那片"),
    "「不会下架」与「下一步是某片代码」都不该出现在给用户看的那一屏上"
  );
  check(
    "硬性条件是 2×2 四格，且 app.js 要写的 #spec-max 还在其中一格",
    (formHtml.match(/class="spec__cell"/g) || []).length === 4 &&
      !formHtml.includes("spec__row") &&
      (formHtml.match(/id="spec-max"/g) || []).length === 1
  );
  // 窄屏保持两列是用户明确要的（四条硬条件要一眼看完），代价改由字号承担。
  const panelCss = readFileSync(
    resolve(dirname(fileURLToPath(import.meta.url)), "../public/styles/panel.css"),
    "utf8"
  );
  check(
    "任何屏宽下 .spec 都是两列（窄屏只收字号内边距，不许退回 1fr）",
    /grid-template-columns: repeat\(2, minmax\(0, 1fr\)\)/.test(panelCss) &&
      !/\.spec\s*\{[^}]*grid-template-columns:\s*1fr/.test(panelCss)
  );
  // 背景网格若用 background-attachment: fixed，移动端每个滚动帧都会重绘整屏。
  // 200 张卡片的压测里光栅任务 1337→219、Paint 399→23，所以这条必须钉死。
  check(
    "背景不使用 background-attachment: fixed（移动端滚动不重绘整屏）",
    !/background-attachment:[^;]*\bfixed\b/.test(panelCss)
  );
  // 四格之间是十字线，不是四张卡片：外框一条 + 中间一横一竖，缝里不许有 gap。
  check(
    "硬性条件用十字线分格：.spec 无 gap、格子无琥珀内描边、右/下两条线在 nth-child 处收口",
    !/\.spec\s*\{[^}]*\bgap:/.test(panelCss) &&
      !panelCss.includes("inset 2px 0 0 var(--amber-line)") &&
      /\.spec__cell:nth-child\(2n\)\s*\{\s*\n\s*border-right: 0;/.test(panelCss) &&
      /\.spec__cell:nth-child\(n \+ 3\)\s*\{\s*\n\s*border-bottom: 0;/.test(panelCss)
  );
  // 标题与导语的重点标记共用一份声明：分两处写，改一处忘一处就是迟早的事。
  check(
    "导语的「搜到并一键安装」与标题的「好模块」是同一套下划线标记",
    /h1 \.hi,\s*\n\.hero__lede \.hl \{/.test(panelCss) &&
      /h1 \.hi::after,\s*\n\.hero__lede \.hl::after \{/.test(panelCss) &&
      !/\.hero__lede \.hl \{[^}]*text-decoration/.test(panelCss)
  );
  // 上一轮把 .hl 并进来时，旧的 h1 .hi::after 没删干净 —— 两份一模一样的声明并排，
  // 改其中一份就分叉。所以钉「只有一份」，而不只是钉「共用的那份在」。
  // 禁 90deg 只禁 wash→edge 这一对（标记的签名）：别处还有 wash→transparent 的横向淡出，
  // 那是装饰，不该被这条误伤。
  check(
    "琥珀标记只有一份声明，且底是 105deg + skewX(-12deg) 往右斜投影",
    (panelCss.match(/h1 \.hi::after/g) || []).length === 1 &&
      (panelCss.match(/linear-gradient\(105deg, var\(--amber-wash\), var\(--amber-edge\)\)/g) || []).length ===
        1 &&
      !panelCss.includes("linear-gradient(90deg, var(--amber-wash), var(--amber-edge))") &&
      (panelCss.match(/transform: skewX\(-12deg\);/g) || []).length === 1
  );
  // 顶栏与标语各踩过一次「窄屏另有硬编码，clamp 白写」：这两条钉的就是那两个坑。
  check(
    "铭牌每段都不从中间断行；「确认屏」这个说法已整体换成「上传前确认」",
    /\.nameplate span \{\s*\n\s*white-space: nowrap;/.test(panelCss) &&
      !formHtml.includes("确认屏") &&
      !appSrc.includes("确认屏") &&
      formHtml.includes("上传前确认")
  );

  /* ------------------------------------------------------- 两个浏览页的导语
     处置那一半的导语是拿来威慑的，不是拿来解释的 —— 追责那半句一旦被人当啰嗦删掉，
     这一页就退化成流水账。已收录页的导语是用户点名删掉的，删掉就别让它长回来。
     另一条不在页面上看不出来：.hero__lede .hl 是 nowrap，标记短语一长就在 320px 撑破。 */
  const idxSlice = formHtml.slice(
    formHtml.indexOf('id="view-index"'),
    formHtml.indexOf('id="view-moderation"')
  );
  check(
    "已收录页没有导语段落（「公开索引里的全部内容」那句已删，不许自己长回来）",
    idxSlice.length > 0 && !idxSlice.includes("hero__lede") && !formHtml.includes("公开索引里的全部内容")
  );
  const incLede = /id="view-moderation"[\s\S]*?<p class="hero__lede">([\s\S]*?)<\/p>/.exec(formHtml);
  check(
    "公示导语留着威慑的四要素：root 权限 / 可核对的凭据 / 保留报案 / 依法追究责任",
    !!incLede &&
      ["root 权限", "可核对的凭据", "保留报案", "依法追究责任"].every((k) =>
        incLede[1].includes(k)
      )
  );
  const incMark = incLede && /<span class="hl">([^<]*)<\/span>/.exec(incLede[1]);
  check(
    "公示页导语里的琥珀短语不超过 12 字（.hl 是 nowrap，长了窄屏撑破）",
    !!incMark && incMark[1].length <= 12
  );

  check(
    "顶栏窄屏不换行（.bezel__in 用 nowrap 覆盖默认的 wrap）",
    /\.bezel__in\s*\{[^}]*flex-wrap: nowrap/.test(panelCss)
  );
  check(
    "顶栏导航五项按定好的顺序排：上传 → 模块商店 → 举报与处置 → TsukiSU管理器 → 说明",
    (() => {
      const nav = (formHtml.match(/<nav class="nav" id="nav"[\s\S]*?<\/nav>/) || [""])[0];
      const labels = [...nav.matchAll(/<a\b[^>]*>([^<]+)<\/a>/g)].map((m) => m[1].trim());
      return labels.join("→") === "上传→模块商店→举报与处置→TsukiSU管理器→说明";
    })()
  );
  check(
    "顶栏「TsukiSU管理器」直达本仓库主页，导语里的同名入口也指向同一地址",
    /<a href="https:\/\/github\.com\/yufeng-liang\/TsukiSU">TsukiSU管理器<\/a>/.test(formHtml) &&
      !/data-manager-download/.test(formHtml) &&
      formHtml.includes(
        '上传模块包，自动收录到<a href="https://github.com/yufeng-liang/TsukiSU">TsukiSU管理器</a>内置模块商店，可一键安装。'
      )
  );
  check(
    "导航溢出收进「⋯」：按钮带 aria-haspopup/aria-controls、默认 hidden，菜单是浮层容器",
    /<button class="nav__more" id="nav-more"[^>]*aria-haspopup="menu"[^>]*aria-expanded="false"[^>]*aria-controls="nav-menu"[^>]*hidden>/.test(formHtml) &&
      /<div class="nav__menu" id="nav-menu" role="menu"[^>]*hidden><\/div>/.test(formHtml) &&
      /\.nav__menu\s*\{[^}]*position: absolute/.test(panelCss) &&
      /\.nav__more\[hidden\][^{]*\{[^}]*display: none/.test(panelCss)
  );
  check(
    "折叠按实测宽度贪心收尾项（不写死断点），被收起的项克隆进浮层并同步当前页高亮",
    /function layoutNav\(\)/.test(appSrc) &&
      /const budget = nav\.getBoundingClientRect\(\)\.width;/.test(appSrc) &&
      /renderNavMenu\(links\.slice\(k\)\)/.test(appSrc) &&
      /\$\$\("\.nav > a, #nav-menu a"\)/.test(appSrc) &&
      /if \(src\.hasAttribute\("aria-current"\)\) item\.setAttribute\("aria-current"/.test(appSrc)
  );
  check(
    "管理器下载先问 releases/latest 找 .apk 资产，失败退回 Release 页（直链统一过 safeUrl 白名单）",
    /api\.github\.com\/repos\/\$\{repo\}\/releases\/latest/.test(appSrc) &&
      /\/\\\.apk\$\/i\.test\(a\.name\)/.test(appSrc) &&
      /safeUrl\(apk\.browser_download_url\)/.test(appSrc) &&
      /\(raw && mirrorDownloadUrl\(raw\)\) \|\| managerReleaseFallback\(\)/.test(appSrc) &&
      /function syncManagerLinks\(\)/.test(appSrc)
  );
  check(
    "「⋯」只在手机档（≤760px）折叠，桌面档一律平铺、不出三个点，跨档位线立即重排",
    /const NAV_COLLAPSE_MQ = "\(max-width: 760px\)";/.test(appSrc) &&
      /if \(!window\.matchMedia\(NAV_COLLAPSE_MQ\)\.matches\)/.test(appSrc) &&
      /collapseMq\.addEventListener\("change", queue\)/.test(appSrc)
  );
  check(
    "⋯ 浮层展开后按视口夹取，不伸出屏幕左边；导航常态 flex:none 不压 ⋯，拥挤时由昵称胶囊收缩让位",
    /function clampNavMenuToViewport\(\)/.test(appSrc) &&
      /if \(rect\.left < margin\) dx = margin - rect\.left;/.test(appSrc) &&
      /menu\.style\.transform = `translateX\(\$\{Math\.round\(dx\)\}px\)`/.test(appSrc) &&
      /\.nav-wrap \{[\s\S]{0,320}?flex: none;/.test(panelCss) &&
      /\.nav-wrap\.is-measuring \{[\s\S]{0,80}?flex: 0 1 auto;/.test(panelCss) &&
      /wrap\.classList\.add\("is-measuring"\);/.test(appSrc) &&
      /\.who \{[\s\S]{0,160}?min-width: 0;/.test(panelCss)
  );
  check(
    "管理器下载解析期间有忙碌态：加 is-busy / aria-busy，结束后清除再跳转",
    /a\.classList\.add\("is-busy"\)/.test(appSrc) &&
      /a\.setAttribute\("aria-busy", "true"\)/.test(appSrc) &&
      /a\.classList\.remove\("is-busy"\)/.test(appSrc) &&
      /\.nav a\[data-manager-download\]\.is-busy/.test(panelCss)
  );
  check(
    "标语字号只由 clamp 决定，没有任何媒体查询再用固定 px 把它压回去",
    // 34 是这一版的下限（设计稿从 36 收到 34）；媒体查询那一档也必须自己写 clamp，不许换回 px。
    /h1 \{[^}]*font-size: clamp\((3[4-9]|[4-9][0-9])px/.test(panelCss) &&
      !/h1 \{[^}]*font-size: \d+px/.test(panelCss)
  );
  check(
    "昵称那一行排在 UID 输入框之后（用户只填 UID，结果跟在后面）",
    formHtml.indexOf('data-k="coolapkUid"') > 0 &&
      formHtml.indexOf('id="nick-field"') > formHtml.indexOf('data-k="coolapkUid"')
  );
  check(
    "取到昵称时锁定输入框，取不到时才放开（两条都在）",
    /function syncUploaderField\(\)/.test(appSrc) &&
      /el\.readOnly = true;/.test(appSrc) &&
      /el\.readOnly = false;/.test(appSrc)
  );
  check(
    "还没填 / 正在查 / UID 形状不对时，这一行继续藏着（不占位也不误导）",
    /state\.uidStatus === "idle" \|\| state\.uidStatus === "checking" \|\| state\.uidStatus === "invalid"/.test(appSrc) &&
      /row\.hidden = true;/.test(appSrc)
  );
  check(
    "昵称以反查结果为准，且只认「当前这串 UID」的那一次结果",
    /state\.uidStatus === "verified" &&\s*\n\s*state\.uidInfo &&\s*\n\s*state\.uidInfo\.uid === fieldValue\("coolapkUid"\)/.test(appSrc) &&
      /el\.value = nickname;/.test(appSrc)
  );
  check(
    "改 UID 的第一下就同步昵称，不等 debounce 里的核实回来",
    /syncUploaderField\(\);\s*\n\s*runUidCheck\(\);/.test(appSrc)
  );
  check(
    "UID 改过、还没重查完时写的是「正在重新核实」，不是「手动填写」",
    /const rechecking = state\.uidStatus === "verified" && !nickname;/.test(appSrc) &&
      /rechecking \? "正在重新核实" : "手动填写"/.test(appSrc)
  );
  // 改了 UID 却没取到新昵称时，上一个 UID 的昵称必须消失 —— 而且要赶在「把这一行藏起来」
  // 之前：核实没接 / 酷安抖动时「正在查」也允许提交，清空晚一步就漏进索引。
  const syncBody = appSrc.slice(
    appSrc.indexOf("function syncUploaderField()"),
    appSrc.indexOf("\n}", appSrc.indexOf("function syncUploaderField()"))
  );
  check(
    "取不到昵称时先抹掉自动带出的旧昵称，再删记号（手填的不受影响）",
    /if \(el\.dataset\.auto === "1"\) \{\s*\n\s*el\.value = "";\s*\n\s*delete el\.dataset\.auto;/.test(syncBody) &&
      syncBody.indexOf('el.value = "";') < syncBody.indexOf('state.uidStatus === "idle"'),
    "清空缺失，或被排到了藏行之后（checking 状态漏）"
  );
  // 取不到昵称有四种原因，界面必须分别说清是哪一种 —— 混起来就是骗人（与 self_reported 同理）
  check(
    "取不到昵称的四种状态各有自己的文案",
    ["not_found", "unavailable", "self_reported", "off"].every((k) => new RegExp(`^  ${k}: "`, "m").test(appSrc)),
    "UPLOADER_FALLBACK 少了状态"
  );
  check(
    "runUidCheck 的两个出口都会同步昵称状态（早退时不留下一个锁着的空框）",
    (appSrc.match(/^\s+syncUploaderField\(\);/gm) || []).length >= 3,
    `出现 ${(appSrc.match(/syncUploaderField\(\);/g) || []).length} 次`
  );
  check(
    "「抄自谁的帖子就写谁」这句已删，UID 路径写的是 App 内的实际点法",
    !formHtml.includes("抄自谁的帖子就写谁") &&
      /查看我的资料/.test(formHtml) &&
      /用户 UID/.test(formHtml)
  );
  // 删 DOM 节点必须连脚本引用一起删：留一个 $("#boot") 就是开机直接抛异常、整页不初始化
  check(
    "删掉的三处（查重提示、开机读数、举个例子）在标记与脚本里都没有残留（#boot 节点本身，不是 boot-*.js 外置脚本）",
    ["check-where", "举个例子"].every((k) => !formHtml.includes(k) && !appSrc.includes(k)) &&
      !/id="boot"/.test(formHtml) &&
      !appSrc.includes("#boot")
  );

  /* ------------------------------------------------------- 所有权口令（P0）
     公示页要指向人，前提是投稿人控制着他填的那个 UID。这条链子上有三个地方会静默断掉，
     而且断掉时都不会报错，只会让口令看起来照常生成：
     ① 前后端两份算法漂移（Worker 复核时把每个真口令判成假的）；
     ② 展示的字符串与模块 id 脱钩（改了 id 还显示旧口令，用户抄进签名的那串就废了）；
     ③ 那条「能关掉安全闸」的配置开关被人加回来（能关的闸不是闸）。 */
  const configSrc = readFileSync(
    resolve(dirname(fileURLToPath(import.meta.url)), "../public/scripts/config.js"),
    "utf8"
  );
  // 自己的 WebCrypto 实现不配自证：拿 node:crypto 当独立 oracle 对一次整条哈希。
  // 这条钉的是摘要本身（十六进制补零、UTF-8 编码），下面那条钉的才是截断与拼接。
  check(
    "口令算法与 node:crypto 一致（不信任自己的实现）",
    (await sha256Hex("sukisu_proof_vector_1")) ===
      createHash("sha256").update("sukisu_proof_vector_1", "utf8").digest("hex")
  );
  // 上面那条把 zipSha 那几个字面量当已知输入用，所以这里先拿独立 oracle 把输入本身复算一遍：
  // 表腐烂了要当场看得见，不能等到某条黄金值对不上时才去猜「是公式错了还是常量错了」。
  check(
    "黄金值表的输入复算：三个 zipSha 字面量确实等于那三段明文的 sha256（node:crypto）",
    createHash("sha256").update("zip-a", "utf8").digest("hex") === ZIP_SHA_A &&
      createHash("sha256").update("zip-b", "utf8").digest("hex") === ZIP_SHA_B &&
      createHash("sha256").update("包体内容", "utf8").digest("hex") === ZIP_SHA_CN
  );
  // 前端算整包摘要走的是 sha256HexBytes（File.arrayBuffer() 出来的那串字节），不是文本版。
  // 两条路径必须是同一个口径：Worker 的 contentId 对 zip 全部字节算，口令绑的就是这个值。
  // 这条红 == 「展示的口令绑的是另一种东西」，界面上完全看不出来。
  const zipBytesA = Buffer.from("zip-a", "utf8");
  check(
    "整包摘要口径一致：sha256HexBytes 对 Uint8Array / ArrayBuffer 与 node:crypto 同值",
    (await sha256HexBytes(zipBytesA)) === ZIP_SHA_A &&
      (await sha256HexBytes(zipBytesA.buffer.slice(zipBytesA.byteOffset, zipBytesA.byteOffset + zipBytesA.byteLength))) === ZIP_SHA_A &&
      (await sha256HexBytes(zipBytesA)) === (await sha256Hex("zip-a")),
    await sha256HexBytes(zipBytesA)
  );
  // 逐向量一条检查，不是一个循环里 AND 起来：变异之后要说得出红的是哪一对，
  // 而「五个里有一个红」和「五个全红」是不同的事故。
  for (const [i, v] of PROOF_GOLDENS.entries()) {
    const got = await proofPrefixFor(v.id, v.zipSha);
    check(
      `内嵌黄金值 ${i + 1}/${PROOF_GOLDENS.length}：proofPrefixFor(${JSON.stringify(v.id)}, ${
        v.zipSha === ZIP_SHA_ZERO ? "64 个 0" : JSON.stringify(v.zipSha.slice(0, 12)) + "…"
      }) = ${v.prefix}（fork 里没有 contrib 也要咬）`,
      got === v.prefix,
      got
    );
  }
  // 同一批向量再拿 node:crypto 按公式复算一遍。与上面那张表是两条独立的路：
  // 表钉的是「答案不许改」，这条钉的是「算式的形状」，改测试里的期望表达式骗不过字面量，
  // 改实现里的字面量骗不过独立复算。缺任何一条，另一半都可能在没人看见时漂走。
  const oracleDrift = [];
  for (const v of [...PROOF_GOLDENS, { id: "a".repeat(200), zipSha: ZIP_SHA_A, prefix: "" }]) {
    const want = createHash("sha256").update(`${v.id}:${v.zipSha}`, "utf8").digest("hex").slice(0, 8);
    const got = await proofPrefixFor(v.id, v.zipSha);
    if (got !== want) oracleDrift.push(`${v.id.slice(0, 12)}: 实现=${got} node=${want}`);
    if (v.prefix && got !== v.prefix) oracleDrift.push(`${v.id.slice(0, 12)}: 与黄金表不一致`);
  }
  check(
    "公式形状独立复算：前缀 = sha256(UTF-8(id + ':' + zipSha)) 前 8 位（含 200 字节长 id）",
    oracleDrift.length === 0,
    oracleDrift.join(" | ")
  );
  // 整串的最后一环：分隔符与「谁在前」。Worker 是拿整串去签名里找的，
  // 分隔符换成 "_"、或者 nonce 跑到前面，都会让每条真口令被判成假的。
  check(
    "内嵌黄金值：整串口令 = 期望前缀 + '-' + nonce（buildProofString 三个来源都算进去）",
    (await buildProofString("demo", ZIP_SHA_ZERO, "ab12cd")) === "4fd67254-ab12cd" &&
      (await buildProofString("x", ZIP_SHA_ZERO, "ab12cd")) === "cbaaf85b-ab12cd",
    await buildProofString("demo", ZIP_SHA_ZERO, "ab12cd")
  );
  // 形状是 Worker 那边的判据之一（它拿 id 重算整串再去签名里找），所以 8 位前缀、那个连字符、
  // 6 位随机段一个都不能漂；整串 15 字符也是设计上限（酷安签名实测 60 的一半以下）。
  const proofSample = await buildProofString("any", ZIP_SHA_ZERO, "ab12cd");
  check(
    "整串口令 15 字符，形状固定：8 位十六进制 + '-' + 6 位小写字母数字",
    /^[0-9a-f]{8}-[a-z0-9]{6}$/.test(proofSample) && proofSample.length === 15,
    proofSample
  );

  /* ---------------------------------------------- 口令 v2：一串覆盖整套（§15 / §17.3）
     上面那批 v1 向量一条都不许删：Worker 的 matchProofInBio 是**先 v1 后 v2**，旧版 App 还在发
     v1，换代次序是「Worker 先读 v1∪v2 并部署 ⇒ 前端切 v2 ⇒ App 择期」（§15、§17.1）。
     下面这组是加出来的第二套判据，不是把第一套换掉。 */
  const v2Wrong = [];
  for (const g of PROOF_V2_GOLDENS) {
    const got = await proofPrefixV2(g.items);
    if (got !== g.prefix) v2Wrong.push(`${g.name}: 实现=${got} 黄金值=${g.prefix}`);
    const want = prefixV2Oracle(g.items);
    if (got !== want) v2Wrong.push(`${g.name}: 实现=${got} node:crypto=${want}`);
  }
  check(
    "v2 内嵌黄金值 5/5 且 node:crypto 独立复算同值：前缀 = sha256(\"sukisu-proof-v2:\" + canon) 前 12 位",
    v2Wrong.length === 0,
    v2Wrong.join(" | ")
  );
  // 顺序是「这一套」定义的一部分：前端按用户选的次序、Worker 按 multipart 到达的次序，
  // 两边不同序就会算出两个前缀，而「对不上」在那条闸里读起来跟「你不是本人」一模一样。
  const v2Order = [
    { id: "aaa", zipSha: ZIP_SHA_A },
    { id: "bbb", zipSha: ZIP_SHA_B },
  ];
  check(
    "v2 的规范串与调用方给的次序无关（正序、乱序、同 id 再按 sha 排都算出同一串）",
    canonicalProofSet([...v2Order].reverse()) === canonicalProofSet(v2Order) &&
      (await proofPrefixV2([...v2Order].reverse())) === (await proofPrefixV2(v2Order)) &&
      canonicalProofSet(v2Order) === canonOracle(v2Order),
    canonicalProofSet(v2Order)
  );
  // 「恒 19 字符、与枚数无关」是这次换代的**全部意义**（§15：v1 那 15 字符 × N 串放不下 60 的签名）。
  // 它必须被算出来而不是被说出来：枚数一多就变长的实现，界面上的容量文案照样能写得很好看。
  const v2Lens = [];
  let v2Shape = "";
  for (let n = 1; n <= 8; n++) {
    const items = Array.from({ length: n }, (_, i) => ({ id: `m${i}`, zipSha: ZIP_SHA_A }));
    const s = await buildProofStringV2(items, "ab12cd");
    v2Lens.push(s.length);
    v2Shape = s;
  }
  check(
    "v2 整串口令恒 19 字符、与枚数无关（1..8 枚各算一遍），形状 = 12 位十六进制 + '-' + 6 位小写字母数字",
    PROOF_PREFIX_LEN_V2 === 12 &&
      v2Lens.every((l) => l === 19) &&
      /^[0-9a-f]{12}-[a-z0-9]{6}$/.test(v2Shape) &&
      new Set(v2Lens).size === 1,
    `各枚数长度=${v2Lens.join(",")} 首个样例=${v2Shape} 前缀长度常量=${PROOF_PREFIX_LEN_V2}`
  );
  // canonicalProofSet 那三条拒绝判的都是**客户端可控**的边界输入（空集、非小写十六进制、同 id 两次），
  // 不是内部不可能状态。放过去就是把形状问题推到「口令对不上」那一格，而那一格的文案是「你不是本人」。
  const v2Rejects = [];
  const mustThrow = (label, fn, re) => {
    try {
      fn();
      v2Rejects.push(`${label} 没抛错`);
    } catch (err) {
      if (!re.test(err.message)) v2Rejects.push(`${label} 抛的不是那一句：${err.message}`);
    }
  };
  mustThrow("空集合", () => canonicalProofSet([]), /不能为空/);
  mustThrow("同一个 id 两次", () => canonicalProofSet([{ id: "dup", zipSha: ZIP_SHA_A }, { id: "dup", zipSha: ZIP_SHA_B }]), /出现两次/);
  mustThrow("大写 sha", () => canonicalProofSet([{ id: "x", zipSha: ZIP_SHA_A.toUpperCase() }]), /小写十六进制/);
  mustThrow("短 sha", () => canonicalProofSet([{ id: "x", zipSha: "deadbeef" }]), /小写十六进制/);
  mustThrow("空 id", () => canonicalProofSet([{ id: "", zipSha: ZIP_SHA_A }]), /空模块 id/);
  check(
    "v2 集合的形状闸只拒坏输入、不做静默规范化（空集 / 重复 id / 大写或短 sha / 空 id 各一条）",
    v2Rejects.length === 0,
    v2Rejects.join(" | ")
  );
  // 口令是一次性的：makeNonce 退化成定值就等于全站共用一个 nonce，重放窗口重新打开，
  // 而这在界面上完全看不出来 —— 只有跨模块 id 的签名会撞车。
  const nonceSamples = new Set();
  for (let i = 0; i < 200; i++) nonceSamples.add(makeNonce());
  check(
    "makeNonce 产出合法形状且不是定值",
    [...nonceSamples].every((n) => /^[a-z0-9]{6}$/.test(n)) && nonceSamples.size > 150,
    `${nonceSamples.size}/200 个不同，首个 ${[...nonceSamples][0]}`
  );
  // 拒绝采样后字符集仍必须是 36 个小写字母数字，长度恒 6；多采一些字符，杜绝跑出表外字符。
  const nonceChars = new Set();
  let nonceShapeOk = true;
  for (let i = 0; i < 2000; i++) {
    const n = makeNonce();
    if (!/^[a-z0-9]{6}$/.test(n)) nonceShapeOk = false;
    for (const ch of n) nonceChars.add(ch);
  }
  check(
    "makeNonce 拒绝采样后字符仍全部落在 [a-z0-9]、长度恒 6，不跑出字符表",
    nonceShapeOk && [...nonceChars].every((ch) => /^[a-z0-9]$/.test(ch)) && nonceChars.size > 20,
    `字符表大小=${nonceChars.size} 形状合法=${nonceShapeOk}`
  );

  /* ---------------------------------------------- 身份承诺：签名的只有哈希，没有原像（§1.1 / §2）
     换代之后身份页唯一的新凭据形状就是这一串 24 位。它要守三件事：
     ① 公式与黄金值一致 —— 换 secret 就必须换一串，否则两把钥匙开同一把锁；
     ② 长度恒 24、字符集只含小写十六进制 —— 多一位就填不进签名，换成大写则服务端那次
        `/^[0-9a-f]{32}$/` 判据当场把请求打成 identity_invalid，而界面上一切正常；
     ③ 形状不合法的 secret 一律拒，不许「先截断再算」：那样同一串签名能对上无数个 secret。 */
  const idWrong = [];
  for (const g of IDENTITY_GOLDENS) {
    const got = await identityCommitment(g.secret);
    if (got !== g.commit) idWrong.push(`${g.secret}: 实现=${got} 黄金值=${g.commit}`);
    const want = identityCommitOracle(g.secret);
    if (got !== want) idWrong.push(`${g.secret}: 实现=${got} node:crypto=${want}`);
  }
  check(
    '身份承诺：commit = sha256("sukisu-identity-v2:" + secret) 前 24 位（两条黄金值 + node:crypto 独立复算）',
    idWrong.length === 0,
    idWrong.join(" | ")
  );
  const idCommits = new Set();
  for (const g of IDENTITY_GOLDENS) idCommits.add(await identityCommitment(g.secret));
  const idShape = await identityCommitment(IDENTITY_GOLDENS[0].secret);
  check(
    "承诺串恒 24 位小写十六进制、且与 secret 一一对应（两条不同 secret 不得撞成同一串）",
    IDENTITY_COMMIT_LEN === 24 &&
      idShape.length === 24 &&
      /^[0-9a-f]{24}$/.test(idShape) &&
      idCommits.size === IDENTITY_GOLDENS.length,
    `长度=${idShape.length} 常量=${IDENTITY_COMMIT_LEN} 不同结果数=${idCommits.size}/${IDENTITY_GOLDENS.length}`
  );
  const idRejects = [];
  const idBadSecrets = [
    ["空串", ""],
    ["太短", "0123456789abcdef"],
    ["太长", "0123456789abcdef0123456789abcdef00"],
    ["非十六进制", "0123456789abcdef0123456789abcdeZ"],
    ["大写", "0123456789ABCDEF0123456789ABCDEF"],
    ["null", null],
  ];
  for (const [label, bad] of idBadSecrets) {
    try {
      await identityCommitment(bad);
      idRejects.push(`${label} 没抛错`);
    } catch (err) {
      if (!/32 位小写十六进制/.test(err.message)) idRejects.push(`${label} 抛的不是那一句：${err.message}`);
    }
  }
  check(
    "承诺函数拒收形状不合法的 secret（空 / 太短 / 太长 / 非十六进制 / 大写 / null 各一条）",
    idRejects.length === 0,
    idRejects.join(" | ")
  );
  // 128 bit 随机：退化成定值就等于全站共用一把钥匙，而这个错误在界面上完全看不出来。
  const secretSamples = new Set();
  for (let i = 0; i < 50; i++) secretSamples.add(identitySecret());
  check(
    "identitySecret 产出 32 位小写十六进制且不是定值（128 bit 随机）",
    [...secretSamples].every((s) => /^[0-9a-f]{32}$/.test(s)) && secretSamples.size === 50,
    `${secretSamples.size}/50 个不同，首个 ${[...secretSamples][0]}`
  );
  // 身份页不再借包：契约 v2 §5 要求删掉「拿一个包当凭据」整段。
  // 这里同时钉住「新的一串在 DOM 里」与「旧的那套不在」——只钉前者的话，改回选包那一屏照样绿。
  /* 2026-10-30 改：身份页的「换一串」整条路删掉了。那一下只在「换人/换钥匙」时才用得上，
     而换钥匙意味着酷安签名要跟着改一次；留着按钮等于让人以为多点一下就能换一把钥匙，
     点完发现签名对不上、还得自己回去改 —— 于是这个入口只制造两种坏结果：白改一次签名，
     或者一串对不上的更长的失败。删掉之后 secret 一经生成就是长期的（契约 v2 §5 的原意）。
     所以这条从「钉 #identity-renew 在」翻成「钉它不在」：有人把它加回来，这条立刻红。
     钉的方向反了，守的性质没变 —— 屏幕上能抄的东西只有那一串、入口只有「复制」。 */
  check(
    "身份页只剩「验证串」那一段：有 #identity-commit / #identity-copy，没有 #identity-renew、没有选包与 #id-pick",
    formHtml.includes('id="identity-commit"') &&
      formHtml.includes('id="identity-copy"') &&
      !formHtml.includes('id="identity-renew"') &&
      !/renewIdentitySecret/.test(appSrc) &&
      !formHtml.includes('id="id-file"') &&
      !formHtml.includes('id="id-pick"') &&
      !/renderIdentityPick/.test(appSrc),
    "另一条钉子在检查 #proof-list 的唯一性（口令那一格没留第二份）"
  );
  // 派生值一旦进 state，就和来源脱钩了：改了 id / 换了包还缓存着旧口令。只准缓存来源。
  /* 旧断言（v1）钉的是 `buildProofString(id, zipSha, nonce)` 那三个来源。§15 之后口令绑的不再是
     「一枚的那一对」，而是「这一整套的 (id, 整包 sha256) 集合」+ 一枚随机段 ⇒ 来源换了名字：
     集合本身就是来源，少一枚、多一枚、换一枚字节都是另一个来源。**守的性质一个字没动**，
     所以这里是改写成等价断言而不是删掉：删掉就等于允许有人把那一串存进 state（某一枚换了包，
     屏幕上还挂着上一串的口令），而那正是这条闸要封死的那件事。
     新增的两条子判据是 v2 才有的面：算串只准发生在展示那两处（renderProof / 上传前确认），
     载荷组装那一层一次都不许碰它 —— 载荷里一旦有派生串，就是前端替后端定了结论。 */
  const batchPayloadSrc = appSrc.slice(
    appSrc.indexOf("function batchPayload()"),
    appSrc.indexOf("\n}", appSrc.indexOf("function batchPayload()"))
  );
  check(
    "前端只缓存来源不缓存派生串（v2）：口令串由「整套的 (id, zipSha) 集合 + state.nonce」在展示处现算，载荷里不碰它",
    /state\.nonce/.test(appSrc) &&
      /const zipSha = state\.zipSha;/.test(appSrc) &&
      /const nonce = state\.nonce;/.test(appSrc) &&
      /text = await buildProofStringV2\(set\.items, nonce\);/.test(appSrc) &&
      /function setSources\(\)[\s\S]{0,600}?items: targets\.map\(\(t\) => \(\{ id: t\.id, zipSha: t\.zipSha \}\)\)/.test(appSrc) &&
      !/state\.proof/.test(appSrc) &&
      !/buildProofStringV2|proofText|canonicalProofSet/.test(batchPayloadSrc) &&
      (appSrc.match(/^\s*text = await buildProofStringV2\(/gm) || []).length === 2,
    `展示处算串的次数=${(appSrc.match(/^\s*text = await buildProofStringV2\(/gm) || []).length}（期望 2：renderProof 与上传前确认）`
  );
  // 载荷里没这三项时后端只能把「没承诺」判成「承诺过」、把「没声明哈希」判成「哈希一致」——
  // 静默放行，前端界面还一切正常。
  /* 旧断言（v1）要求顶层出现一个 `sha256` 字段。§17.3 之后批量载荷的形状变了：逐枚的
     id 与 sha256 进了 `manifest.modules[]`（它们是 §16 那条闸的判据输入），顶层只留共享的
     pledge / nonce / coolapkUid / uploader / turnstile ——「一次投稿只有一个人、一个承诺、一枚口令」。
     sha256 没有从载荷里消失，它从「一枚一个顶层字段」变成「一整套 N 条声明」，而且比 v1 **更硬**：
     缺任何一枚的声明就干脆不发这个请求。v1 那回 ⑤-c 的「没传就回退用服务端自己算的」必须删干净
     （§16 第 1 句 + §18 那条新钉子：它一旦活过来，口令就退化成只绑模块 id，而现有测试一条都不红）。 */
  check(
    "提交载荷带上 pledge、nonce 与逐枚的整包 sha256（v2：sha256 在 manifest.modules[] 里，缺一枚就不发这个请求）",
    /form\.append\(\s*["']pledge["']/.test(apiSrc) &&
      /form\.append\(\s*["']nonce["']/.test(apiSrc) &&
      /form\.append\(\s*["']manifest["']/.test(apiSrc) &&
      /sha256:\s*String\(m\.sha256 \|\| ""\)\.trim\(\)\.toLowerCase\(\)/.test(apiSrc) &&
      /id:\s*String\(m\.id \|\| ""\)\.trim\(\)/.test(apiSrc) &&
      /const noSha = modules\.filter\(\(m\) => !SHA256_HEX_RE\.test\(String\(m\.sha256 \|\| ""\)\)\)/.test(apiSrc) &&
      /if \(noSha\.length\)/.test(apiSrc) &&
      apiSrc.includes('SHA256_HEX_RE = /^[0-9a-f]{64}$/')
  );
  // 派生串不发：前端算出来的那一份只用来显示，发过去等于让前端替后端定结论，
  // 也等于把「口令」这个本该由 Worker 重算的判据降级成一个自报字段。
  check(
    "载荷里不发派生出来的口令串（后端自己重算，前端只展示）",
    !/form\.append\(\s*["'](proof|proofString|proofText|proofPrefix)["']/.test(apiSrc)
  );

  /* -------------------------------------------- 口令的来源齐了才算「就绪」（状态措辞）
     口令行只在三个来源（nonce / id / 整包 sha256）都齐时才把串贴到屏幕上；少任何一个，屏幕上
     根本没有可抄进签名的东西。而全局约束不许前端为此加第二条闸 —— 判定在 Worker，按钮照常亮。
     这个夹缝里唯一能钉的就是状态描述：清单那条要说不清还差什么，底栏不许说「全部就绪，可以确认」。
     Task 10 的走查实测到过这个假现场：整包哈希还在算的时候门禁全绿、底栏写就绪、口令行是空的。
     下面两条故意分开放：一条钉「说的是实话」，一条钉「按钮没顺手变严」。后者不是形式主义 ——
     前端加闸会把判定从 Worker 挪回浏览器（那是另一种坏），而且它会伪装成「修好了这个诚实问题」。 */
  const gateBody = appSrc.slice(
    appSrc.indexOf("function gateItems()"),
    appSrc.indexOf("function refreshGate()")
  );
  const refreshBody = appSrc.slice(
    appSrc.indexOf("function refreshGate()"),
    appSrc.indexOf("\n}", appSrc.indexOf("function refreshGate()"))
  );
  /* 旧断言第二句钉的是 renderProof 里那一句 `if (!nonce || !id || !zipSha)`（v1：三个来源就是三个值）。
     v2 里「少一个来源」不再是少一个值，而是「这一整套里有任何一枚不齐」⇒ 同一件事在代码里长成两个分支：
     !nonce 或集合是空的 ⇒ 整格收起；集合里还差枚 ⇒ 宁可不说出一串（拿「齐了的那几枚」算一串，
     那一串对不上将要提交的那一套，用户抄进签名就是白改一次签名）。两句都还在，判据一个字没放宽。
     本机改写这条时实测出一个**真缺陷**（已修 app.js，不是改尺子放过它）：两枚模块 ID 相同时
     canonicalProofSet 直接抛，屏幕上那一格写的是「这一套现在算不出口令」，而 gateItems 的 shown
     只看「每一枚的字段齐不齐」—— 那一格没齐，底栏照样说「全部就绪，可以确认」。
     所以新增 `dupId` 这一条，并把 shown 与清单那句文案一起挂到它上面：屏幕上没有一串可抄的东西时，
     任何一处都不许自称就绪。这一条不许再放宽 —— 它守的就是这条钉子的原始事故（Task 10 走查那条假现场）。 */
  /* 串行解析链的两个链接都必须自带 catch（app.js 的 scheduleIntake 与 swapInto）。
     理由不是风格：`p = p.then(f)` 只要有一次 reject（包里读不出 module.prop、`POST /check`
     那一次网络抖动），这条链就**永久**是 rejected，之后每一次选包与换包都被静默跳过 ——
     界面上的表现正是「把包拖进去没反应」，而唯一的出路是刷新页面，页面上没有任何一句话说明过这件事。
     所以这条钉子同时钉四处：两处 catch、把失败写进 state 的那一格、以及门禁清单里那一条真的读它。 */
  check(
    "解析链两处链接都自带 catch，失败会写进 state 并进门禁清单（不许再有「拖进去没反应」这种静默）",
    /parseChain = parseChain\.then\(\(\) => intakeBatch\(files\)\)\.catch\(intakeFailed\)/.test(appSrc) &&
      /parseChain = parseChain\.then\(\(\) => swapRun\(card, file\)\)\.catch\(intakeFailed\)/.test(appSrc) &&
      /function intakeFailed\(e\)/.test(appSrc) &&
      /intakeError: ""/.test(appSrc) &&
      /\.\.\.\(state\.intakeError/.test(appSrc),
    "app.js 里这四格少任何一格，一次解析失败就会把整条队列永久打死"
  );

  /* 旧断言只认「屏幕上有没有一串可抄」。长效会话那一档（90 天免改签名）根本不生成 nonce，
     renderProof 把签名那一格整个收起 —— 于是「有没有串可抄」这个问题的答案必须换成
     「手里那张令牌还成不成立」，否则这一档永远自称「未就绪」，按钮永久禁用。
     判据仍然只有一份（sessionFor），不在这里另发明第二条。 */
  check(
    "口令行的来源齐了才算 shown（v2：整套每一枚的 id 与整包哈希 + 那一枚随机段；走长效会话时换成令牌成不成立；屏幕上没串可抄时不许自称就绪）",
    /Boolean\(state\.nonce && proofId && state\.zipSha\)/.test(gateBody) &&
      /const viaSession = sessionFor\(fieldValue\("coolapkUid"\)\);/.test(gateBody) &&
      /shown: viaSession/.test(gateBody) &&
      /&& targets\.length > 0 && incomplete\.length === 0 && !dupId/.test(gateBody) &&
      /const idsInSet = targets\.map\(\(c\) => cardValues\(c\)\.id\)\.filter\(Boolean\);/.test(gateBody) &&
      /if \(!nonce \|\| !set\.targets\.length\) \{/.test(appSrc) &&
      /if \(set\.incomplete\.length\) \{/.test(appSrc) &&
      painted(gateBody).includes("队列中有两个相同的模块 ID"),
    `shown 主式在=${/shown: Boolean\(state\.nonce && proofId && state\.zipSha\)/.test(gateBody)} 集合那一半=${/&& targets\.length > 0 && incomplete\.length === 0 && !dupId/.test(gateBody)} renderProof 两分支=${/if \(!nonce \|\| !set\.targets\.length\) \{/.test(appSrc) && /if \(set\.incomplete\.length\) \{/.test(appSrc)}`
  );
  check(
    "还差哪个来源就点名哪个：清单三条各说一种「口令还差」",
    ["签名缺少模块 ID", "签名缺少校验值", "签名缺少安装包"].every((k) => gateBody.includes(k)) &&
      !gateBody.includes("随机段已生成 —— 填上模块 ID"),
    "口令行的文案又回到先报「已生成」后报缺什么"
  );
  check(
    "底栏那句「全部就绪」由 shown 把关：有 ok 但未 shown 的行时不许说就绪；未核实身份时只引导核实身份",
    /i\.ok && i\.shown === false/.test(refreshBody) &&
      // 底栏分四档：未核实身份时直接说「上传前请先核实身份」并配「核实身份」按钮；
      // 核实后有待补项时点名那一项，末档才是「可以确认」。
      /const needAuth = syncDockAuth\(\);/.test(refreshBody) &&
      /needAuth\s*\?\s*"上传前请先核实身份"\s*:\s*blocking\s*\?\s*blocking\.text\s*:\s*"信息已填写，可以确认"/.test(refreshBody) &&
      /"核实酷安身份后即可继续填写与提交"/.test(refreshBody) &&
      /id="dock-auth" href="#\/identity"/.test(
        readFileSync(resolve(dirname(fileURLToPath(import.meta.url)), "../public/index.html"), "utf8")
      ),
    /blocking\s*\?\s*blocking\.text/.test(refreshBody) ? "还差项那一档没排在身份判断之后" : "底栏不再由身份/blocking 把关"
  );
  /* 旧断言说「ok 仍只看 state.nonce」。长效会话那一档不生成 nonce（它压根不需要签名），
     所以 ok 的来源变成两支：有令牌，或者有那一串。按钮那一半一个字没动 —— 仍然只看 ok，
     不许在这里长出第二个 disabled 条件（那才是第二道闸）。 */
  check(
    "这条诚实不许变成第二道闸：确认按钮的 enable 条件仍只看 ok，ok 只看「有令牌或有那一串」",
    /const ready = items\.every\(\(i\) => i\.ok\);/.test(refreshBody) &&
      /btn\.disabled = !ready/.test(refreshBody) &&
      /ok: viaSession \|\| Boolean\(state\.nonce\)/.test(gateBody) &&
      !/disabled = !(ready && state\.zipSha)/.test(refreshBody)
  );

  /* ------------------------ 派生值的来源一换，屏幕上那一串就得当场死（intake 那一路）
     上面几条钉的是「说了什么」，这一组钉的是「什么时候死的」。①②④ 全是顺序断言而不是抄整行字面量：
     注释重排、引号换样式都不该让钉子悄悄松开，而把顺序挪回 await 之后、或删掉一道比较，必须当场红。
     ③ 是反向的一条：修谎不许顺手变成前端第二道闸。
     ① 上一轮的修复（换包那一刻同步归零 + 立刻重画）此前一条都没钉着——fix1 报告 §6 第 2 条要的就是它。
     ② 这一轮的串行化：intake() 不串行，连着选 A、B 时两次解析重叠，而 state.zip 的赋值原先是无条件的；
        A 的解析晚到就会让 state.zip 指回 A 而 state.file 已是 B，于是 A 的摘要还能通过 digest 那侧
        的对象标识守卫贴到 B 上——同一类谎的另一条到达路径。 */
  const intakeAt = appSrc.indexOf("async function intake(");
  // intake() 里嵌套的 } 全部带缩进，第一个顶格的 } 就是函数结束（与上面 refreshBody 同一个取法）。
  const intakeSrc = intakeAt === -1 ? "" : appSrc.slice(intakeAt, appSrc.indexOf("\n}", intakeAt));
  const iAwait = intakeSrc.search(/\bawait\b/);
  // 第一个 await 之前那一段是同步跑完的：这一段之外用户看得见中间状态，那一串就必须已经死了。
  const intakeSync = iAwait > 0 ? intakeSrc.slice(0, iAwait) : "";
  const iFileSet = intakeSync.indexOf("state.file = file");
  const iShaClear = intakeSync.indexOf('state.zipSha = ""');
  check(
    "换包那一刻整包哈希当场归零：state.zipSha 的清空排在 state.file = file 之后、第一个 await 之前，且同一段里就重画口令行与门禁",
    iFileSet !== -1 &&
      iShaClear > iFileSet &&
      intakeSync.includes("renderProof()") &&
      intakeSync.includes("refreshGate()"),
    intakeSync
      ? `state.file=${iFileSet} / state.zipSha=${iShaClear} / await=${iAwait} / 同步段 ${intakeSync.length} 字符`
      : "切不出 intake() 第一个 await 之前的那一段"
  );
  /* intake() 里每一处 await 续点都得在**写 state 之前**再认一次 file 身份。下面两条按「离那次写入
     最近的一道比较」判，而不是数一共有几道 —— 删掉哪一道就红它管的那次写入，变异能逐条对上号。
     ② 第一个续点（读整包字节回来）：让 state.zip 指回旧包而 state.file 已是新包的那一次赋值。
     ④ 第二个续点（读 module.prop 回来）：第一道比较管不到它 —— 旧包解出的 prop 会盖掉新包
        预填的 id（applyProp 见 data-auto 就该覆盖），而 id 是口令的三个来源之一，于是「旧包的 id +
        新包的整包哈希」这一串会被真算出来、画上屏幕、装进载荷；这一次不只是显示，id 真的发出去了。 */
  const iZipSet = intakeSrc.search(/\n\s*state\.zip\s*=\s*\{/);
  const iReadAwait = intakeSrc.search(/\bawait\s+(?:[a-zA-Z_$][\w$]*\.)?readEntry/);
  const iPropWrite = intakeSrc.search(/state\.zip\.prop\s*=/);
  const guardIdx = [
    ...intakeSrc.matchAll(/(?:state\.file\s*!==\s*file|file\s*!==\s*state\.file)/g),
  ].map((m) => m.index);
  const guardBefore = (upto) => guardIdx.filter((i) => i < upto).pop();
  check(
    "第一个续点认 file 的对象身份：state.zip 的赋值之前最近的一道 state.file 比较，排在第一个 await 之后",
    iZipSet !== -1 && guardBefore(iZipSet) !== undefined && guardBefore(iZipSet) > iAwait,
    `await=${iAwait} / state.zip 赋值=${iZipSet} / 赋值前最近的比较=${guardBefore(iZipSet)} / 全部比较=${JSON.stringify(guardIdx)}`
  );
  check(
    "第二个续点再认一次：写 state.zip.prop 之前最近的一道 state.file 比较，排在 await readEntry 之后",
    iPropWrite !== -1 &&
      iReadAwait !== -1 &&
      guardBefore(iPropWrite) !== undefined &&
      guardBefore(iPropWrite) > iReadAwait,
    `await readEntry=${iReadAwait} / state.zip.prop=${iPropWrite} / 赋值前最近的比较=${guardBefore(iPropWrite)} / 全部比较=${JSON.stringify(guardIdx)}`
  );
  /* 这一轮修的是一句谎（屏幕上那串对不上要上传的字节），不是「前端该多拦一道」——判定在 Worker，
     前端加闸会把判据挪回浏览器，而且它会伪装成「已经把诚实问题修好了」。所以反向再钉一条：
     全站 .disabled 的赋值条件里不许出现口令的三个来源。length 先卡住，免得匹配不到任何东西时
     every() 空集为真、这条绿得毫无意义。 */
  const disabledRhs = [...appSrc.matchAll(/\.disabled\s*=\s*([^;\n]*)/g)].map((m) => m[1]);
  check(
    "归零与串行化没顺手变成第二道闸：任何 .disabled 的赋值条件里都没有整包哈希 / 随机段 / file / zip 这些前端状态",
    disabledRhs.length >= 3 &&
      disabledRhs.every((rhs) => !/zipSha|proofId|nonce|state\.file|state\.zip|buildProofString/.test(rhs)),
    disabledRhs.join("  |  ")
  );

  /* ----------------------------------------------- 口令烧掉的判据：码优先，文案兜底
     后端只改一句中文就能让前端静默停止重掷随机段（用户拿废串反复重试，永远撞同一句指控）。
     Worker 源码已回 code: 'proof_used'（contrib/worker/src/index.ts:2318 的 used-nonce 分支），
     这里钉「前端两条判据都在、且没把文案那条删掉」；码与后端的同值由下面 --require-backend
     那组跨仓库检查真跑 —— 本机走的是检查分支，不是 skip。 */
  check(
    "口令轮换的判据两条都在：code === 'proof_used' 优先，中文文案兜底",
    /backendCode\(err\) === "proof_used"/.test(appSrc) &&
      /NONCE_SPENT_RE\.test\(reason\)/.test(appSrc) &&
      /if \(proofWasSpent\(err, reason\)\)/.test(appSrc),
    "只剩文案时，后端改一次措辞就会静默停止轮换"
  );
  // 「读不出记录」那句是平台故障，不是「你用过了」——误判成烧掉会让用户白抄一次签名。
  // 轮换判据扩到码那一侧时最容易顺手把这两种混起来，所以把兜底文案的正反例都钉一遍。
  // 这里复写一份判据而不是 import app.js 的那份（app.js 一加载就要碰 DOM）：
  // 所以下面第一条先要求两边字面完全相同，否则「过了我的正反例」什么也没证明。
  const nonceSpentLiteral = /const NONCE_SPENT_RE = (\/.*\/[a-z]*);/.exec(appSrc)?.[1] ?? "";
  check(
    "兜底文案判据与本文件复写的那份同字面（app.js 里的 NONCE_SPENT_RE 不许偷偷换词）",
    nonceSpentLiteral === SPENT_TEXT_RE_FALLBACK.toString(),
    `app.js: ${nonceSpentLiteral}`
  );
  check(
    "平台侧「读不出本次上传的口令记录」不算口令烧掉（兜底判据只认那两种说法）",
    [
      "这个口令已经用过，请重新生成后再提交",
      // 第二支钉的是正则里的前向兼容钩子：Worker 今天没有任何可发的文案与之匹配（整个
      // worker/src 搜不到「可能已」「提交成功」）—— 这条正例证明钩子还挂着，不证明后端会发。
      // 客户端真正的「可能已提交」（网络失败/中断/读不懂应答）按判据刻意不轮换，归码那边兜底。
      "口令可能已提交成功，请刷新索引后确认",
    ].every((s) => SPENT_TEXT_RE_FALLBACK.test(s)) &&
      [
        // 9d66cd8 换掉旧文案「酷安核实没通过（口令记录读不出来）」后的现行句子（index.ts 的
        // KV 读失败分支原样，2026-10-21 站内语域改成「上传」之后一起跟着换）：失败的是自家记账，
        // 不是「你用过了」，绝不许触发轮换。
        "服务端读不出本次上传的口令记录（自家记账的 KV 没有应答），本次未提交 —— 请稍后重试",
        "酷安核实没通过（连接超时），本次未提交 —— 与你是不是本人无关，请稍后重试",
        "上传需要酷安等级 Lv2 及以上",
      ].every((s) => !SPENT_TEXT_RE_FALLBACK.test(s))
  );
  /* 界面上现在有两枚「勾」，分属两层时间效力，别再把它们混着数：
     - 身份页 = **账号级**三条承诺（90 天验一次，覆盖此后该账号提交的每一份），那一枚
       `#ck-pledge` 与 `/session/issue` 的 `pledge` 版本号一起存档；
     - 提交弹窗 = **这一次**的告知，只剩一枚 `#ck-confirm`。
     原来这里钉的是「四道勾全中」。改单勾后仍要钉两件事：
     ① 弹窗里真的只有一枚点得动的 checkbox —— 孤儿 label 会让文字还在、勾却点不动，
        而 app.js 里的按钮照常亮，等于**没人被要过确认**；
     ② 弹窗里不许再出现 `customize.sh` 那句自查建议（用户明确要求整句删掉，别又被人加回来）。 */
  const confirmSlice = (() => {
    const from = formHtml.indexOf('id="layer-confirm"');
    const to = formHtml.indexOf('id="layer-run"');
    return from < 0 ? "" : formHtml.slice(from, to > from ? to : formHtml.length);
  })();
  // checkbox 那侧按标签整取，不写死属性顺序与自闭合写法：钉的是「有一枚点得动的勾」，不是钉我排版。
  const confirmBoxes = [...confirmSlice.matchAll(/<input\b[^>]*>/g)]
    .map((m) => m[0])
    .filter((tag) => /type="checkbox"/.test(tag))
    .map((tag) => /\bid="([^"]+)"/.exec(tag)?.[1])
    .filter(Boolean);
  check(
    "确认弹窗只剩一枚勾（#ck-confirm），label 拴着它、文案是「这一次」的告知",
    confirmBoxes.length === 1 &&
      confirmBoxes[0] === "ck-confirm" &&
      /<label[^>]*for="ck-confirm"/.test(confirmSlice) &&
      /我已了解以上两项/.test(confirmSlice),
    `弹窗里 checkbox=${confirmBoxes.join(",") || "无"} / 有配对 label=${/<label[^>]*for="ck-confirm"/.test(confirmSlice)}`
  );
  check(
    "被删掉的那句自查建议没有回来：确认弹窗里不出现 customize.sh",
    !/customize\.sh/.test(confirmSlice),
    "确认弹窗里又出现了 customize.sh（用户要求整句删掉，不要留变体）"
  );
  check(
    "旧的四勾计数没有残留：不写「三项」「三道」，也不再说「四项全部勾上」「勾完四项」",
    // 「账号的三项承诺」是身份页那三条账号级承诺（真有三条），不是勾数 —— 禁的是拿数词去数勾。
    !/(三|四)[项道]勾/.test(formHtml) &&
      !/勾(完|满|上)\s*(三|四)[项道]/.test(formHtml) &&
      !formHtml.includes("三道") &&
      !/四项全部勾上/.test(formHtml) &&
      !/勾完四项/.test(appSrc) &&
      // 弹窗自己只说「以上两项」，也不许把身份页那三条搬进来重数一遍
      confirmSlice.includes("以上两项") &&
      !/以上三条/.test(confirmSlice)
  );
  /* 承诺的版本号与那段文案必须绑在一起。
     归档里那句「他接受过承诺」以后是要被人拿出来的，它的可辩护性全靠「pledge-v3 指的是哪段话」
     还答得出来：文案改了而版本号照旧，归档就写着「他接受过 pledge-v3」，而 pledge-v3 今天指的
     已经不是用户当时勾的那段话 —— 这一句就成了假话，且没有任何一处会报错。
     所以两条必须**同时**成立，缺一条就算红；版本字面量也在本文件里钉死一份，
     不让它靠「和 Worker 同值」那条跨仓库检查来兜 —— fork 里那条根本不跑。
     钉的是**身份页**那三条：账号级承诺上移之后，随 `/session/issue` 存档、能代表
     「他接受了什么」的只剩它；提交弹窗那一枚是逐次的告知，不承担版本语义。 */
  const identitySlice = (() => {
    const from = formHtml.indexOf('id="view-identity"');
    const to = formHtml.indexOf('id="view-records"');
    return from < 0 ? "" : formHtml.slice(from, to > from ? to : formHtml.length);
  })();
  const pledgeSent = /pledge:\s*["']([^"']+)["']/.exec(appSrc)?.[1] ?? "";
  check(
    "承诺版本字面量与身份页三条绑在一起：pledge-v3、「不窃取账号」、「承诺与账号一并存档」必须同时存在",
    pledgeSent === "pledge-v3" &&
      identitySlice.includes("不窃取账号") &&
      identitySlice.includes("承诺与账号一并存档"),
    `app.js 发的 pledge=${JSON.stringify(pledgeSent)}，身份页有「不窃取账号」=${identitySlice.includes("不窃取账号")}、有「承诺与账号一并存档」=${identitySlice.includes("承诺与账号一并存档")}`
  );
  /* 身份页那几句与 App 端 strings.xml 是同一份话（module_upload_identity_commit_title 等），
     两边一起改才叫「同一件事一个说法」。旧写法「上传人酷安等级 ≥ 2」把门槛说成**上传人的属性**，
     而这里要的是「点这颗按钮要什么」—— 两句话对不上时用户会去查错地方（去翻自己的等级页，
     而不是看这一段说明）。所以门槛统一成「需要酷安等级 Lv2 及以上」，旧写法整页不许残留。
     举报那半的「换一串签名」**留着**：那是用过即废的举报 nonce，必须能再生成。
     于是这条正反两侧都钉：身份段里没有「换一串」；整页也不再有不带「签名」二字的「换一串」，
     而「换一串签名」那一处还在 —— 少任何一侧，都等于悄悄把一半的入口换了名。
     标题在 2026-12 与 App 端对齐：App 的 module_upload_identity_commit_title 逐字就是这一句，
     以前两边各写各的（网页「将酷安签名临时改为以下内容」/ App「酷安签名临时改成下面这串」）。 */
  const commitTitle = "酷安签名临时改成下面这串";
  check(
    `身份页文案与 App 端同一句话：标题「${commitTitle}」、门槛「酷安账号需达到 Lv2 以上」，且这一段里不再有「换一串」`,
    identitySlice.includes(commitTitle) &&
      identitySlice.includes("酷安账号需达到") &&
      identitySlice.includes("Lv2 以上") &&
      !identitySlice.includes("换一串") &&
      !/换一串(?!签名)/.test(formHtml) &&
      // 旧版举报页那颗按钮叫「换一串签名」，这一版叫「更换签名串」：名字换了，入口还在。
      formHtml.includes("更换签名串") &&
      !formHtml.includes("上传人酷安等级"),
    `身份段：有标题=${identitySlice.includes(commitTitle)}、有 Lv2 门槛=${identitySlice.includes("Lv2 以上")}、含「换一串」=${identitySlice.includes("换一串")}；整页残留的无「签名」二字「换一串」=${/换一串(?!签名)/.test(formHtml)}`
  );
  /* 冷却门控：同一指纹（uid + commit）连续失败 30s / 60s / 120s / 之后 300s 封顶，成功清零。
     三件事必须同时钉住，少一条这道门都是装饰品：
       ① 落盘键名与档位（刷新就清零 ⇒ 拿同一对输入每三秒撞一次后端，额度照样烧光）；
       ② 指纹里**带 commit**（换 uid 或换一串都是另一个人/另一把钥匙，不该被上一轮连坐）；
       ③ 成功路径真的把计数清了（不清 ⇒ 一个月后第一次失败就吃 300s）。
     档位表写死在自检里是有意的：它一改就是「同一个输入要等更久」，属于对用户可见的承诺。 */
  check(
    "身份冷却这门闸：指纹 = uid + commit、档位 30/60/120/300、落盘键 sukisu.identity.cooldown、成功清零",
    appSrc.includes('IDENTITY_COOLDOWN_KEY = "sukisu.identity.cooldown"') &&
      appSrc.includes("IDENTITY_COOLDOWN_STEPS = [30, 60, 120, 300]") &&
      /function identityFingerprint\(uid, commit\)[\s\S]{0,400}?`\$\{u\}:\$\{c\}`/.test(appSrc) &&
      // 读回来的那份要真的按 fp / fails / until 三个字段判：判据是 cd.fp 比对与 cd.until 倒计时。
      /cd\.fp !== fp/.test(appSrc) &&
      /\(cd\.until - Date\.now\(\)\) \/ 1000/.test(appSrc) &&
      // 屏幕上的那句话（旧版是「请 N 秒后再试」，现在把秒数写在前面）
      appSrc.includes("${wait} 秒后可重试") &&
      (appSrc.match(/countIdentityFailure\(fp\)/g) || []).length >= 2 &&
      /saveIdentityCooldown\(null\)/.test(appSrc)
  );
  /* 「等级不足」是死局，不是「再试一次」能过的：服务端 code=level_too_low 时把 uid 记下来、
     锁住按钮，只有用户自己升完级点「我已升级，重新验证」才解除。
     为什么不自动解除：等级是**用户去酷安改**的外部状态，这里没有任何可信信号知道它变了；
     按时间自动解锁只会在还是 Lv1 时再吃一个 level_too_low，而每吃一次都烧一格额度。
     反过来，锁得没有出路也不行 —— 所以 #id-level-recheck 必须真的绑到一个清键的函数上，
     只把 hidden 一改就完事的「手动解除」是假的（点了没反应，用户只会连点）。
     另外 api.js 里那条 level_too_low 的中文条目也一起钉：后端回这个码时页面上得有一句人话。 */
  check(
    "等级不足的死局：code=level_too_low → 记 sukisu.identity.levelBlocked + 锁按钮 + 「我已升级，重新验证」手动解除（api.js 有人话条目）",
    appSrc.includes('IDENTITY_LEVEL_BLOCKED_KEY = "sukisu.identity.levelBlocked"') &&
      /err\.code === "level_too_low"/.test(appSrc) &&
      /markIdentityLevelBlocked\(uid\)/.test(appSrc) &&
      /recheck\.hidden = !blocked/.test(appSrc) &&
      /#id-level-recheck"\)[\s\S]{0,120}?clearIdentityLevelBlock\(\)/.test(appSrc) &&
      formHtml.includes('id="id-level-block"') &&
      formHtml.includes("请先将酷安等级提升至 Lv2 以上，再返回核实") &&
      formHtml.includes('id="id-level-recheck"') &&
      formHtml.includes("等级已提升，重新核实") &&
      /level_too_low:\s*\{\s*\n\s*owner:\s*["'](you|us|both)["']/.test(apiSrc)
  );
  check(
    "COOLAPK_VERIFY_REQUIRED 被彻底删除 —— 能关掉安全闸的开关本身就是洞",
    !configSrc.includes("COOLAPK_VERIFY_REQUIRED") &&
      !appSrc.includes("COOLAPK_VERIFY_REQUIRED") &&
      !apiSrc.includes("COOLAPK_VERIFY_REQUIRED") &&
      !readFileSync(resolve(dirname(fileURLToPath(import.meta.url)), "../README.md"), "utf8").includes("COOLAPK_VERIFY_REQUIRED")
  );

  /* =================== 多模块队列：一次填表、多枚排队、整套一次提交
     这一组守的始终是同一件事：「界面上的 N 与网络上的 N 是同一个 N」。变的是 N 落在哪：
     v1（§15 之前）口令 = sha256(模块id + 整包sha256) 前 8 位 + "-" + 6 位随机段，一枚一串，
     `used-nonce` 用过即废 ⇒ N 枚必然是 N 条串、N 次各自带凭据的 POST。
     v2（§15 拍板、§17 定线上契约）一串覆盖整套、恒 19 字符、与枚数无关，一次动作只有一个 POST
     带 N 个 zip + 一份 manifest + 那**一枚**共享的 nonce ⇒ 于是这个 N 同时是三样东西的 N：
     闸门与队列那句读数、口令绑的那个集合、manifest 里那几条与 file part 的个数。
     三处任何一处糊在一起（一个读数两套判据、被摘出去的枚还进口令集合、切卡把上一枚的来源带过去、
     顶层 part 的次序漂到 file part 之后），页面上都看不出来，坏的是投稿人烧掉的签名与限流格。
     下面每一条都留了一行「旧断言为什么不再适用」——没有那一行，下一轮没人分得出这是放宽还是修正。 */
  const submitAt = apiSrc.indexOf("export function submitContribution(");
  const submitBody = submitAt === -1 ? "" : apiSrc.slice(submitAt, apiSrc.indexOf("\n}", submitAt));
  // 字段名有两种写法都要认：字面量（"id"）与从 config 取的派生名（CONFIG.COOLAPK_UID_FIELD）——
  // 后者本来就只有一个定义处，不许在测试里再抄一份字符串，那正是这个站反对的做法。
  const sentFields = [...submitBody.matchAll(/form\.append\(\s*(?:"([^"]+)"|'([^']+)'|([A-Za-z_$][\w.]*))\s*,/g)]
    .map((m) => m[1] ?? m[2] ?? m[3]);
  const manifestBody = apiSrc.slice(
    apiSrc.indexOf("function buildManifest("),
    apiSrc.indexOf("\n}", apiSrc.indexOf("function buildManifest("))
  );
  /* 旧断言钉的是「一枚一个请求」那份逐枚字段集合：zip/id/name/version/versionCode/author/
     description/source/uploader/<UID字段>/sha256/pledge/nonce/<turnstile字段>。§17.1 之后
     「存在名为 manifest 的 text field ⇒ 走批量」，那八个逐枚字段搬进了 manifest.modules[]，
     顶层只剩五个共享字段 —— 一次投稿只有一个人、一个承诺、一枚口令（§17.3）。
     字段一个都没少发，只是换了住处，所以这里两头都钉：顶层 part 的**集合与次序**逐字，
     加上 manifest 里那八项的集合逐字。次序是新长出来的一条判据：§17.2 说 manifest 晚于
     第一个 file part 就是 400 manifest_late，而闸前移之后口令的输入来自这份声明 ——
     插入序漂到文件之后，整套会一发都发不出去。 */
  check(
    "提交请求的 part 集合与次序（§17.2 / §17.3 批量契约）：manifest 排在第一个 file part 之前，其后 uploader/<UID字段>/pledge/nonce/<turnstile字段>/session，最后 N 个 zip",
    submitAt !== -1 &&
      sentFields.join(",") ===
        [
          "manifest",
          "uploader",
          "CONFIG.COOLAPK_UID_FIELD",
          "pledge",
          "nonce",
          "CONFIG.TURNSTILE_FIELD",
          // 长效会话令牌（90 天免改签名）：走令牌来的这一笔不烧口令、也不用改签名。
          // 它必须也是顶层共享字段 —— 一整套一次动作只有一个人，令牌与口令同属那个人。
          "session",
          "zip",
        ].join(",") &&
      submitBody.indexOf('form.append("manifest"') !== -1 &&
      submitBody.indexOf('form.append("manifest"') < submitBody.indexOf('form.append("zip"') &&
      submitBody.indexOf('form.append("zip"') > submitBody.indexOf("CONFIG.TURNSTILE_FIELD") &&
      (submitBody.match(/form\.append\("zip"/g) || []).length === 1,
    `顶层 part=${sentFields.join(",")} manifest位置=${submitBody.indexOf('form.append("manifest"')} 第一个zip=${submitBody.indexOf('form.append("zip"')}`
  );
  // manifest 里那九项是 §17.3 的原文形状 + §1 的 repoUrl，也是 §16 那条闸的判据输入；多一项少一项都算两边形状不一。
  // 再往后是契约 §2 的两格作者主页：它们是**选填**，所以这里钉的是「有这两个键的位置」而不是「必定出现」——
  // 真形状（有才写、空则省略）下面那组按函数调用钉，不靠读源码。
  check(
    "manifest 的形状逐字对着 §17.3 + §1 + 契约 §2：version='batch-v1' + modules[] 里九项必有、两格作者主页选填，共享字段不在里面",
    /version: "batch-v1"/.test(manifestBody) &&
      [
        "id:",
        "sha256:",
        "name:",
        "version:",
        "versionCode:",
        "author:",
        "description:",
        "source:",
        "repoUrl:",
        "authorCoolapkUrl:",
        "authorGithubUrl:",
      ].every((k) => manifestBody.includes(k)) &&
      !/nonce|pledge|turnstile|coolapkUid|uploader/.test(manifestBody),
    manifestBody.slice(0, 60)
  );
  // 这条**不是**契约变更，是尺子指错了名字：函数从 submitModule 改叫 submitContribution，
  // 而它守的性质一个字节都没松 —— 加了任何一个自定义请求头，这个跨站 POST 就不再是
  // CORS 简单请求，浏览器会先发 preflight，而那个 OPTIONS 没人接得住（网关只放行 GET/POST），
  // 于是页面上一句「网络错误」，实际是请求根本没出去。判据只收紧不放宽：
  // 上面那条 submitAt !== -1 现在同时是这两条的前置，函数改名或整条被删都会当场红，不会退化成空断言。
  check(
    "提交仍然保持 CORS 简单请求：submitContribution 里一个 setRequestHeader 都不许加，发出去的是 FormData 本体",
    submitAt !== -1 && submitBody.length > 200 && !/setRequestHeader/.test(submitBody) && /xhr\.send\(form\)/.test(submitBody),
    `submitContribution 起点=${submitAt} 体长=${submitBody.length}`
  );

  /* =================== 来源 / 源码仓库（§4 那张清单的网页侧）
     这组只钉四件事，但每一件坏掉都在页面上看不出来：
     ① 两格至少一项 —— 都空才报一次，而且是「还没填」不是「填错了」；
     ② 来源不再是必填键 —— 留在必填数组里就会变成「填了仓库也拦」，二选一当场作废；
     ③ chip 三态互斥、证据块在没有仓库时只说一句老实话（不编造空白行）；
     ④ 提交清单里真的带上了 repoUrl，且预填只填空格、不覆盖用户已经写下的字。
     一律按函数体切片钉：同一句话在别处出现不该算这条通过。 */
  const gapsBody = appSrc.slice(
    appSrc.indexOf("function cardGaps("),
    appSrc.indexOf("\n}", appSrc.indexOf("function cardGaps("))
  );
  check(
    "cardGaps：「来源」与「源码仓库」二选一，都空才报一次",
    gapsBody.includes('if (!v.source && !v.repoUrl) gaps.push("来源或源码仓库");') &&
      gapsBody.includes('if (v.source && !normalizeCoolapkUrl(v.source)) gaps.push("来源必须是酷安链接");') &&
      gapsBody.includes('if (v.repoUrl && !normalizeRepoUrl(v.repoUrl)) gaps.push("源码地址格式不正确");'),
    gapsBody.slice(0, 80)
  );
  const requiredLine = appSrc.slice(
    appSrc.indexOf("const CARD_REQUIRED_KEYS"),
    appSrc.indexOf("\n", appSrc.indexOf("const CARD_REQUIRED_KEYS"))
  );
  check(
    "「来源」从必填数组里移出（否则填了仓库也照样拦）",
    requiredLine.includes('"versionCode"') && !requiredLine.includes("source"),
    requiredLine
  );
  const gateItemsBody = appSrc.slice(
    appSrc.indexOf("function gateItems()"),
    appSrc.indexOf("\n}", appSrc.indexOf("function gateItems()"))
  );
  check(
    "闸门里那条二选一的文案与契约原文一致，且形状错的两句话都在",
    gateItemsBody.includes("来源或源码仓库至少填写一项") &&
      gateItemsBody.includes("来源必须是酷安站内链接") &&
      gateItemsBody.includes("源码仓库必须写成 https://github.com/<owner>/<repo>"),
    gateItemsBody.slice(0, 80)
  );
  const payloadBody = appSrc.slice(
    appSrc.indexOf("function batchPayload("),
    appSrc.indexOf("\n}", appSrc.indexOf("function batchPayload("))
  );
  check(
    "提交清单里带 repoUrl（source 可空），两格都先过一遍归一化",
    payloadBody.includes("repoUrl: normalizeRepoUrl(v.repoUrl) || v.repoUrl") &&
      payloadBody.includes("source: normalizeCoolapkUrl(v.source) || v.source"),
    payloadBody.slice(0, 80)
  );
  const chipBody = appSrc.slice(
    appSrc.indexOf("function repoChip("),
    appSrc.indexOf("\n}", appSrc.indexOf("function repoChip("))
  );
  check(
    "列表 chip 单状态：无仓库不画；失效 / 未覆盖 / 开源三选一",
    chipBody.includes("if (!m.repoUrl) return null;") &&
      chipBody.includes("源码不匹配") &&
      chipBody.includes("未覆盖最新版本") &&
      chipBody.includes('"开源"') &&
    chipBody.slice(0, 80)
  );
  const evidenceBody = appSrc.slice(
    appSrc.indexOf("function repoEvidence("),
    appSrc.indexOf("\n}", appSrc.indexOf("function repoEvidence("))
  );
  check(
    "证据块：无仓库只说「作者未提供公开源码」，有仓库才画 tag / digest / 时间 / 复验",
    evidenceBody.includes('"源码信息"') &&
      evidenceBody.includes('"作者未提供公开源码"') &&
      evidenceBody.includes("hex.slice(0, 12)") &&
      evidenceBody.includes("checksums 分支") &&
      evidenceBody.includes("对应 Release") &&
      evidenceBody.includes("最近校验") &&
      evidenceBody.includes("复验状态"),
    evidenceBody.slice(0, 80)
  );
  const inheritBody = appSrc.slice(
    appSrc.indexOf("function inheritOrigin("),
    appSrc.indexOf("\n}", appSrc.indexOf("function inheritOrigin("))
  );
  check(
    "预填继承只填空格（不覆盖用户输入），并把「留空将沿用」挂出来",
    inheritBody.includes('for (const key of ["source", "repoUrl", "authorCoolapkUrl", "authorGithubUrl"])') &&
      inheritBody.includes("repoUrlFromUpdateJson(m.updateJson)") &&
      inheritBody.includes("if (!fromIndex || values[key]) continue;") &&
      appSrc.includes("该模块已绑定源码仓库，留空将沿用") &&
      appSrc.includes("该模块已登记作者主页，留空将沿用") &&
      // 2026-12-26 Task C：字段帮助行改名为 #repo-field-hint，#repo-hint 让给仓库导入块引导段。
      appSrc.includes('$("#repo-field-hint")') &&
      appSrc.includes('$("#author-hint")'),
    inheritBody.slice(0, 80)
  );
  const updateRepoBody = appSrc.slice(
    appSrc.indexOf("function inheritRepoFromUpdate("),
    appSrc.indexOf("\n}", appSrc.indexOf("function inheritRepoFromUpdate("))
  );
  const resetUpdateRepoBody = appSrc.slice(
    appSrc.indexOf("function resetUpdateRepo("),
    appSrc.indexOf("\n}", appSrc.indexOf("function resetUpdateRepo("))
  );
  check(
    "上传预填：module.prop 的更新地址能看出 GitHub 仓库时自动填入源码仓库（索引与用户输入优先，换包不残留）",
    updateRepoBody.includes("planInheritRepoFromUpdate({") &&
      updateRepoBody.includes("hasIndexRepo") &&
      resetUpdateRepoBody.includes("planResetUpdateRepo({") &&
      resetUpdateRepoBody.includes("delete card.values.repoUrl") &&
      appSrc.includes("resetUpdateRepo(card, prop.updateJson);") &&
      appSrc.includes("const updateRepo = inheritRepoFromUpdate(card, prop.updateJson);") &&
      appSrc.includes("已从更新地址推断源码仓库：") &&
      appSrc.includes("已根据模块的更新地址自动填入源码仓库"),
    updateRepoBody.slice(0, 80)
  );
  const repoInputAt = appSrc.indexOf('fieldEls.repoUrl.addEventListener("input"');
  const repoInputListener = repoInputAt === -1 ? "" : appSrc.slice(repoInputAt, appSrc.indexOf("});", repoInputAt));
  check(
    "仓库格手改即清除自动标记（data-auto / card.auto.repoUrl / card.repoFromUpdate），程序预填不触发",
    repoInputListener.includes("clearRepoAutoMark(card)") &&
      repoInputListener.includes("delete el.dataset.auto") &&
      repoInputListener.includes("activeCard()"),
    repoInputListener.slice(0, 80)
  );
  const paintBundle = appSrc.slice(
    appSrc.indexOf("function paintFieldErrors("),
    appSrc.indexOf("\n}", appSrc.indexOf("function paintFieldErrors("))
  );
  const urlTable = appSrc.slice(
    appSrc.indexOf("const OPTIONAL_URL_FIELDS"),
    appSrc.indexOf("\n};", appSrc.indexOf("const OPTIONAL_URL_FIELDS"))
  );
  check(
    "四格「选填形状」共用一张表（来源/仓库/两个作者主页），红字与闸门不会各判一套",
    urlTable.includes("source: normalizeCoolapkUrl") &&
      urlTable.includes("repoUrl: normalizeRepoUrl") &&
      urlTable.includes("authorCoolapkUrl: normalizeCoolapkUserUrl") &&
      urlTable.includes("authorGithubUrl: normalizeGithubUserUrl") &&
      paintBundle.includes("for (const [key, normalize] of Object.entries(OPTIONAL_URL_FIELDS))") &&
      paintBundle.includes('$("#src-err")') &&
      paintBundle.includes("is-on"),
    paintBundle.slice(0, 80)
  );
  const appHtml = readFileSync(resolve(dirname(fileURLToPath(import.meta.url)), "../public/index.html"), "utf8");
  const sourceInput = /<input[^>]*id="f-source"[^>]*>/.exec(appHtml)?.[0] || "";
  const repoInput = /<input[^>]*id="f-repo"[^>]*>/.exec(appHtml)?.[0] || "";
  check(
    "03 面板：来源那格不再 required，仓库那格与它同一套 data-k，两条错误提示各就各位",
    sourceInput !== "" &&
      !/required/.test(sourceInput) &&
      /data-k="source"/.test(sourceInput) &&
      /data-k="repoUrl"/.test(repoInput) &&
      appHtml.includes('id="src-err"') &&
      // 字段帮助行改名 #repo-field-hint；#repo-hint 现在属于顶部仓库导入块（见 Task C 断言组）。
      appHtml.includes('id="repo-field-hint"') &&
      !/id="repo-hint"[^>]*hidden/.test(appHtml),
    `source=${sourceInput.slice(0, 60)} repo=${repoInput.slice(0, 60)}`
  );

  /* =================== 作者主页（契约 §2 / §3 / §6）
     这一格与「来源」的根本差别：链接是谁说了算。来源是上传人指认这个包从哪来，作者主页是上传人
     替另一个人做的声明 —— 所以它一律标「未验证」，而且**只在归一之后**才可能变成 href。
     钉三类：归一函数认什么；空值怎么落进载荷（空=没说，不是=要清空）；没有链接时列表画不画壳。 */
  const { normalizeCoolapkUserUrl, normalizeGithubUserUrl, uploaderCoolapkUrl, buildManifest } = await import(
    "../public/scripts/api.js"
  );
  check(
    "作者酷安主页：四种写法归一成同一串；帖子链接 / 子域 / 查询串 / 位数不对一律拒绝",
    normalizeCoolapkUserUrl("https://www.coolapk.com/u/123456") === "https://www.coolapk.com/u/123456" &&
      normalizeCoolapkUserUrl("http://coolapk.com/u/123456") === "https://www.coolapk.com/u/123456" &&
      normalizeCoolapkUserUrl("www.coolapk.com/u/123456") === "https://www.coolapk.com/u/123456" &&
      normalizeCoolapkUserUrl("coolapk.com/u/123456/") === "https://www.coolapk.com/u/123456" &&
      normalizeCoolapkUserUrl("https://www.coolapk.com/feed/65432100") === "" &&
      normalizeCoolapkUserUrl("https://m.coolapk.com/u/123456") === "" &&
      normalizeCoolapkUserUrl("https://www.coolapk.com/u/123456?from=share") === "" &&
      normalizeCoolapkUserUrl("https://www.coolapk.com/u/123") === "" &&
      normalizeCoolapkUserUrl("https://www.coolapk.com/u/123456/pic") === "" &&
      normalizeCoolapkUserUrl("   ") === "",
    normalizeCoolapkUserUrl("www.coolapk.com/u/123456")
  );
  check(
    "作者 GitHub 主页：账号这一层才认；仓库 / www 子域 / 保留字 / 连字符位置不对一律拒绝",
    normalizeGithubUserUrl("https://github.com/octocat") === "https://github.com/octocat" &&
      normalizeGithubUserUrl("http://github.com/OctoCat/") === "https://github.com/OctoCat" &&
      normalizeGithubUserUrl("github.com/octocat") === "https://github.com/octocat" &&
      normalizeGithubUserUrl("https://github.com/octocat/KernelSU") === "" &&
      normalizeGithubUserUrl("https://www.github.com/octocat") === "" &&
      normalizeGithubUserUrl("https://github.com/octocat?tab=repositories") === "" &&
      normalizeGithubUserUrl("https://github.com/-octocat") === "" &&
      normalizeGithubUserUrl("https://github.com/octo--cat") === "" &&
      normalizeGithubUserUrl("https://github.com/settings") === "" &&
      normalizeGithubUserUrl("https://github.com/octocat.git") === "" &&
      normalizeGithubUserUrl("") === "",
    normalizeGithubUserUrl("github.com/octocat")
  );
  check(
    "上传人主页由 coolapkUid 现拼：4–12 位数字才有链接，别的一律不编",
    uploaderCoolapkUrl("123456") === "https://www.coolapk.com/u/123456" &&
      uploaderCoolapkUrl(" 123456 ") === "https://www.coolapk.com/u/123456" &&
      uploaderCoolapkUrl("123") === "" &&
      uploaderCoolapkUrl("1234567890123") === "" &&
      uploaderCoolapkUrl("27a1460") === "" &&
      uploaderCoolapkUrl("") === ""
  );
  const authorlessModule = {
    id: "m",
    sha256: "0".repeat(64),
    name: "模块",
    version: "v1",
    versionCode: 1,
    author: "作者",
    description: "",
    source: "",
    repoUrl: "",
  };
  const manifestPlain = JSON.parse(buildManifest([authorlessModule]));
  const manifestWithLinks = JSON.parse(
    buildManifest([
      {
        ...authorlessModule,
        authorCoolapkUrl: "https://www.coolapk.com/u/999999",
        authorGithubUrl: "https://github.com/octocat",
      },
    ])
  );
  check(
    "manifest 里作者主页「有才写」：两格都空就不带这两个键 —— 空串会被读成「请他清空」",
    !("authorCoolapkUrl" in manifestPlain.modules[0]) &&
      !("authorGithubUrl" in manifestPlain.modules[0]) &&
      manifestWithLinks.modules[0].authorCoolapkUrl === "https://www.coolapk.com/u/999999" &&
      manifestWithLinks.modules[0].authorGithubUrl === "https://github.com/octocat"
  );
  const whoBody = appSrc.slice(appSrc.indexOf("function whoRow("), appSrc.indexOf("\n}", appSrc.indexOf("function whoRow(")));
  const homepageBody = appSrc.slice(
    appSrc.indexOf("function authorHomepage("),
    appSrc.indexOf("\n}", appSrc.indexOf("function authorHomepage("))
  );
  const modRowBody = appSrc.slice(appSrc.indexOf("function modRow("), appSrc.indexOf("\n}", appSrc.indexOf("function modRow(")));
  const modMenuBody = appSrc.slice(
    appSrc.indexOf("function modMenu("),
    appSrc.indexOf("\n}", appSrc.indexOf("function modMenu("))
  );
  const autoCheckChipBody = appSrc.slice(
    appSrc.indexOf("function autoCheckChip("),
    appSrc.indexOf("\n}", appSrc.indexOf("function autoCheckChip("))
  );
  check(
    "列表行两个身份：作者拆成酷安/GitHub 两条链接，上传者有 UID 才有链接，声明链接一律标「未核实」",
    whoBody.includes("作者：") &&
      whoBody.includes('"上传者"') &&
      whoBody.includes('"未核实"') &&
      whoBody.includes("authorHomepage(m)") &&
      whoBody.includes("uploaderCoolapkUrl(m.coolapkUid)") &&
      whoBody.includes("safeUrl(") &&
      whoBody.includes("if (!name && !link) return null;") &&
      whoBody.includes("酷安@") &&
      whoBody.includes("GitHub@") &&
      homepageBody.includes("normalizeCoolapkUserUrl(m.authorCoolapkUrl)") &&
      homepageBody.includes("normalizeGithubUserUrl(m.authorGithubUrl)"),
    whoBody.slice(0, 80)
  );
  check(
    "作者主页不再单开一块：两平台链接并进署名行；「更多」只留详情与举报，自动检查改由标签浮层承载",
    !appSrc.includes("作者主页（由上传者代填，未核实）") &&
      !appSrc.includes("function authorEvidence(") &&
      modRowBody.includes("whoRow(m)") &&
      modRowBody.includes("modMenu(m, latest)") &&
      !modRowBody.includes("authorEvidence(m)") &&
      !modRowBody.includes("by ${m.author}") &&
      !modMenuBody.includes("repoEvidence(m)") &&
      !modMenuBody.includes("autoCheckBlock(m)") &&
      modMenuBody.includes('"查看模块详情"') &&
      modMenuBody.includes("举报该模块") &&
      autoCheckChipBody.includes('node("details", "mod__ac")') &&
      autoCheckChipBody.includes('node("div", "mod__ac-menu")') &&
      autoCheckChipBody.includes("autoCheckBlock(m)"),
    modRowBody.slice(0, 80)
  );
  const authorCoolapkInput = /<input[^>]*id="f-author-coolapk"[^>]*>/.exec(appHtml)?.[0] || "";
  const authorGithubInput = /<input[^>]*id="f-author-github"[^>]*>/.exec(appHtml)?.[0] || "";
  check(
    "作者主页两格是选填（不带 required）、data-k 与载荷同名，标签与错误位都在",
    authorCoolapkInput !== "" &&
      !/required/.test(authorCoolapkInput) &&
      /data-k="authorCoolapkUrl"/.test(authorCoolapkInput) &&
      /data-k="authorGithubUrl"/.test(authorGithubInput) &&
      appHtml.includes('id="author-hint"') &&
      appHtml.includes('data-err="authorCoolapkUrl"') &&
      appHtml.includes('data-err="authorGithubUrl"') &&
      appHtml.includes("作者酷安主页") &&
      appHtml.includes("作者 GitHub 主页"),
    `coolapk=${authorCoolapkInput.slice(0, 60)} github=${authorGithubInput.slice(0, 60)}`
  );
  check(
    "列表那行的样式真的存在（不是只有 JS 建了类名）",
    /\.mod__who\b/.test(panelCss) && /\.mod__who-tag\b/.test(panelCss) && /\.mod__who-a:hover\b/.test(panelCss)
  );
  check(
    "cardGaps：两格作者主页填了就必须是个人主页的形状，空着不进 gap",
    gapsBody.includes(
      'if (v.authorCoolapkUrl && !normalizeCoolapkUserUrl(v.authorCoolapkUrl)) gaps.push("酷安主页必须是个人主页");'
    ) &&
      gapsBody.includes(
        'if (v.authorGithubUrl && !normalizeGithubUserUrl(v.authorGithubUrl)) gaps.push("GitHub 主页必须是个人主页");'
      ),
    gapsBody.slice(0, 80)
  );
  const authorHintBody = appSrc.slice(
    appSrc.indexOf("function paintAuthorHint("),
    appSrc.indexOf("\n}", appSrc.indexOf("function paintAuthorHint("))
  );
  check(
    "「留空将沿用」只在真能沿用时才说：提示与预填共用同一份归一函数，脏数据不会先承诺再食言",
    authorHintBody.includes("normalizeCoolapkUserUrl(m.authorCoolapkUrl)") &&
      authorHintBody.includes("normalizeGithubUserUrl(m.authorGithubUrl)") &&
      inheritBody.includes(
        "INHERIT_NORMALIZED[key] ? INHERIT_NORMALIZED[key](rawFromIndex) : rawFromIndex"
      ) &&
      appSrc.includes("const INHERIT_NORMALIZED = {") &&
      appSrc.includes("authorCoolapkUrl: normalizeCoolapkUserUrl") &&
      appSrc.includes("authorGithubUrl: normalizeGithubUserUrl"),
    authorHintBody.slice(0, 80)
  );

  // 「本次要投 N 枚」这句话与队列读数是两份判据的话迟早会漂 —— 所以钉死它们同源。
  const targetsBody = appSrc.slice(
    appSrc.indexOf("function submitTargets()"),
    appSrc.indexOf("\n}", appSrc.indexOf("function submitTargets()"))
  );
  const readoutBody = appSrc.slice(
    appSrc.indexOf("function paintQueueReadout()"),
    appSrc.indexOf("\n}", appSrc.indexOf("function paintQueueReadout()"))
  );
  const refreshBody2 = appSrc.slice(
    appSrc.indexOf("function refreshGate()"),
    appSrc.indexOf("\n}", appSrc.indexOf("function refreshGate()"))
  );
  // 口令那一套的来源函数（挪到这里是因为下面两条都要按函数体切，而不是在全文件里找同一句话：
  // 「for (const card of submitTargets())」在别处出现不该算这条通过）。
  const targetsFn = appSrc.slice(
    appSrc.indexOf("function proofTargets()"),
    appSrc.indexOf("\n}", appSrc.indexOf("function proofTargets()"))
  );
  /* 这条守的性质没变，而且比 v1 更要紧：批量之后「界面上的 N」同时是三样东西的 N ——
     闸门清单那句读数、口令绑的那个集合、manifest 里那几条与 file part 的个数。
     v1 时 N 只影响一句话，v2 时 N 漂一枚就是一串对不上要提交那一套的口令。
     旧断言里改了两条子判据：① `submitTargets` 的形参从 card 改成了 c（箭头函数的变量名，
     不是判据），这里按新名字逐字钉住它仍然过 isRecorded，并且多钉一条 —— 批量之后还得多摘
     一类「已经拿到回执的枚」（card.ack），同一套连发两次服务端会回口令已用过；
     ② `submitTargets().filter((c) => c !== card).length` 是逐枚提交那一版里「还剩几枚」那个读数，
     整套一次提交之后这个数没有意义了（不存在按枚剩余），所以换成同一判据必须喂给
     paintQueueReadout / batchPayload / proofTargets 这三处 —— 少喂一处就是那一处在自己数 N。 */
  check(
    "闸门清单里那句「本次要上传 N 枚」与队列读数、载荷、口令集合同用一个 submitTargets()：读数与真提交的枚数不会漂",
    /const n = submitTargets\(\)\.length;/.test(gateBody) &&
      /const targets = submitTargets\(\);/.test(readoutBody) &&
      /const targets = submitTargets\(\);/.test(batchPayloadSrc) &&
      /for \(const card of submitTargets\(\)\)/.test(targetsFn) &&
      /c\.file && !isRecorded\(c\) && !c\.ack/.test(targetsBody) &&
      /const isRecorded = \(card\) => checkOf\(card\) === "recorded";/.test(appSrc) &&
      (appSrc.match(/submitTargets\(\)/g) || []).length >= 5,
    `submitTargets 体=${targetsBody.slice(0, 90)}…`
  );
  /* 旧断言（v1，逐枚那一版）要求 proofTargets 里自己再 `if (isRecorded(card)) continue;` 一遍，
     因为那时口令是一枚一串、摘出去的那一枚会单独生成一条没人能用的串。
     v2 之后一串覆盖整套 ⇒ 「那一枚不生成口令」这句话本身不成立了 —— 等价的要求变成：
     **摘出去的那一枚不许进口令绑的那个集合**（多一枚少一枚都是另一个前缀，§15/§16），
     而且屏幕上那一串必须说得出它不含谁。旧那份在循环里重写的第二道 filter 反而是要不得的：
     两处判据迟早漂成「清单说 3 枚、口令按 4 枚算」。所以这里钉的是同源（走 submitTargets）
     + 那一格点名不含谁，一条判据都不减。 */
  check(
    "被 recorded 摘出去的那一枚不进口令绑的那个集合：口令那一串与提交用同一个 submitTargets() 判据，并在屏幕上点名它不含谁",
    /for \(const card of submitTargets\(\)\)/.test(targetsFn) &&
      /!isRecorded\(c\)/.test(targetsBody) &&
      /const rec = state\.cards\.filter\(\(c\) => isRecorded\(c\)\);[\s\S]{0,200}不包含：/.test(appSrc) &&
      /const zipSha = live \? state\.zipSha : card\.zipSha;/.test(appSrc),
    `proofTargets 起点=${appSrc.indexOf("function proofTargets()")} roster那一句在=${/不包含：/.test(appSrc)}`
  );
  /* 旧的两条字面量（「不算在本次投稿里」「口令不生成，签名里不用抄它」）是逐枚提交那一版的说法：
     那时摘出一枚只是少发一个请求。v2 摘出一枚会**换掉屏幕上那一串口令**（集合变了前缀就变了），
     所以这一句要说的三件事也换了：点名是哪一枚、它不进 manifest、剩下那几枚算出来的才是新的一串。
     措辞的边界按 §17.6 与本轮的实测说真话，一条都不许多：公开索引里没有上传者 UID ⇒ 分不清是谁上传的；
     还在 pending/ 里的同 id 今天查不到 ⇒ 那一档这一轮拦不住。这两句必须留在那一行里，
     否则「已被上传过」这五个字会被读成「有人证明了我不是第一个投的」——那不是这台闸能说的话。
     现行那一行把「不进 manifest」说成「已从本次上传移除」，并且把「签名那一串按剩下的算」说成
     「签名将按剩余 N 个模块重新计算（移除前填入的签名需要再次填写）」—— 后者比 v1 那句更硬；
     manifest 侧的排除仍由上面那条 submitTargets 同源判据钉着，这里不减一条判据。 */
  const recordedLine = painted(
    gateBody.slice(gateBody.indexOf("if (recorded.length)"), gateBody.indexOf("if (state.cards.length > 1)"))
  );
  check(
    "已收录那一档拦下来时闸门点的是那一枚、说的是这个 ID 已被上传过：那条行写在 gateItems 里，并说清它分不清谁上传的",
    recordedLine.includes("该 ID 已有上传记录") &&
      recordedLine.includes("已从本次上传移除") &&
      recordedLine.includes("签名将按剩余") &&
      recordedLine.includes("个模块重新计算") &&
      recordedLine.includes("移除前填入的签名需要再次填写") &&
      recordedLine.includes("无法确认上传者") &&
      recordedLine.includes("无法查到仍在审核的记录") &&
      /namesOf\(recorded\)/.test(recordedLine),
    `那一段剥掉注释之后=${recordedLine.slice(0, 80).replace(/\s+/g, " ") || "(切不到)"}`
  );
  /* 「已收录」那一格不许挡住剩下的几枚 —— 这是用户给这条拦截的原话（「不再参与接下来的步骤」），
     不是「把整套扣下来」。而 ready 的唯一判据是 items.every(i => i.ok)：那一格写成 ok:false
     就和它自己那句「已摘出、不进这次提交」互相打脸（一枚老模块挡住了整套）。
     用 painted() 而不是裸 appSrc：那一格上方的注释里就出现着 `ok:false` 这四个字符，
     拿源码当尺子会把这条负断言变成永远红 / 永远绿两种假话之一。
     三处同时钉：items 那一格、refreshGate 的第三档映射、panel.css 真给了它一档 ——
     少钉一处，将来就能在一处悄悄退回去。 */
  const recordedBlock = painted(
    gateBody.slice(gateBody.indexOf("if (recorded.length)"), gateBody.indexOf("if (state.cards.length > 1)"))
  );
  const cssGate = readFileSync(
    resolve(dirname(fileURLToPath(import.meta.url)), "../public/styles/panel.css"), "utf8"
  );
  check(
    "已收录那一格不拦整套提交：ok 为真、走 note 第三档，CSS 也真给了它一档（黄点，既不是 ✓ 也不是 ✗）",
    /ok: true,\s*note: true,/.test(recordedBlock) &&
      !/ok: false/.test(recordedBlock) &&
      /const cls = item\.note \? "note" : item\.ok \? "pass" : "";/.test(appSrc) &&
      /\.gate li\.note::before \{[\s\S]{0,120}?"!"/.test(cssGate) &&
      /\.gate li\.note::before \{[\s\S]{0,140}?var\(--amber\)/.test(cssGate),
    `那一格剥注释后=${recordedBlock.slice(0, 60).replace(/\s+/g, " ") || "(切不到)"} cls=${/item\.note \? "note"/.test(appSrc)} css=${/\.gate li\.note/.test(cssGate)}`
  );
  /* 这条整句作废于 §15「不能只做前端」那一段：一串口令只有在**一个请求带整套**时语义才干净。
     仍是 N 次 POST 的话，要么第一次就把这串烧掉（后 N-1 次全被判口令已用过），要么把记账
     降成一枚一次 —— 那攻击者读到串后可以逐枚预占。所以「按枚走」不是被放宽了，是被反过来了：
     现在钉的是「一次动作恰好一个 POST、整套一起走」，并且把「出现第二个 await submitContribution(
     就要先说清它凭什么能连着发」这条原始追问原样搬过来 —— 判据的强度没降。
     应答那一半按 §17.5 的形状钉：{ ok, pr, modules[] }，整套一个结论 + 逐枚明细。 */
  check(
    "提交是整套走的：一次动作只发一个 POST，带那一份共用的 nonce 与逐枚声明的 sha256；出现第二个 await submitContribution( 就要先说清它凭什么能连着发",
    /async function uploadBatch\(\)/.test(appSrc) &&
      /const \{ pr, modules, session \} = await submitContribution\(payload, \{/.test(appSrc) &&
      (appSrc.match(/await submitContribution\(/g) || []).length === 1 &&
      /nonce: state\.nonce,/.test(batchPayloadSrc) &&
      /sha256: card\.zipSha,/.test(batchPayloadSrc) &&
      !/await submitModule\(/.test(appSrc) &&
      !/nonce: card\.nonce,/.test(appSrc),
    `await submitContribution 次数=${(appSrc.match(/await submitContribution\(/g) || []).length}`
  );

  // 派生值绑死来源：这一枚的口令换了 id 或换了包就必须当场死（站里踩过三次的那件事）。
  const renderProofFn = appSrc.slice(
    appSrc.indexOf("async function renderProof()"),
    appSrc.indexOf("\n}", appSrc.indexOf("async function renderProof()"))
  );
  /* 旧断言的四条子判据全是 v1 逐枚那一版的形状：每一枚自己那一行有一个 (id, zipSha, nonce)，
     少任何一个就 `continue` 跳过那一行，来源在 await 期间动过就 return 不贴那一行。
     v2 之后随机段不再是「每一枚一份」而是一次投稿一份，那一行也不再是 N 行而是 1 行覆盖整套
     ⇒ 前两条的等价物搬进了 setSources()：判「这一套齐不齐」而不是判「这一枚齐不齐」，
     少任何一枚的 id 或整包哈希就没有串（拿齐了的那几枚算一串是有害的：那一串对不上要提交的那一套）。
     后两条守的东西一个字没动 —— 那就是这条钉子的原始目的：await 期间来源动过（改 id、换包、
     重掷随机段、摘进/摘出一枚）就不许把上一串贴上去。现在它比较的是整套：nonce + 枚数 +
     逐枚的 id 与 zipSha，一条都比 v1 那三条多而不是少。 */
  check(
    "口令那一串按整套的来源现算（不缓存串），await 期间集合或随机段动过就不许贴：少一枚 id / 少一枚整包哈希就没有串",
    /incomplete: targets\.filter\(\(t\) => !t\.id \|\| !SHA256_HEX_RE\.test\(String\(t\.zipSha \|\| ""\)\)\)/.test(appSrc) &&
      /text = await buildProofStringV2\(set\.items, nonce\);/.test(renderProofFn) &&
      /const now = setSources\(\);/.test(renderProofFn) &&
      /state\.nonce !== nonce \|\|[\s\S]{0,120}now\.targets\.length !== set\.targets\.length/.test(renderProofFn) &&
      /it\.id !== set\.items\[i\]\.id \|\| it\.zipSha !== set\.items\[i\]\.zipSha/.test(renderProofFn) &&
      !/buildProofString\(id, zipSha, nonce\)/.test(appSrc),
    renderProofFn.slice(0, 80)
  );
  check(
    "查重结论绑死 (id, versionCode)：checkOf 现算比较，id 改一下结论就当场上真",
    /function checkOf\(card\)/.test(appSrc) &&
      /card\.checkKey === checkKeyOf\(v\.id, v\.versionCode\)/.test(appSrc) &&
      /function invalidateCheck\(card\)/.test(appSrc)
  );
  check(
    "id / versionCode 的第一下 input 就先作废旧结论，再排下一次查询（顺序反了就是屏幕上那句假话）",
    /fieldEls\[key\]\.addEventListener\("input", \(\) => \{[\s\S]{0,200}?invalidateCheck\(card\);[\s\S]{0,120}?scheduleCheck\(card\);/.test(appSrc)
  );
  // 口令那一行也必须「第一下就死」：等 await 回来再换串的那几十毫秒，屏幕上挂的还是上一串
  // —— 而那一串属于已经不存在的组合。所以清行排在 await **之前**（顺序断言，不是数出现次数）。
  const renderProofSrc = appSrc.slice(
    appSrc.indexOf("async function renderProof()"),
    appSrc.indexOf("\n}", appSrc.indexOf("async function renderProof()"))
  );
  /* 这条是本轮唯一「看着像前端把清理逻辑写丢了」的一条，实测结论是：**清理没丢，是尺子的模式没了**。
     旧模式找的是 `await Promise.all` —— 那是逐枚那一版并发算 N 串口令的那一次 await；
     v2 只算一串，那一处换成 `await buildProofStringV2(...)`，于是 indexOf 回 -1，
     读数「await=-1」看着像整个等待点消失了。这里把模式改成「renderProof 里第一个真 await」，
     并且不许再用 `\bawait\b` 那种一抓就中的写法：函数里两处中文注释（「不等下面 await 回来换串」
     「来源在 await 期间动过」）都先于真正的续点出现，用它量出来的顺序是假的。
     判据本身一条都不放宽 —— 「派生值必须绑死来源输入、来源一换那一行当场不许再贴」是安全性质：
     屏幕上挂着一串属于上一个集合的口令，用户抄进签名，烧的是一次签名修改机会加一格限流。
     后半段换成 v2 的那一份身份：data-src 记的是「整套的规范串 + 那枚随机段」，
     形状算不出规范串时（同一个 id 出现两次）记的是那个不可能等于任何合法来源的哨兵值 ——
     于是那一行一定被抹掉，屏幕上不会留一串属于别的集合的口令。这条比 v1 更硬，不是更松。 */
  const killAt = renderProofSrc.indexOf("killStaleProofRows();");
  const killAwait = renderProofSrc.search(/\bawait\s+[A-Za-z_$(]/);
  check(
    "口令行按 data-src 记住自己是按哪一套算的，集合或随机段一换当场抹掉那一行（清行排在第一个真 await 之前）",
    killAt !== -1 &&
      killAwait !== -1 &&
      killAt < killAwait &&
      /row\.dataset\.src = text \? setFingerprint\(set\.items, state\.nonce\)/.test(appSrc) &&
      /function setFingerprint\(items, nonce\)[\s\S]{0,300}?return proofSrc\(canonicalProofSet\(items\), nonce\)/.test(appSrc) &&
      /if \(String\(row\.dataset\.src \|\| ""\) !== src\) row\.remove\(\);/.test(appSrc) &&
      /set\.incomplete\.length \? "[^"]*invalid[^"]*" : setFingerprint\(set\.items, state\.nonce\)/.test(appSrc) &&
      /return "[^"]*invalid[^"]*";/.test(appSrc.slice(appSrc.indexOf("function setFingerprint"), appSrc.indexOf("function killStaleProofRows"))),
    `清行=${killAt} / 第一个真 await=${killAwait} / 记身份=${/row\.dataset\.src = text \? setFingerprint/.test(appSrc)}`
  );
  check(
    "后台那一枚被 /check 判成 recorded 时，它的口令行同样当场消失（setCheck 不加分支就重画列表）",
    /function setCheck\(card, status, key, why\)[\s\S]{0,700}?\n\s*renderProof\(\);/.test(appSrc)
  );

  // 两枚之间不许互相串数据：切卡要先写回旧卡、再装新卡。
  const selectBody = appSrc.slice(
    appSrc.indexOf("function selectCardNow(key)"),
    appSrc.indexOf("\n}", appSrc.indexOf("function selectCardNow(key)"))
  );
  check(
    "点队列切卡：先 commitView() 写回正在编辑的那一枚，再 applyView 装新的（用户已输入的内容不许丢）",
    /commitView\(\);/.test(selectBody) && /applyView\(card\);/.test(selectBody) && /state\.active = /.test(selectBody)
  );
  const dropBody = appSrc.slice(
    appSrc.indexOf("function dropCard(card)"),
    appSrc.indexOf("\n}", appSrc.indexOf("function dropCard(card)"))
  );
  check(
    "移除当前那枚时不许 commitView —— 视图正戴在被删的卡上，写一次就是把它的包塞给下一枚",
    /state\.active !== card\.key/.test(dropBody) && !/commitView\(\)/.test(dropBody)
  );

  /* 旧断言钉的是 v1 那本容量账：一串 15 字符、签名 60 字符、一次大约放 3 条、超过就改几次签名。
     §15 第 4 条把前缀从 8 位扩到 12 位、一串覆盖整套之后，那三句全部作废 —— 界面继续说它
     就是在骗已经不需要改 N 次签名的人。「一次大约放 3 条」这一句尤其要死：它是 v1 多模块投稿
     「结构上崩掉」的那个读数，留着就是让投稿人以为 4 枚要分两次投。
     等价断言按新契约写成两句：那一格说的是 19 个字符 / 覆盖这一整套 / 签名上限实测 60 /
     只改一次签名；而那本旧账不许再出现在**画到屏幕上的那一句**里（源码注释里引用它是为说明
     为什么作废，屏幕上的话才是用户照做的依据 —— 所以切片切在 cap.textContent 那一段）。
     「恒 19、与枚数无关」不是靠这句文案自证的，它由上面那组 v2 黄金值真算过 1..8 枚。 */
  const paintBody = appSrc.slice(
    appSrc.indexOf("function paintProofs("),
    appSrc.indexOf("\n}", appSrc.indexOf("function paintProofs("))
  );
  const capPaint = paintBody.slice(paintBody.indexOf("cap.textContent ="), paintBody.indexOf("box.hidden = false;"));
  check(
    "口令那一格说清容量（v2）：一串 19 个字符、覆盖本次上传的整套模块、签名最多 60 个字符、只需改一次签名",
    capPaint.includes("cap.textContent =") &&
      /\|\| 19\} 个字符/.test(capPaint) &&
      /覆盖本次上传（\$\{set\.targets\.length\} 个模块）/.test(capPaint) &&
      /酷安签名最多 60 个字符/.test(capPaint) &&
      /签名只需修改一次，整组一次提交/.test(capPaint) &&
      /增删模块/.test(capPaint) &&
      !/一次大约放 3 条|改一次投一枚|15 个字符/.test(capPaint),
    capPaint.slice(0, 100)
  );
  // 两条边界不许藏：一条写在代码注释里，一条写在界面小字里。
  check(
    "边界的两条都写着：代码注释有 pending/ 那一条（要后端加一档状态，本轮不做）",
    /pending\//.test(appSrc) && /那一档这一轮拦不住/.test(appSrc)
  );
  check(
    "边界的两条也写在界面小字里：索引不带酷安 UID（分不清谁投的）+ 没合进索引的查不到",
    /无法确认上传者/.test(appSrc) &&
      /无法查到仍在审核的记录/.test(appSrc) &&
      /queue-note/.test(appSrc) &&
      /id="queue-note"/.test(formHtml)
  );
  check(
    "限流的格数与上限字节都不在前端抄第二份：app.js 里不许出现「每小时几格」这种数",
    !/每小时\s*\d|限流\s*\d|\d+\s*格/.test(appSrc) && /fetchServiceLimits\(\)/.test(appSrc)
  );
  /* 三个上限一律读随站点部署的静态文件 `data/limits.json`（不再每次请求 Worker `GET ${API_BASE}/`，
     省掉 Worker 额度），不在 config.js 或页面脚本里抄第二份（「8MB / 2MB」那次漂移就是这么来的）。
     批量这一头新增的两个数最容易再漂一次，因为前端要拿它们判「这一套发得出去吗」，
     而猜出来的那个数在页面上与真上限长得一模一样。所以钉四件事：
     ① api.js 请求静态 data/limits.json，不再打 Worker GET /；
     ② 静态 JSON 里按 maxBytes / maxTotalBytes / maxModules 三个键取值，缺了就是 null（不是 0、不是猜的数）；
     ③ config.js 里连「兜底值」都不许留（本轮已把 MAX_UPLOAD_BYTES 整条删掉，反向钉一次不许回来）；
     ④ app.js 那两格超限判据读的是 state.limits，而不是任何写死的数字。 */
  check(
    "三个上限只从静态 data/limits.json 取（不再请求 Worker GET /），config.js 里一个数字都不留",
    /export async function fetchServiceLimits\(\)/.test(apiSrc) &&
      /data\/limits\.json/.test(apiSrc) &&
      !/fetchWithTimeout\(url\("\/"\)/.test(apiSrc) &&
      /maxBytes: pick\("maxBytes"\)/.test(apiSrc) &&
      /maxTotalBytes: pick\("maxTotalBytes"\)/.test(apiSrc) &&
      /maxModules: pick\("maxModules"\)/.test(apiSrc) &&
      /return Number\.isFinite\(n\) && n > 0 \? Math\.floor\(n\) : null;/.test(apiSrc) &&
      !/MAX_UPLOAD_BYTES/.test(configSrc) &&
      !/1024 \* 1024/.test(configSrc) &&
      /const max = state\.limits\.maxModules;/.test(appSrc) &&
      /const max = state\.limits\.maxTotalBytes;/.test(appSrc) &&
      /max !== null && n > max \? max : null/.test(appSrc) &&
      !/8 \* 1024 \* 1024|64 \* MB/.test(appSrc),
    `config 里还有 1024 \\* 1024 吗=${/1024 \* 1024/.test(configSrc)} app 里 maxModules 读数=${/const max = state\.limits\.maxModules;/.test(appSrc)}`
  );
  /* 旧断言（v1）说的是「没有『本次投稿已提交』这种整体结论，按枚报」——那时 N 枚是 N 个请求、
     每一枚有自己的成败，一个整体结论必然是假话。§17.4 把语义拍成全有全无、§17.5 把应答拍成
     `{ ok, pr, modules:[{id,versionCode,sha256,assetName}] }` ⇒ 现在**确实有**一个整体结论
     （这一整套受理了 / 整单拒了），而它必须带得起逐枚明细。所以这条按 §17.5 反过来钉三头：
     一个结论说得出是整套的（一个 PR），明细说得出每一枚落成了什么、且那份 sha256 是服务端实算的
     （§16 第 3 句：公开记录只落实算），失败那一格说得出「要么一起上线要么一起还留在你手上」。
     「失败只算在这一枚上」这句旧话反过来钉一次不许回来：全有全无之下它会把零写入说成
     「别的枚已经上了」，那是另一种假话。原始目的没动 —— 界面上的结论与网络上真发生的事说同一件事。 */
  check(
    "整套的诚实说法（§17.4 / §17.5）：一个结论说整套 + 逐枚报明细（落盘校验值是服务端实算那份），不许出现「只上传成功一部分」那种状态",
    !/本次投稿已提交|已经全部提交完成/.test(appSrc) &&
      !/失败只算在这一枚上/.test(appSrc) &&
      /const \{ pr, modules, session \} = await submitContribution\(payload/.test(appSrc) &&
      /个模块均已接收，审核已提交/.test(appSrc) &&
      /本次保存的 \$\{res\.modules\.length\} 个模块/.test(appSrc) &&
      /服务端实际计算的校验值/.test(appSrc) &&
      /全有全无：任一模块未通过，整批退回/.test(appSrc) &&
      /GitHub 上不会写入任何内容/.test(appSrc) &&
      /不会出现只上传成功一部分的情况/.test(appSrc),
    `逐枚明细=${/这一次落盘的/.test(appSrc)} 全有全无那一句=${/语义全有全无/.test(appSrc)}`
  );

  /* 长效会话令牌（§18）的接线：worker 那一半早就上线了（/session/check、submit 读 fields.session、
     走令牌来的不烧口令、成功应答恒带 session 键），而前端这一半曾经断成三截 ——
     ① api.js 把应答里的 session 丢掉；② batchPayload / multipart 从来不把令牌发出去；
     ③ 上传成功后那一句 `adoptSession(res)` 里的 `res` 根本没定义（ESM 严格模式 ⇒ 抛
     ReferenceError ⇒ 被同一个 try 的 catch 抓住 ⇒ **每一次成功上传都显示失败**）。
     三处都是「界面与网络上真发生的事说的不是同一件事」，而当时 230 条断言全绿 —— 因为
     没有一条看这条链。下面三条各自钉一处，任何一处再被改回去都必须当场红。 */
  check(
    "长效会话令牌的接线三截都通：应答里的 session 不丢、令牌随 multipart 发出去、成功那一句不许引用不存在的变量",
    /session: json\.session \?\? null/.test(apiSrc) &&
      /form\.append\("session", batch\.session \|\| ""\)/.test(apiSrc) &&
      /session: sessionFor\(fieldValue\("coolapkUid"\)\) && state\.session \? state\.session\.token : ""/.test(batchPayloadSrc) &&
      /adoptSession\(\{ session \}\);/.test(appSrc) &&
      !/adoptSession\(res\);/.test(appSrc),
    `api 应答带 session=${/session: json\.session/.test(apiSrc)} multipart 带 session=${/form\.append\("session"/.test(apiSrc)} payload 带 session=${/session: sessionFor/.test(batchPayloadSrc)} adoptSession 调用=${/adoptSession\(\{ session \}\);/.test(appSrc)}`
  );

  /* 第四截：/session/check 的应答只往上带 `ok` 是不够的。
     那个端点回的是整张记录（uid / nickname / avatar / level / expiresAt），而
     sessionFor 与 refreshSession 靠 `uid` 判「这张令牌是不是属于输入框里这串 UID」。
     只传 ok ⇒ 这个判据永远拿不到 uid ⇒ 令牌等于没生效，页面会一直说「每次都得改签名」，
     而界面上看不出任何报错（正是那种「看着好好的、其实没生效」）。
     切片只取 checkSession 自己那一段 —— revokeSession 里同款 `{ ok }` 是正解，不该被这条带红。 */
  const checkSessionSrc = apiSrc.slice(
    apiSrc.indexOf("export async function checkSession("),
    apiSrc.indexOf("export async function revokeSession(")
  );
  check(
    "/session/check 的应答整张往上带（uid 尤其）：只传 ok 会让会话永远认不出属于谁",
    checkSessionSrc.length > 200 &&
      /uid: json\.uid === undefined \|\| json\.uid === null \? "" : String\(json\.uid\)/.test(checkSessionSrc) &&
      /expiresAt: Number\(json\.expiresAt\) \|\| 0/.test(checkSessionSrc) &&
      !/return \{ ok: json && json\.ok === true \};/.test(checkSessionSrc),
    `checkSession 带 uid=${/uid: json\.uid/.test(checkSessionSrc)} 带 expiresAt=${/expiresAt: Number\(json\.expiresAt\)/.test(checkSessionSrc)} 切片长度=${checkSessionSrc.length}`
  );

  // 单枚路径的体验不能被这套队列弄啰嗦。
  check(
    "解析是串行的（一批一枚一枚解），中途点卡只记下来不抢租约",
    /for \(const card of fresh\)/.test(appSrc) &&
      /state\.parsing = true;/.test(appSrc) &&
      /if \(state\.parsing\) \{\s*\n\s*state\.pendingSwitch = key;/.test(appSrc)
  );
  check(
    "单枚不出现「本次将上传 N 个模块」这种噪音：队列那一行只在 cards.length > 1 时进清单",
    /if \(state\.cards\.length > 1\) \{[\s\S]{0,400}?队列中本次将上传 \$\{n\} 个模块/.test(gateBody)
  );
  check(
    "只有一枚时队列条退化成一行：安静档由 cards.length<=1 且没有摘出去的枚决定，标题与边界小字一起收（CSS 也在那一档）",
    /const quiet = state\.cards\.length <= 1 && !recorded\.length && !state\.skippedFiles\.length;/.test(readoutBody) &&
      /bar\.dataset\.quiet = quiet \? "1" : "0";/.test(readoutBody) &&
      /\.queue\[data-quiet="1"\] \.queue__hd,\s*\n\.queue\[data-quiet="1"\] \.queue__note \{\s*\n\s*display: none;/.test(panelCss)
  );
  const singleProof = /nonceText = state\.cards\.length > 1/.test(gateBody);
  check(
    "只有一枚时签名那一句仍是原来那一句（「签名已生成（填入酷安签名）」原样留着）",
    singleProof && gateBody.includes('"签名已生成（填入酷安签名）"'),
    "单枚的签名串文案被改写了"
  );
  check(
    "文件选择确实开了多选，拖拽也按 FileList 走（不是只取 files[0]）",
    /id="file"[^>]*multiple/.test(formHtml) &&
      /Array\.from\(input\.files \|\| \[\]\)/.test(appSrc) &&
      /Array\.from\(e\.dataTransfer\.files\)/.test(appSrc)
  );
  check(
    "口令那一格改成列表了，但旧的单串结构没留第二份：#proof-text / #proof-copy 都已不存在",
    formHtml.includes('id="proof-list"') && !formHtml.includes('id="proof-text"') && !formHtml.includes('id="proof-copy"')
  );
  check(
    "示例与占位里不许出现真实酷安 UID 或真实 handle：新增的 placeholder 全是文字规则（钉的是纯数字占位这条老规矩）",
    !/placeholder="\d{4,}"/.test(formHtml)
  );
  /* 旧的队列行样式（.qrow* / .queue__list）已随「重复项只在卡上标」改版删掉（P3-35）；这里改成钉「不复活」，
     免得哪天又加回一份没人用的平行样式。断点地图那条老断言也随之退役。 */
  check(
    "旧队列行样式 .qrow* 已删且不残留（队列条现用 .zip 卡 + .queue* 容器，不再有两套平行样式）",
    !/\.qrow\b|\.qrow__/.test(panelCss) && !/qrow/.test(appSrc)
  );

  // 后端仓库在同一台机器上时，直接把它的源码当契约的另一端来读。
  // 路径靠猜迟早会像 contrib 从 H:\刷机包 搬到 H:\sukisu 那样一次搬家就全哑掉，
  // 所以显式环境变量优先：WORKER_SRC=/path/to/worker/src/index.ts npm test
  //
  // fork 里这一整组都是 skip —— 这正是本文件要内嵌黄金值的理由（见文件顶部那张表）：
  // 公开模板仓库的 fork 没有 contrib，而公式的正确性不该取决于这台机器上有没有第二个仓库。
  // skip 的条数按「这组本来会跑几条」如实报出，总结行里要看得见，不许伪装成全通过。
  const here = dirname(fileURLToPath(import.meta.url));
  const workerCandidates = [
    process.env.WORKER_SRC,
    "../../sukisu/contrib/worker/src/index.ts",
    // 本仓库与 contrib 同为 H:\sukisu 下的兄弟目录（modules-site；selftest 从 tools/ 解析），
    // ../../contrib 才是它，上面的 ../../sukisu/contrib 多套了一层。两项都留着：换机器布局不同。
    "../../contrib/worker/src/index.ts",
    "../contrib/worker/src/index.ts",
  ].filter(Boolean);
  const workerPath = workerCandidates.map((p) => resolve(here, p)).find((p) => existsSync(p));
  // skip 口令（「这组本来会跑几条」）按 else 分支的正常路径拆开数，不把互斥的失败分支混进底数：
  //   无条件 12 条（:2659…:2743）
  //   + 网关存在时的 2 条（:2783、:2799）
  //   = 14 条。
  // 静态 grep 会数到 15 个 check() 调用点，多出来的 :2761 只在网关文件缺失时执行、与 :2783/:2799 互斥，
  // 不是「本来会跑」的一条；网关缺失时整组实际执行 12 + 1 = 13 条（自身报红，不走 skip）。
  const BACKEND_CONTRACT_BASE_CHECKS = 12;
  const BACKEND_CONTRACT_GATEWAY_CHECKS = 2;
  if (!workerPath) {
    const msg = `找不到后端源码（试过：${workerCandidates.join(" / ")}）`;
    if (REQUIRE_BACKEND) {
      check("后端源码必须存在（--require-backend）", false, msg);
    } else {
      skip(
        "后端源码那组跨仓库契约校验",
        msg,
        BACKEND_CONTRACT_BASE_CHECKS + BACKEND_CONTRACT_GATEWAY_CHECKS
      );
    }
  } else {
    console.log(`  后端契约另一端：${workerPath}`);
    const worker = readFileSync(workerPath, "utf8");
    // Task C（§7）：仓库导入的三个浏览器端点实现在独立的 worker/src/repo-import.ts（Task B），
    // 跨仓码表对账必须把它一并刮进来，否则新码在 index.ts 里一个都刮不到。
    const repoImportWorkerPath = resolve(dirname(workerPath), "repo-import.ts");
    const workerRepoImportSrc = existsSync(repoImportWorkerPath)
      ? readFileSync(repoImportWorkerPath, "utf8")
      : "";
    const workerAllSrc = `${worker}\n${workerRepoImportSrc}`;
    // Worker 有两种 code 写法：对象字面量 `code: 'x'` 与 fail(status, 'x', msg) 位置参数，
    // 两种都要刮，否则 repo-import.ts 里的码会被漏判成「后端不回」。
    const scrapeWorkerCodes = (src) => [
      ...[...src.matchAll(/code:\s*["']([a-z0-9_]+)["']/g)].map((m) => m[1]),
      ...[...src.matchAll(/\bfail\(\s*\d+\s*,\s*["']([a-z0-9_]+)["']/g)].map((m) => m[1]),
    ];
    check("后端确实读 turnstile 这个字段名", /fields\["?'?turnstile'?\"?\]/.test(worker) || /fields\['turnstile'\]/.test(worker));
    check("后端确实读 coolapkUid 并写进 pending JSON", /fields\.coolapkUid/.test(worker) && /coolapkUid:/.test(worker));
    check("后端自报 maxBytes 给前端", /maxBytes:\s*MAX_TOTAL_BYTES/.test(worker));
    /* §17.6 把批量那一头新增的两个数也放进了同一个应答，并且写死「三个上限一律从这里取，
       不在 config.js 抄第二份」。前端这一侧已经改对了（见上面那条「三个上限都只从 GET / 取」），
       少的是另一端：后端把那个键删掉或改名，前端只会安静地读到 null，于是「这套超了没有」
       这一格从「按后端真值拦」退化成「不拦」—— 页面上看不出任何异常。
       这里只钉键名在不在 GET / 那一段里，不钉它等的是哪个常量：后端此刻还在改，
       把值名钉进来得到的只会是一次假红（假红与真红混在一起，下一轮就没人信这条了）。 */
    const capability = worker.slice(
      worker.indexOf("service: 'sukisu-module-submit'"),
      worker.indexOf("mirrorMaxAgeSeconds")
    );
    check(
      "后端在 GET / 上把三个上限都自报了（maxBytes=单枚 / maxModules=枚数 / maxTotalBytes=整套，§17.6）",
      /\bmaxBytes:/.test(capability) && /\bmaxModules:/.test(capability) && /\bmaxTotalBytes:/.test(capability) &&
        /'POST \/check'/.test(capability),
      `那一段里的键=${(capability.match(/\b(maxBytes|maxModules|maxTotalBytes):/g) || []).join(",") || "(一个都没找到)"}`
    );
    /* §17.7 点名的那一对：「后端新增一个 code」与「前端刮码表加一项」必须同轮，
       否则后端已经回 batch_incomplete，而页面还在用一句通用文案 ——「你的包不对」与
       「我们这边坏了」混成同一句，这两种失败要用户做的事正好相反（改包 vs 等着）。
       判据方向：后端能回的每一个码前端都必须有人话条目；前端多几条（先写文案后等码到达）不算坏。 */
    const errTable = apiSrc.slice(
      apiSrc.indexOf("export const SUBMIT_ERROR_TEXT"),
      apiSrc.indexOf("\n};", apiSrc.indexOf("export const SUBMIT_ERROR_TEXT"))
    );
    // Task C（§7.4）：仓库导入专用码表 REPO_IMPORT_ERROR_TEXT 与主表一起参与「后端每个码都有人话」
    // 的正向检查；后端尚未回这些码不影响（前端先写文案不算坏，见上面注释）。
    const repoErrTable = apiSrc.slice(
      apiSrc.indexOf("export const REPO_IMPORT_ERROR_TEXT"),
      apiSrc.indexOf("\n};", apiSrc.indexOf("export const REPO_IMPORT_ERROR_TEXT"))
    );
    const backCodes = [...new Set(scrapeWorkerCodes(workerAllSrc))];
    const frontCodes = [
      ...new Set([...errTable.matchAll(/^ {2}([a-z_][a-z0-9_]*): \{/gm)].map((m) => m[1])),
      ...new Set([...repoErrTable.matchAll(/^ {2}([a-z_][a-z0-9_]*): \{/gm)].map((m) => m[1])),
    ];
    const unmapped = backCodes.filter((c) => !frontCodes.includes(c));
    check(
      "§17.4 错误码两端配对：后端能回的每一个 code 在 api.js 那张表里都有人话条目与 owner",
      unmapped.length === 0 && backCodes.length >= 8,
      `后端没被映射的码=${unmapped.join(",") || "无"}；后端码=${backCodes.join(",")}`
    );
    check("后端只信 cf-connecting-ip（不再信任可伪造的 x-forwarded-for）", !/headers\.get\(["']x-forwarded-for["']\)/i.test(worker));
    /* 站内语域（2026-10-21 owner 拍「投稿」全站换「上传」）：后端回给人的句子是页面**原样显示**的，
       它一处留着旧词，整页就同时有两种说法，而用户分不清哪句是自己该改的。
       扫的是服务端源码里「会进应答字符串」的那部分，三样刻意排除：注释（不显示给人）、
       日志（运维看的）、以及 PR 正文与标题那一份 git 侧文案（它由审核端的词表另外钉着，
       改它要连 GOVERNANCE 与 audit 那侧一起动，不在这条规矩里）。 */
    const GIT_SIDE = /prBody|body: `-|'### 模块投稿'|投稿者：|首次投稿|一次投稿一套|title: `|`投稿：|zip 存放区|console\.(warn|error|log|info)/;
    const staleRegister = worker
      .split(/\r?\n/)
      .filter((l) => !/^\s*(\/\/|\*|\/\*)/.test(l))
      .map((l) => l.split("//")[0])
      .filter((l) => l.includes("投稿"))
      .filter((l) => !GIT_SIDE.test(l));
    check(
      "后端回给人的句子不许再出现「投稿」：站内语域统一到上传（注释/日志/PR 正文那三份不在这一格）",
      staleRegister.length === 0,
      `还在用旧词的行=${staleRegister.map((l) => l.trim().slice(0, 90)).join(" | ") || "无"}`
    );
    check("后端自己校验来源主机名", /coolapk\.com\.evil\.tld|endsWith\(["']\.coolapk\.com["']\)/.test(worker));
    // ⑤-a：包内 module.prop 与表单的一致性只能在提交阶段判（索引的键取自表单，安装器读的是包内文件）。
    // 前端故意不重复这条规则，所以这里必须钉住「后端真的在判」，否则两边就都没人了。
    // 判据对应两条路径：单枚 `zipReadRootFile(zipBytes, size, 'module.prop')`；批量
    // `zipReadRootFile(bytes, len, 'module.prop')`。id 与 versionCode 各有一道比较。
    check(
      "后端在提交阶段核对包内 module.prop 的 id 与 versionCode（⑤-a）",
      /zipReadRootFile\([^,]+,\s*[^,]+,\s*['"]module\.prop['"]\)/.test(worker) &&
        /prop\.id !== id/.test(worker) &&
        /parseVersionCode\(prop\.versionCode\)/.test(worker) &&
        /propVcParsed\.value !== versionCode/.test(worker),
    );
    // ⑤-e：下架 / 拉黑的 intake 那道。前端不判公示（公示在索引仓库，前端也不该有第二份判据），
    // 所以这里钉两件事：后端真的在判，以及它的失效方向必须是**放行** ——
    // 取不到公示就拒投稿，等于 raw 抖一下所有人都投不了稿。
    check(
      "后端在提交阶段核对处置公示（⑤-e），且取不到公示时放行而不是挡",
      /loadDispositions\(env,\s*deps\)/.test(worker) &&
        /matchAny\(ledger, \{[^}]*coolapkUid/.test(worker) &&
        /if \(ledger\)/.test(worker) &&
        /if \(!res\.ok\)[\s\S]{0,400}return null/.test(worker),
    );
    // INDEX_URL 现在指着后端的镜像端点。这条钉的是「那个端点真的在，而且头是短的」——
    // 它一旦被删掉或把 max-age 抄回别人 CDN 的七天，浏览页与公示页就会静默吃到过期索引。
    check(
      "后端提供 /index.json 与 /dispositions.json 镜像，且公开缓存头与内部 TTL 同源",
      /'\/index\.json': indexRawUrl/.test(worker) &&
        /'\/dispositions\.json': dispositionsRawUrl/.test(worker) &&
        /`public, max-age=\$\{MIRROR_MAX_AGE_S\}`/.test(worker) &&
        /deps\.now\(\) - entry\.at >= MIRROR_MAX_AGE_S \* 1000/.test(worker),
    );
    check(
      "镜像在上游失败时绝不发 200 错误体（MMRL 客户端会把 body 当索引进食）",
      // 钉在**同一个构造点**上，不是「全文件里找得到 502、找得到 no-store」。
      // 全文件口径会被两处无关文本喂绿：注释里出现 `status: 502`、或把 no-store 从错误应答上摘掉
      // 只挂到 200 那一支 —— 两种都实测过，钉子照样绿，那就是假钉子。
      // 这一格真正守的是「一次都没成功过时不能发 200」；发旧副本那一条本来就是 200 + 旧正文（故意的，
      // 由 `x-mirror: stale` + `max-age=5, must-revalidate` 那条规则管），不在这句断言的范围里。
      /error: upstreamNotFound \? 'not_found' : 'upstream_unavailable' \}\), \{\s*status: upstreamNotFound \? 404 : 502,[\s\S]{0,200}'cache-control': 'no-store'/.test(
        worker
      ),
    );
    // 网关的 include 名单是这些镜像路径的**隐形闸**：Worker 有这条路而网关没放行时，Pages 自己回一个
    // 空正文 404（连 `x-mirror` 都没有），看着像「源站没这个文件」，其实是请求根本没到 Worker。
    // 2026-10-17 上线 `/evidence/*` 那天撞的就是这一格，而当时全套测试没有一个字提到这个文件。
    // workerPath 落在 `worker/src/`，网关在它的**上一级**目录里（`worker/gateway/`）——
    // 少算一层的话这里会红在「找不到文件」，而那是本钉子的假红，不是被测面的问题。
    const gatewayPath = resolve(dirname(workerPath), "..", "gateway", "public", "_routes.json");
    if (!existsSync(gatewayPath)) {
      check("网关 _routes.json 必须读得到（Worker 每条镜像路的隐形闸）", false, `找不到 ${gatewayPath}`);
    } else {
      const include = JSON.parse(readFileSync(gatewayPath, "utf8")).include || [];
      // 网关可以把整站一次放行（当前就是 include: ["/*"]）：那不是「缺一条」，而是全部都收了。
      // 按 include 的真实语义判覆盖：/* 通吃，带 * 的按前缀，其余按等值比；照字面量比对会翻成假红。
      const gwCovers = (p) =>
        include.some((inc) => {
          if (inc === "/*") return true;
          if (inc.endsWith("*")) return `/${p}`.startsWith(inc.slice(0, -1));
          return inc === `/${p}`;
        });
      const missing = ["index.json", "dispositions.json", "evidence/*"].filter(
        (p) => !gwCovers(p)
      );
      // 两个方向都要对：网关少一条 = 线上静默 404；Worker 少一条而网关放着 = 放行一条不存在的路，
      // 白名单在这里没有意义，所以只比"名字都在两边"，不比顺序、不比别的路径。
      const workerHas = ["index.json", "dispositions.json", "evidence/*"].every(
        (p) =>
          p === "evidence/*"
            ? /MIRROR_EVIDENCE_RE/.test(worker) && /evidenceRawUrl/.test(worker)
            : new RegExp(`'\\/${p.replace(".", "\\.")}':`).test(worker)
      );
      check(
        "网关 include 与 Worker 镜像路两侧对齐（少一条就是一次「测试全绿而线上 404」）",
        missing.length === 0 && workerHas,
        `网关缺：${missing.join(", ") || "无"}；Worker 侧三条齐全=${workerHas}`
      );
      /* 同一族的另一根，方向不同：这次比的是 **Worker 自报的那张端点表**（GET / 里的 endpoints）。
         2026-10-21 加 POST /report 就撞过一次——Worker 路由在、432 条用例全绿，而浏览器那一侧
         打进来拿到的是 Pages 的静态 404，因为用户走的入口从来不是 Worker 本身，是这层网关。
         `<sha256>.json` 那种占位段折成 `*` 再比：include 里写的就是通配形状。
         `advertised.length >= 8` 是正例控制：那张表读不到时必须红，不许空对空地绿。 */
      const epBlock = /endpoints: \[([^\]]*)\]/.exec(worker)?.[1] ?? "";
      const advertised = [...epBlock.matchAll(/'(?:[A-Z]+ )?(\/[^']+)'/g)].map((m) => m[1].replace(/<[^>]+>/g, "*"));
      // include 里的 `/x/*` 按 Pages 自己的语义匹配「该前缀下的任何一条」，不是字面量相等：
      // 自报表里那一条写的是 `/evidence/<sha256>.json`，拿字符串比必然假红。
      const covered = (p) => include.some((inc) => (inc.endsWith("*") ? p.startsWith(inc.slice(0, -1)) : p === inc));
      const gwMissing = advertised.filter((p) => !covered(p));
      check(
        "Worker 自报的每一个端点都在网关 include 里（新端点漏一条就是一次「测试全绿而入口 404」）",
        advertised.length >= 8 && gwMissing.length === 0,
        `自报表=${JSON.stringify(advertised)}；网关缺=${gwMissing.join(", ") || "无"}`
      );
    }
  }

  /* ------------------------------------------------ 所有权口令：两份实现的同值（跨仓库）
     public/scripts/proof.js 与 worker/src/proof.ts 是同一个算法的两份拷贝，这是故意的：
     前端要拿它显示，Worker 要拿它复核，而 Worker 那份不能被浏览器读到。故意的东西不会自己
     保持一致 —— 一边改了另一边不报错，只在真投稿时把每个口令判成假的，而界面上一切正常。
     所以这里不比对文本、不数正则，直接把两边各跑一遍逐条对：能调代码就调代码，grep 源码的
     「同值」钉的只是字符串长得像。proof.ts 就放在 index.ts 同目录，路径从上面那条已经解析
     成功的 workerPath 推 —— 再抄一遍候选列表，等于再埋一次「contrib 一搬家就全哑」。 */
  const workerProofPath = workerPath ? resolve(dirname(workerPath), "proof.ts") : "";
  // skip 底数同样按 else 分支正常路径数（不把失败分支混进来）：
  //   无条件 10 条（:2871、:2872、:2917、:2922、:2927、:2934、:2941、:2955、:2960、:3002）
  //   + proof_used 分支 1 格（:2974 的 check，或源码缺码时 :2980 的 skip，二选一）
  //   = 11 条。
  // 静态 grep 多出来的 :2843 只在后端导出缺签名时执行（那一支直接判红、不会继续跑另外 10 条），
  // 不是「本来会跑」的一条，不计入底数。
  const PROOF_CONTRACT_CHECKS = 11;
  if (!workerProofPath || !existsSync(workerProofPath)) {
    const msg = workerProofPath ? `找不到 ${workerProofPath}` : "后端源码整组不可用（见上一条跳过 / 失败）";
    if (REQUIRE_BACKEND) {
      check("后端那份口令实现必须存在（--require-backend）", false, msg);
    } else {
      skip("前后端口令算法同值那组跨仓库校验", msg, PROOF_CONTRACT_CHECKS);
    }
  } else {
    console.log(`  口令契约另一端：${workerProofPath}`);
    // proof.ts 只有可擦除的 TS 语法、没有 import，Node ≥ 22.6 的类型擦除直接跑得起。
    // 读不动就是运行时太老，不是契约破了 —— 按这个文件既有的规矩报成 skip（总结里看得见，
    // --require-backend 把它升级成失败），绝不退化成 grep 源码：那钉的只是字符串长得像。
    let wp = null;
    let loadErr = "";
    try {
      wp = await import(pathToFileURL(workerProofPath).href);
    } catch (err) {
      loadErr = err && err.message ? err.message : String(err);
    }
    if (!wp) {
      const msg = `这个运行时加载不了 ${workerProofPath}（需要 Node ≥ 22.6 的类型擦除）—— ${loadErr}`;
      if (REQUIRE_BACKEND) check("后端那份口令实现必须可加载（--require-backend）", false, msg);
      else skip("前后端口令算法同值那组跨仓库校验", msg, PROOF_CONTRACT_CHECKS);
    } else if (typeof wp.proofPrefixFor !== "function" || typeof wp.buildProofString !== "function") {
      // 加载成功却没有这三个导出 == 后端那份换回了旧签名（只吃 id 的 proofPrefixForId）。
      // 这不是「这台机器没条件判」，是条件齐全地判出了坏结果 —— 所以必须红，不许混进 skip。
      check(
        "后端导出的是新签名：proofPrefixFor(id, zipSha) / buildProofString(id, zipSha, nonce)（旧名字不许活着）",
        false,
        `实际导出：${Object.keys(wp).join(", ") || "(空)"}`
      );
    } else {
      /* 向量从 (id) 升到 (id, zipSha) 对。
         旧那四个只喂 id 的向量在绑包体之后已经判不出东西了：两份实现可以「逐条相同」而全都
         算错公式。所以现在四对黄金值 + 保留旧向量里那条 200 字节长 id（覆盖面一条都不许丢）：
         两边各跑一遍，先横着比（两份拷贝锁在一起），再竖着比（各自命中内嵌黄金值）。
         竖着那一条是新加的，它补的是横着那条的结构洞：两份实现同轮一起漂的时候，只有它们
         都对不上这张表才会红 —— 而这张表来自 node:crypto，不属于任何一份实现。 */
      const vectors = [...PROOF_GOLDENS, { id: "a".repeat(200), zipSha: ZIP_SHA_A, prefix: "" }];
      const nonce = "ab12cd";
      const drift = [];
      const workerWrong = [];
      for (const v of vectors) {
        const tag = `${v.id.slice(0, 10)}|${v.zipSha.slice(0, 8)}`;
        const webPrefix = await proofPrefixFor(v.id, v.zipSha);
        const workerPrefix = await wp.proofPrefixFor(v.id, v.zipSha);
        if (webPrefix !== workerPrefix) drift.push(`${tag}: web=${webPrefix} worker=${workerPrefix}`);
        const webFull = await buildProofString(v.id, v.zipSha, nonce);
        const workerFull = await wp.buildProofString(v.id, v.zipSha, nonce);
        if (webFull !== workerFull) drift.push(`${tag}: 整串 web=${webFull} worker=${workerFull}`);
        if (v.prefix && workerPrefix !== v.prefix) {
          workerWrong.push(`${tag}: worker=${workerPrefix} 黄金值=${v.prefix}`);
        }
      }
      check("前后端算出的口令前缀逐条相同（两份实现必须锁在一起）", drift.length === 0, drift.join(" | "));
      check(
        "后端那份逐条命中内嵌黄金值（两边一起漂也算红，不只靠互相对账）",
        workerWrong.length === 0,
        workerWrong.join(" | ")
      );
      /* v2 那一套同样两头对跑，一条都不许只靠 grep 源码：批量投稿的口令前缀绑的是整套集合，
         两份实现漂一点的后果比 v1 更坏 —— v1 漂了是「这一枚的口令判成假的」，
         v2 漂了是「整套 N 枚一起被判成不是你」，而签名里那一串看起来完全正常。
         这里跑三种：黄金值（竖着比后端自己命中内嵌表）、乱序与同 id 再按 sha 排（横着比两份
         canonicalProofSet）、1..8 枚的串长（比的是「恒 19」这条这次换代的全部理由）。
         ⚠ 后端此刻还在动，所以这一组里任何一条红了先分清是「另一端还没修完」还是「这一端漂了」，
         别拿改前端去凑后端。 */
      const v2Drift = [];
      const v2WorkerWrong = [];
      for (const g of PROOF_V2_GOLDENS) {
        const web = await proofPrefixV2(g.items);
        const back = await wp.proofPrefixV2(g.items);
        if (web !== back) v2Drift.push(`${g.name}: web=${web} worker=${back}`);
        if (web !== g.prefix) v2Drift.push(`${g.name}: web=${web} 黄金值=${g.prefix}`);
        if (back !== g.prefix) v2WorkerWrong.push(`${g.name}: worker=${back} 黄金值=${g.prefix}`);
        const canonWeb = canonicalProofSet(g.items);
        const canonBack = wp.canonicalProofSet(g.items);
        if (canonWeb !== canonBack) v2Drift.push(`${g.name}: 规范串 web≠worker`);
        if (canonWeb !== canonOracle(g.items)) v2Drift.push(`${g.name}: 规范串与 node:crypto 复算不一致`);
      }
      const shuffled = [
        { id: "bbb", zipSha: ZIP_SHA_B },
        { id: "aaa", zipSha: ZIP_SHA_A },
      ];
      const ordered = [
        { id: "aaa", zipSha: ZIP_SHA_A },
        { id: "bbb", zipSha: ZIP_SHA_B },
      ];
      if ((await wp.canonicalProofSet(shuffled)) !== (await wp.canonicalProofSet(ordered)))
        v2Drift.push("worker 的规范串仍然受调用方给的次序影响");
      if ((await canonicalProofSet(shuffled)) !== (await canonicalProofSet(ordered)))
        v2Drift.push("web 的规范串仍然受调用方给的次序影响");
      const v2BackLens = [];
      for (let n = 1; n <= 8; n++) {
        const items = Array.from({ length: n }, (_, i) => ({ id: `m${i}`, zipSha: ZIP_SHA_A }));
        v2BackLens.push((await wp.buildProofStringV2(items, "ab12cd")).length);
        const w = await buildProofStringV2(items, "ab12cd");
        const b = await wp.buildProofStringV2(items, "ab12cd");
        if (w !== b) v2Drift.push(`${n} 枚: 整串 web=${w} worker=${b}`);
      }
      check(
        "v2 两份实现逐条同值 + 两边都命中内嵌黄金值（规范串、次序无关、少一枚换一枚都是另一串）",
        typeof wp.proofPrefixV2 === "function" && typeof wp.canonicalProofSet === "function" && v2Drift.length === 0,
        v2Drift.join(" | ") || "后端缺 proofPrefixV2 / canonicalProofSet 导出"
      );
      check(
        "v2 的「恒 19 字符、与枚数无关」是后端那份也算出来的（1..8 枚各跑一遍，不是文案说的）",
        new Set(v2BackLens).size === 1 && v2BackLens.every((l) => l === 19),
        `后端各枚数长度=${v2BackLens.join(",")}`
      );
      check(
        "两边认的前缀长度常量同值（12）：把它改回 8 位，前端那一串与 Worker 重算的那一串就永远对不上",
        wp.PROOF_PREFIX_LEN_V2 === PROOF_PREFIX_LEN_V2 && wp.PROOF_PREFIX_LEN_V2 === 12,
        `worker=${wp.PROOF_PREFIX_LEN_V2} web=${PROOF_PREFIX_LEN_V2}`
      );
      // 承诺版本的字面值用的是上面从前端源码里取的那一份，不在这儿抄：
      // 前端发的必须是 Worker 认账的集合里的一个。取不到字面值（比如改成了常量引用）也算红。
      check(
        "前端发的承诺版本在 Worker 承认的集合里，且等级下限没被调低（写死的 2）",
        pledgeSent !== "" && wp.PLEDGE_VERSIONS.includes(pledgeSent) && wp.MIN_COOLAPK_LEVEL === 2,
        `pledge=${JSON.stringify(pledgeSent)} 后端集合=${JSON.stringify([...wp.PLEDGE_VERSIONS])} 下限=${wp.MIN_COOLAPK_LEVEL}`
      );
      // 随机段的字母表也是契约：前端换成大写或符号，Worker 的 PROOF_NONCE_RE 会把每条口令判非法。
      const badNonce = Array.from({ length: 60 }, () => makeNonce()).find((n) => !wp.PROOF_NONCE_RE.test(n));
      check("前端生成的 nonce 过后端的形状校验（两边字母表同值）", !badNonce, badNonce);
      // 身份承诺（web / Worker / App 三端共用的第二套口令）：单靠本仓黄金值只能锁住 web 一侧，
      // 前端与 Worker 两份实现漂移时同样要在这里红。
      const idDrift = [];
      for (const g of IDENTITY_GOLDENS) {
        const web = await identityCommitment(g.secret);
        const back = await wp.identityCommitment(g.secret);
        if (web !== g.commit) idDrift.push(`web ${g.secret.slice(0, 6)}=${web} 黄金值=${g.commit}`);
        if (back !== web) idDrift.push(`worker ${g.secret.slice(0, 6)}=${back} web=${web}`);
      }
      const freshSecret = identitySecret();
      if (!wp.IDENTITY_SECRET_RE.test(freshSecret) || freshSecret.length !== 32) {
        idDrift.push(`新生成 secret 不被后端形状接受：${freshSecret}`);
      }
      check(
        "身份承诺两份实现逐条同值且命中内嵌黄金值（web 与 Worker 锁在一起）",
        typeof wp.identityCommitment === "function" && idDrift.length === 0,
        idDrift.join(" | ") || "后端缺 identityCommitment 导出"
      );
      check(
        "身份承诺的域分隔前缀与承诺长度两端同值（24 / sukisu-identity-v2:）",
        wp.IDENTITY_COMMIT_PREFIX === "sukisu-identity-v2:" &&
          wp.IDENTITY_COMMIT_LEN === IDENTITY_COMMIT_LEN &&
          IDENTITY_COMMIT_LEN === 24,
        `worker prefix=${wp.IDENTITY_COMMIT_PREFIX} len=${wp.IDENTITY_COMMIT_LEN} web len=${IDENTITY_COMMIT_LEN}`
      );
      /* 「口令已用过」的机器可读失败码：后端源码里已经有了（contrib/worker/src/index.ts:2318，
         used-nonce 命中的 403 响应体字面量），所以本机走进下面的是真检查那一支 —— 前后端的码
         逐字对齐，这是验证过的半边，不是未兑现的承诺。skip 支本身留着：contrib 工作树若退在
         这条落地之前，就如实报 skip —— 不许没得对也写成 pass，也不许干脆不提。 */
      const workerIndexSrc = readFileSync(workerPath, "utf8");
      const workerCodes = [...workerIndexSrc.matchAll(/code:\s*["']([^"']+)["']/g)].map((m) => m[1]);
      if (workerCodes.includes("proof_used")) {
        check(
          "后端对「口令已用过」回了机器可读码，且前端认的就是这同一个码",
          /backendCode\(err\) === "proof_used"/.test(appSrc),
          `后端 code=proof_used / 前端认的码=${JSON.stringify(/backendCode\(err\) === "([^"]+)"/.exec(appSrc)?.[1] ?? "(无)")}`
        );
      } else {
        skip(
          "口令已用过的失败码前后端同值",
          `后端源码里的失败码只有 ${JSON.stringify(workerCodes)} —— 没有 proof_used（contrib 工作树停在这条落地之前）；` +
            "前端的码判据本机未验证，目前靠文案兜底",
          1
        );
      }
      /* §17.4 码表的**反方向**：前端那张「说人话」表里不许留着后端不会回的码。
         正方向（后端每个 code 都得有人话条目与 owner）上面那一发已经钉了，两条尺子各管一边 ——
         合成一条的话一次变异会报两条同因的红，下一次没人分得清是哪一格真的坏了。
         为什么这一向也要钉：后端加过码又改掉/删掉时，前端那条 owner/文案不会报错，只是**永远读不到**。
         那张表看起来八面玲珑，其实有一格是死的 —— 「看起来有覆盖」比明着的缺口更贵。
         码的集合来自刮后端源码，不来自抄文档：抄来的那份一定漂（前端 8MB / 后端 2MB 就是同一类）。 */
      const apiSrcCodes = readFileSync(
        resolve(dirname(fileURLToPath(import.meta.url)), "../public/scripts/api.js"), "utf8"
      );
      const errTextTbl = /export const SUBMIT_ERROR_TEXT = \{([\s\S]*?)\n\};/.exec(apiSrcCodes);
      const frontCodes = errTextTbl
        ? [...new Set([...errTextTbl[1].matchAll(/^ {2}([a-z_]+): \{/gm)].map((m) => m[1]))].sort()
        : [];
      const backCodes = [...new Set(workerCodes)];
      const deadFrontCodes = frontCodes.filter((c) => !backCodes.includes(c));
      check(
        "§17.4 码表反方向：前端那张表里没有后端不会回的死角（后端源码一个 code 都没刮到时如实 skip）",
        backCodes.length > 0 && Boolean(errTextTbl) && frontCodes.length > 0 && deadFrontCodes.length === 0,
        `前端有、后端不会回的码=${deadFrontCodes.join(",") || "无"} / 两边条数=${backCodes.length}/${frontCodes.length}`
      );

      /* Task C（§7.4）仓库导入专用码表的反向一致性。
         Worker Task B（worker/src/repo-import.ts）已落地：REPO_IMPORT_ERROR_TEXT 里每个码都必须
         在 Worker 生产源码里有生产者（对象 code 或 fail() 位置参数两种写法都刮）。
         唯一豁免 asset_changed：它由 GitHub Actions（Task A）写进 status.json 的 failed/error
         状态，经前端 repoStatusToError 映射，不是 Worker HTTP 响应码；Task A 落地后应把它从
         豁免集合移除并改为正向覆盖。Task B 未落地的旧工作树则如实 skip，不伪造通过。 */
      const repoErrTextTbl = /export const REPO_IMPORT_ERROR_TEXT = \{([\s\S]*?)\n\};/.exec(apiSrcCodes);
      const repoFrontCodes = repoErrTextTbl
        ? [...new Set([...repoErrTextTbl[1].matchAll(/^ {2}([a-z_]+): \{/gm)].map((m) => m[1]))].sort()
        : [];
      const REPO_STATUS_FILE_ONLY_CODES = new Set(["asset_changed"]);
      // 本块在 proof.ts 契约的 else 作用域内，拿不到前面 worker else 里的合并源码，
      // 这里按同一候选路径自包含读取 index.ts + repo-import.ts（Task B）。
      const repoImportWorkerPath = workerPath ? resolve(dirname(workerPath), "repo-import.ts") : "";
      const repoWorkerImportSrc =
        repoImportWorkerPath && existsSync(repoImportWorkerPath)
          ? readFileSync(repoImportWorkerPath, "utf8")
          : "";
      const repoWorkerCombinedSrc = workerPath
        ? `${readFileSync(workerPath, "utf8")}\n${repoWorkerImportSrc}`
        : "";
      const scrapeRepoWorkerCodes = (src) => [
        ...[...src.matchAll(/code:\s*["']([a-z0-9_]+)["']/g)].map((m) => m[1]),
        ...[...src.matchAll(/\bfail\(\s*\d+\s*,\s*["']([a-z0-9_]+)["']/g)].map((m) => m[1]),
      ];
      const repoImportLanded =
        repoWorkerImportSrc.length > 0 || /\/repo-import\//.test(repoWorkerCombinedSrc);
      if (repoImportLanded) {
        const repoWorkerCodes = [...new Set(scrapeRepoWorkerCodes(repoWorkerCombinedSrc))];
        const deadRepoFrontCodes = repoFrontCodes.filter(
          (c) => !REPO_STATUS_FILE_ONLY_CODES.has(c) && !repoWorkerCodes.includes(c)
        );
        check(
          "§7.4 仓库导入码表反方向：REPO_IMPORT_ERROR_TEXT 里没有 Worker 不会回的死角（asset_changed 等状态文件码除外）",
          repoFrontCodes.length > 0 && deadRepoFrontCodes.length === 0,
          `前端有、Worker 不会回的码=${deadRepoFrontCodes.join(",") || "无"} / 前端条数=${repoFrontCodes.length} / Worker 码=${repoWorkerCodes.join(",")}`
        );
        check(
          "Task C 反向豁免集合保持最小且属实：asset_changed 确实只来自 Actions status.json、Worker 不回",
          REPO_STATUS_FILE_ONLY_CODES.size === 1 &&
            REPO_STATUS_FILE_ONLY_CODES.has("asset_changed") &&
            !repoWorkerCodes.includes("asset_changed"),
          "豁免集合被扩大，或 asset_changed 已由 Worker 产生却仍豁免"
        );
      } else {
        skip(
          "仓库导入错误码前后端同值（REPO_IMPORT_ERROR_TEXT ↔ Worker /repo-import/*）",
          "Worker Task B 尚未落地：worker/src 下无 repo-import.ts，index.ts 也没有 /repo-import/ 路由；前端新码表先就位，反向一致性待 Task B 合入后自动转严格",
          1
        );
      }
    }
  }

  /* ------------------------------------------- 处置公示词汇与索引仓库对齐
     公示页的分类词表必须跟索引仓库那份封闭集合一致。仓库新增一个 reason 而这里没有，
     公示页就会把那一组标成「不认识的分类」——公示还在，但没人看得懂，这是静默的一半对。 */
  const dispCandidates = [
    process.env.REPO_DISPOSITIONS_SRC,
    "../../sukisu/contrib/repo/scripts/dispositions.mjs",
    "../../contrib/repo/scripts/dispositions.mjs",
    "../contrib/repo/scripts/dispositions.mjs",
  ].filter(Boolean);
  const dispPath = dispCandidates.map((p) => resolve(here, p)).find((p) => existsSync(p));
  if (!dispPath) {
    const msg = `找不到索引仓库的公示判据（试过：${dispCandidates.join(" / ")}）`;
    if (REQUIRE_BACKEND) check("索引仓库公示模块必须存在（--require-backend）", false, msg);
    // 同上：这一组实际有 19 个 check() 调用点，旧值 4 是好几轮加格之后没跟着改的。
    else skip("处置公示词汇与指针那组跨仓库校验", msg, 19);
  } else {
    console.log(`  公示契约另一端：${dispPath}`);
    const repo = await import(pathToFileURL(dispPath).href);
    const missReason = repo.REASONS.filter((r) => !(r in REASON_LABELS));
    const missKind = repo.KINDS.filter((k) => !(k in KIND_LABELS));
    check("仓库的每个 reason 在公示页都有人话标题", missReason.length === 0, missReason.join(","));
    check("仓库的每个 kind 在公示页都有人话标题", missKind.length === 0, missKind.join(","));
    check("schema 标识两边同值", repo.DISPOSITIONS_SCHEMA === LEDGER_SCHEMA, `${repo.DISPOSITIONS_SCHEMA} / ${LEDGER_SCHEMA}`);
    // 认的集合也要同值，不只当前那一档：v1 的历史公示在 Worker 那一侧读不动的话，
    // 它的失效方向是「放行」——公示页还在显示下架，投稿已经不再被挡了。
    const repoKnown = [...repo.KNOWN_DISPOSITIONS_SCHEMAS].sort().join(",");
    const frontKnown = [...KNOWN_LEDGER_SCHEMAS].sort().join(",");
    check("两边认的 schema 集合逐字同值", repoKnown === frontKnown, `${repoKnown} / ${frontKnown}`);
    check("v1 仍在认的集合里（线上 json/dispositions.json 今天还是 v1）",
      repo.KNOWN_DISPOSITIONS_SCHEMAS.includes("sukisu-dispositions-v1")
      && KNOWN_LEDGER_SCHEMAS.includes("sukisu-dispositions-v1"));
    check("v2 的两个新字段仓库那份认、公示页也带得出来", (() => {
      const [n] = repo.parseDispositions({
        schema: repo.DISPOSITIONS_SCHEMA,
        dispositions: [{
          kind: "revoke", reason: "malware", by: "gh:b@1", at: "2026-10-17T00:00:00Z", id: "mod_x",
          subject: { coolapkUid: "99999999" }, evidence: [{ file: `evidence/${"f".repeat(64)}.json` }],
        }],
      });
      const view = normalizeDispositions({
        schema: repo.DISPOSITIONS_SCHEMA,
        dispositions: [{ kind: "revoke", reason: "malware", by: "gh:b@1", at: "2026-10-17T00:00:00Z", id: "mod_x", subject: n.subject, evidence: n.evidence }],
      });
      return n.subject?.coolapkUid === "99999999" && n.evidence.length === 1
        && view.items[0].subject?.coolapkUid === "99999999" && view.items[0].evidence.length === 1;
    })());
    // 证据文件的形状：写入端（§8 固化那一步）与展示端（这一页）认的必须是同一个正则。
    check("证据文件名那把正则两端同值", repo.EVIDENCE_FILE_RE.source === LEDGER_EVIDENCE_FILE_RE.source,
      `${repo.EVIDENCE_FILE_RE.source} / ${LEDGER_EVIDENCE_FILE_RE.source}`);

    // 这一组是「真生产者 → 公示页消费者」的闭环：拿索引仓库那份固化模块产出的**真实字节**，
    // 走公示校验，再走这一页的 URL 推导。三处任何一处漂移，这里就红，而不是页面上少一块。
    const harvestPath = resolve(dirname(dispPath), "harvest-evidence.mjs");
    if (!existsSync(harvestPath)) {
      skip("§8 固化的产物进得了公示、也推得出地址", "索引仓库那边还没有 harvest-evidence.mjs（该分支尚未合入）");
    } else {
      const hv = await import(pathToFileURL(harvestPath).href);
      const match = {
        filePath: "pending/probe_mod/7.json",
        commitSha: "0123456789abcdef0123456789abcdef01234567",
        commitSubject: "pending: probe_mod 7 (#999)",
        pr: 999,
        prUrl: "https://github.com/o/r/pull/999",
        record: {
          id: "probe_mod", name: "P", author: "p", description: "d",
          versions: [{ version: "v7", versionCode: 7, zipUrl: "https://x/y.zip", size: 10, sha256: "a".repeat(64) }],
          source: "https://www.coolapk.com/feed/1", uploader: "p", coolapkUid: "99999999",
          pledge: { version: "pledge-v1", atMs: 1 }, ownership: { nonce: "n", proofPrefix: "p", via: "bio", verifiedAt: 1 },
          identity: { username: "pnickname", level: 3 }, storage: "github-release-asset",
          releaseTag: "assets-v1", assetName: `${"a".repeat(64)}.zip`, submittedAt: "2026-10-12T00:00:00.000Z",
        },
      };
      const obj = hv.buildEvidence({ match, packages: null, reportWhy: "夹具：不取评论" });
      const bytes = hv.canonicalBytes(obj);
      const file = hv.evidencePathFor(bytes);
      check("固化的产物文件名过两端那把正则", repo.EVIDENCE_FILE_RE.test(file) && LEDGER_EVIDENCE_FILE_RE.test(file), file);
      const fields = hv.ledgerFieldsFrom({ ok: true, files: [{ path: file, bytes, evidence: obj }] }, new Date("2026-10-17T00:00:00Z"));
      const entry = {
        kind: "revoke", reason: "malware", by: "https://github.com/o/r/issues/3#issuecomment-1",
        at: "2026-10-17T00:00:00Z", id: "probe_mod", coolapkUid: "99999999", ...fields,
      };
      let normEntry = null;
      let normErr = "";
      try {
        [normEntry] = repo.parseDispositions({ schema: repo.DISPOSITIONS_SCHEMA, dispositions: [entry] }, "selftest");
      } catch (e) {
        normErr = e.message;
      }
      check("固化的产物填进公示后，索引仓库那份判得动", !!normEntry && normEntry.evidence[0].file === file, normErr);
      const view = normalizeDispositions({ schema: repo.DISPOSITIONS_SCHEMA, dispositions: [normEntry || entry] });
      check("公示页把同一条的 subject 与 evidence 原样带出来",
        view.items[0].subject?.coolapkUid === "99999999" && view.items[0].evidence[0]?.file === file,
        JSON.stringify(view.items[0].evidence));

      // URL 推导：两种部署各一档，再加「形状不对的一律不取」（公示是人在 PR 里写的，
      // 那一格要是能写 `https://别处/x.json`，公示页就替投稿者发了一次跨站请求）。
      const saved = CONFIG.DISPOSITIONS_URL;
      try {
        CONFIG.DISPOSITIONS_URL = "https://api.example.dev/dispositions.json";
        check("镜像部署下证据地址推成 /evidence/<sha>.json",
          evidenceUrlFor(file) === `https://api.example.dev/${file}`, evidenceUrlFor(file));
        CONFIG.DISPOSITIONS_URL = "https://raw.example.com/o/r/main/json/dispositions.json";
        check("直给仓库部署下证据地址越过 json/ 那一层",
          evidenceUrlFor(file) === `https://raw.example.com/o/r/main/${file}`, evidenceUrlFor(file));
        CONFIG.DISPOSITIONS_URL = "https://api.example.dev/dispositions.json";
        const bad = ["https://evil.tld/evidence/x.json", "evidence/../x.json", "evidence/" + "a".repeat(63) + ".json", "", null, "evidence/" + "a".repeat(64) + ".json?x=1"];
        check("形状不对的证据指针一律推不出地址", bad.every((b) => evidenceUrlFor(b) === ""), bad.filter((b) => evidenceUrlFor(b) !== "").join(","));

        // 上面那条只证明「函数返回空串」。真正要守的是**调用点不发请求** —— 拿空串去 `fetch("")`
        // 会打到当前页面所在的主机，那种形状下公示页就在替一条它并不认识的证据发跨站请求。
        // 所以这里换成假 fetch，直接数它被调用了几次、打到哪儿。
        const calls = [];
        const realFetch = globalThis.fetch;
        globalThis.fetch = async (u) => {
          calls.push(String(typeof u === "string" ? u : u.url));
          return new Response('{"schema":"sukisu-evidence-v1"}', { status: 200, headers: { "content-type": "application/json" } });
        };
        try {
          const miss = await fetchEvidence("https://evil.tld/evidence/" + "a".repeat(64) + ".json");
          const miss2 = await fetchEvidence("evidence/" + "b".repeat(63) + ".json");
          const good = "evidence/" + "c".repeat(64) + ".json";
          const hit = await fetchEvidence(good);
          check(
            "取证据：形状不对一次请求都不发；形状对才打到推导出来的那个地址",
            calls.length === 1 &&
              miss.ok === false && miss2.ok === false && hit.ok === true &&
              calls[0] === `https://api.example.dev/${good}`,
            `calls=${JSON.stringify(calls)} miss=${String(miss.reason).slice(0, 24)} miss2=${String(miss2.reason).slice(0, 24)}`
          );
          await fetchEvidence(good);
          check("同一枚证据第二次取用缓存，不再打网络", calls.length === 1, `calls=${calls.length}`);
        } finally {
          globalThis.fetch = realFetch;
        }
      } finally {
        CONFIG.DISPOSITIONS_URL = saved;
      }
    }

    // 高仿头卡读的字段必须在 Worker 那份白名单里：不在就等于那一格永远显示「没采到」，
    // 而页面看起来仍然是对的（这一条就是 goods_count 那三个字段被发现没进快照的方式）。
    const workerIdx = [process.env.WORKER_INDEX_SRC, "../../sukisu/contrib/worker/src/index.ts", "../../contrib/worker/src/index.ts", "../contrib/worker/src/index.ts"]
      .filter(Boolean).map((p) => resolve(here, p)).find((p) => existsSync(p));
    if (!workerIdx) {
      skip("头卡读的字段都在后端采到的那份白名单里", "找不到 worker/src/index.ts");
    } else {
      const src = readFileSync(workerIdx, "utf8");
      const m = src.match(/const IDENTITY_KEYS = \[([\s\S]*?)\] as const/);
      const keys = m ? [...m[1].matchAll(/'([^']+)'/g)].map((x) => x[1]) : [];
      const PAGE_FIELDS = ["username", "displayUsername", "level", "bio", "regdate", "logintime", "userBigAvatar", "follow", "fans", "be_like_num"];
      const missing = PAGE_FIELDS.filter((k) => !keys.includes(k));
      check("头卡读的字段都在后端采到的那份白名单里", !!m && missing.length === 0, m ? missing.join(",") : "没找到 IDENTITY_KEYS 那个常量");
    }


    // 选择器集合从仓库那份的**归一化输出**里取，不抄常量：它才是「公示里可能出现哪些命中条件」的定义。
    const norm = repo.parseDispositions({
      schema: repo.DISPOSITIONS_SCHEMA,
      dispositions: [{ kind: "revoke", reason: "other", by: "b", at: "2026-10-11T00:00:00Z", id: "a", versionCode: 1, sha256: "f".repeat(64), coolapkUid: "99999999" }],
    })[0];
    const repoSel = ["id", "versionCode", "sha256", "coolapkUid", "kind", "reason", "by", "at", "note", "verify"].filter((k) => k in norm);
    const frontSel = SELECTOR_KEYS.filter((k) => repoSel.includes(k));
    check("公示页取的选择器与仓库那份归一化结果同名同集合", frontSel.length === SELECTOR_KEYS.length && SELECTOR_KEYS.every((k) => repoSel.includes(k)), repoSel.join(","));

    // 证据指针的形状：写入端（revoke.mjs）与展示端（bySeal / byLink）必须判得完全一致。
    // 漂移的两种后果都不是红，而是公示里出现「写着像链接却点不开」或「能点却不给点」。
    const revokePath = resolve(dirname(dispPath), "revoke.mjs");
    const revoke = existsSync(revokePath) ? await import(pathToFileURL(revokePath).href) : null;
    if (!revoke?.MACHINE_SEAL_RE) {
      // 写入端还没有这条规则 == contrib/repo 的工作树停在还没合入它的分支上。
      // 跳过而不是放行：skip 会出现在总结里，而 --require-backend 会把它升级成失败。
      skip("指针形状两端一致", "写入端 revoke.mjs 还没有导出 MACHINE_SEAL_RE（索引仓库那边尚未合入）");
    } else {
      const SEAL = "ci:audit@" + "ab".repeat(20);
      const LEGACY = "https://github.com/o/r/issues/33#issuecomment-123456";
      check("写入端认的机器章，公示页一定认得出 sha", revoke.MACHINE_SEAL_RE.test(SEAL) && bySeal(SEAL) === "ab".repeat(20));
      // main 上还有 5 条旧形状的记录：读的一侧必须继续把它们点得开，
      // 否则公示页会把已经发生过的处置念成「没有证据」（那是丢历史，不是收紧）。
      check("旧版评论 URL 在公示页仍然点得开（那 5 条已在 main 上的记录）", byLink(LEGACY) === LEGACY);
      const drift = [
        SEAL,
        "ci:audit@" + "ab".repeat(19),
        "ci:audit@" + "AB".repeat(20),
        revoke.SEAL_PENDING_BY,
        "ci:audit@head",
        LEGACY,
        "gh:me@issuecomment-123456",
        "https://github.com/o/r/issues/33",
        "https://github.com.evil.tld/o/r/issues/33#issuecomment-1",
        "https://evil.example.com/o/r/issues/33#issuecomment-1",
        "",
      ].filter((s) => revoke.MACHINE_SEAL_RE.test(s) !== Boolean(bySeal(s)));
      check("机器章形状在写入端与公示页判得完全一致", drift.length === 0, drift.join(" | "));
      // 待盖值能过写入端（公示 PR 的第一枚提交要用它），但它永远不算一枚章 ——
      // 公示页把它认成章就等于把「还没盖」显示成「已被一次运行钉死」。
      check("待盖值在写入端合法、在两端都不算章",
        revoke.SEAL_PENDING_BY === "ci:audit@pending" &&
          !revoke.MACHINE_SEAL_RE.test(revoke.SEAL_PENDING_BY) &&
          bySeal(revoke.SEAL_PENDING_BY) === "" &&
          byLink(revoke.SEAL_PENDING_BY) === ""
      );
    }
  }

  /* ------------------------------------------------ P4：申诉入口与「只有机器审核」的文案
     公示页那段「不服去哪儿说话」以前抄的是审核端的标记（#human-approved）。标记删了，
     这一格的对账换个方向继续钉：**站内不许再出现任何「有人可以签它进来」的说法**，
     而审核端与写入端那套机器章的字面必须一字不差。 */
  const html = readFileSync(resolve(here, "../public/index.html"), "utf8");
  check(
    "公示页的申诉段存在，地址由脚本从 config 填",
    html.includes('id="inc-appeal-where"') && /renderIncAppeal\(\)/.test(appSrc) && /CONFIG\.ISSUES_URL/.test(appSrc)
  );
  // 第一屏那一层是新加的，但它只在自己被画出来的时候才存在：容器、调用点、降级那三格的措辞
  // 都在源码里钉一遍 —— 少一条就是页面上少一块而 selftest 仍然是绿的。
  check(
    "公示页的人卡层三件齐：容器、渲染调用、按条那一层的分界",
    html.includes('id="inc-people"') && html.includes('id="inc-detail"') && html.includes('id="inc-list-head"')
      // 这一条是**文本判据**，所以必须挡住「把调用注释掉」这种形状：只看 `renderPeopleWall(` 在不在，
      // 注释掉它的那一发变异照样绿（2026-10-17 实测到）。负向断言把注释行排除掉。
      && /^(?! *\/\/) *renderPeopleWall\(shown, q\);/m.test(appSrc) && /groupPeople/.test(appSrc)
  );
  check(
    "没有 subject 的条目走降级那一格，措辞不是「没有处置」",
    /pc-wall__none/.test(appSrc) &&
      /因此下方按条列出的就是全部内容/.test(appSrc) &&
      /仅在下方按条列出/.test(appSrc)
  );
  check(
    "证据取不到时说的是取不到，不是一片空白",
    /es--miss/.test(appSrc) && /\$\{ref\.file\}：\$\{res\.reason\}/.test(appSrc)
  );
  // 03 那一层的语义整块换掉了（人工结论 → 机器章），而它对 main 上那 5 条旧形状的记录
  // 必须说不同的话：给一条评论 URL 戴上「机器章」的帽子，就是公示页在替它编一个不存在的凭据。
  const cssSrc = readFileSync(resolve(here, "../public/styles/panel.css"), "utf8");
  check(
    "03 那一层按 by 的形状分两支：存档凭据说凭据、旧版评论说评论，且人工那一层不再存在",
    /bySeal\(item\.by\)/.test(appSrc) &&
      /存档凭据：该处置由哪一次运行写入/.test(appSrc) &&
      /旧版处置证据：一条可打开的评论/.test(appSrc) &&
      !/ec__layer--human/.test(appSrc) &&
      !/人工结论/.test(appSrc) &&
      !/function humanLayer/.test(appSrc),
    (appSrc.match(/ec__layer--human|人工结论|humanLayer/g) || []).join(",") || "形状齐"
  );
  check(
    "03 那一层的样式跟着改名一起换（改了类名没改 CSS = 那一层没有左边框）",
    /\.ec__layer--seal \{/.test(cssSrc) && !/\.ec__layer--human/.test(cssSrc)
  );
  // LEGEND 那一格是很多人读这一页的唯一一段解释。它如果还说「看那条评论的作者」，
  // 就是在替新版公示编一个并不存在的署名 —— 而这一页下面那 5 条旧记录确实还是评论，
  // 所以两种形状都要说到，缺一种就是假陈述。
  check(
    "LEGEND 讲 by 的那一格：新记录说自动标记、换代前旧记录说评论链接两种形状都说到，且不再说「看那条评论的作者」",
    /标明该处置由哪一次自动检查确定/.test(appSrc) &&
      /换代前的旧记录以评论链接展示/.test(appSrc) &&
      !/看那条评论的作者/.test(appSrc),
    (appSrc.match(/看那条评论的作者/g) || []).length + " 处旧说法还在"
  );
  check(
    "申诉段不再指人「去 by 那条 issue 回帖」，也不承诺有人来签",
    !html.includes("「证据」指向的 issue") &&
      html.includes("请在议题中说明具体哪一项判定有误") &&
      html.includes("本站没有人工审批"),
    "申诉段形状不对"
  );
  check(
    "说明页管线里那一格的强调类改名了也还在（.flow .human → .flow .gate，漏一边就是那一行没有底色）",
    /\.flow \.gate \{/.test(cssSrc) && html.includes('<li class="gate">') && !/\.flow \.human/.test(cssSrc) &&
      !html.includes('class="human"')
  );
  check(
    "高仿头卡固定用那套配色，不跟随站点主题（spec §6.2）",
    /\.ck__cover \{[\s\S]{0,400}?#131a22/.test(cssSrc) && /\.ck__lv \{[\s\S]{0,200}?#23c76a/.test(cssSrc)
  );
  check(
    "申诉地址没配置时写的是「尚未配置」，不给假链接",
    /尚未配置申诉地址/.test(appSrc)
  );
  check(
    "config 里的申诉地址要么为空、要么是一条 https 的 issues 列表",
    CONFIG.ISSUES_URL.trim() === "" || /^https:\/\/[^\s]+\/issues\/?$/.test(CONFIG.ISSUES_URL.trim()),
    CONFIG.ISSUES_URL
  );

  const pubCandidates = [
    process.env.REPO_PUBLISH_SRC,
    "../../sukisu/contrib/repo/scripts/publish-from-main.mjs",
    "../../contrib/repo/scripts/publish-from-main.mjs",
    "../contrib/repo/scripts/publish-from-main.mjs",
  ].filter(Boolean);
  const pubPath = pubCandidates.map((p) => resolve(here, p)).find((p) => existsSync(p));
  if (!pubPath) {
    const msg = `找不到索引仓库的盖章脚本（试过：${pubCandidates.join(" / ")}）`;
    if (REQUIRE_BACKEND) check("索引仓库盖章脚本必须存在（--require-backend）", false, msg);
    else skip("机器审核文案与审核端一致性校验", msg, 3);
  } else {
    console.log(`  机器审核契约另一端：${pubPath}`);
    const pub = await import(pathToFileURL(pubPath).href);
    // 审核端**没有**人工签这一格 == 站内那句「只有机器审核」是真的。
    // 这一条的方向要读对：它不是「文案抄审核端」，而是「谁把人工签加回审核端，就必须同时回来
    // 改站内的承诺」—— 加了人不改文案，用户会继续以为没人能签；这比少一根钉子严重。
    check(
      "审核端确实没有人工签那一格（站内因此可以写「只有机器审核」）",
      pub.findHumanApprovals === undefined &&
        pub.REQUIRED_SIGNERS === undefined &&
        pub.HUMAN_APPROVAL_MARKER === undefined,
      `findHumanApprovals=${typeof pub.findHumanApprovals} REQUIRED_SIGNERS=${pub.REQUIRED_SIGNERS} HUMAN_APPROVAL_MARKER=${pub.HUMAN_APPROVAL_MARKER}`
    );
    check(
      "站内不许再出现「有人可以签它进来」那三种说法",
      !html.includes("#human-approved") && !html.includes("两个不同的人") && !html.includes("人工审核"),
      ["#human-approved", "两个不同的人", "人工审核"].filter((s) => html.includes(s)).join(" | ")
    );
    // 公示页写的机器章字面必须与写入端导出的常量同源：抄一份字面就会漂，
    // 而漂了的那一份是给用户看的，没人会去对。
    const revokeForCopy = await import(pathToFileURL(resolve(dirname(pubPath), "revoke.mjs")).href).catch(() => null);
    check(
      "公示页讲的机器章字面就是写入端那个前缀（不抄第二本账）",
      !revokeForCopy || html.includes(revokeForCopy.MACHINE_SEAL_PREFIX),
      revokeForCopy ? `MACHINE_SEAL_PREFIX=${revokeForCopy.MACHINE_SEAL_PREFIX}` : "没有写入端可比"
    );
  }

  /* ------------------------------------------ 下架队列那一格（公示页唯一说「链还在动」的读数）
     行为判据：给 fetchReportQueue 灌几种应答，看它什么时候给数、什么时候该闭嘴。
     这一格里最要不得的是「兜一个 0」：那格存在的理由就是说「我们不知道」，
     兜成 0 等于把「自动下架停住了」伪装成「没人被举报」——两句相反的话在页面上长得一样。 */
  {
    const { fetchReportQueue } = await import("../public/scripts/api.js");
    const realFetch = globalThis.fetch;
    const answer = async (body, status = 200) => {
      globalThis.fetch = async () =>
        new Response(typeof body === "string" ? body : JSON.stringify(body), {
          status,
          headers: { "content-type": "application/json" },
        });
      try {
        return await fetchReportQueue();
      } finally {
        globalThis.fetch = realFetch;
      }
    };
    const ok = (o) => o && typeof o === "object";
    try {
      const good = await answer({
        ok: true, available: true, schema: "sukisu-report-queue-v1", by: "ledger-cron",
        at: "2026-10-22T03:00:00.000Z", atMs: 1, scanned: 12, reports: 3, artifacts: 2,
        opened: 2, pr: "https://x/pull/3", blocked: "", truncated: false,
      });
      check(
        "available:true 且两个数都在 ⇒ 读出 artifacts/reports/at",
        ok(good) && good.artifacts === 2 && good.reports === 3 && good.at === "2026-10-22T03:00:00.000Z",
        JSON.stringify(good)
      );
      const empty = await answer({
        ok: true, available: true, schema: "sukisu-report-queue-v1", by: "ledger-cron",
        at: "2026-10-22T03:00:00.000Z", atMs: 1, scanned: 0, reports: 0, artifacts: 0,
        opened: 0, pr: "", blocked: "", truncated: false,
      });
      check(
        "真的空队列读出 0，不并被当成「拿不到数」",
        ok(empty) && empty.artifacts === 0,
        JSON.stringify(empty)
      );
      const neg = [];
      for (const body of [
        { ok: true, available: false, reason: "定时器还没跑过第一轮" },
        "{ 坏掉的",
        { ok: true, available: true, schema: "v0", by: "ledger-cron", at: "x", reports: 1, artifacts: 1 },
        { ok: true, available: true, schema: "sukisu-report-queue-v1", by: "某个人", at: "x", reports: 1, artifacts: 1 },
        { ok: true, available: true, schema: "sukisu-report-queue-v1", by: "ledger-cron", at: "x", reports: -1, artifacts: 1 },
        { ok: true, available: true, schema: "sukisu-report-queue-v1", by: "ledger-cron", at: "x", reports: "x", artifacts: 1 },
        { ok: true, available: true, schema: "sukisu-report-queue-v1", by: "ledger-cron", at: "x", artifacts: 1 },
        { ok: true, available: true, schema: "sukisu-report-queue-v1", by: "ledger-cron", at: "x", reports: 1 },
      ]) {
        neg.push(await answer(body));
      }
      for (const st of [404, 500, 503]) neg.push(await answer({ ok: true, available: true, reports: 1, artifacts: 1 }, st));
      globalThis.fetch = async () => { throw new Error("网络断了"); };
      let threw = null;
      try { threw = await fetchReportQueue(); } catch (e) { threw = "抛出来了"; } finally { globalThis.fetch = realFetch; }
      neg.push(threw);
      check(
        "八种不可用 + 三种 HTTP 非 2xx + 网络抛错 ⇒ 一律 null，一个数字都不带出来",
        neg.every((x) => x === null),
        JSON.stringify(neg.map((x) => (x === null ? "null" : typeof x === "object" ? `obj:${x.artifacts}` : String(x))))
      );
      check("网络失败不往上抛（那一格是附属信息，不该把整页拖成失败态）", threw === null, String(threw));
    } catch (e) {
      check("fetchReportQueue 的行为判据能跑起来", false, String((e && e.message) || e));
    }
    check(
      "队列只打 GET /reports：路径由 url() 拼，不抄第二本 API_BASE",
      /fetchWithTimeout\(url\("\/reports"\), \{ method: "GET"/.test(apiSrc),
      apiSrc.split("\n").filter((l) => l.includes('"/reports"')).join(" ⏎ ")
    );
    const paintBody = (/function paintReportQueue\(\) \{([\s\S]*?)\n\}/.exec(appSrc) || [, ""])[1];
    check(
      "公示页那一格三件齐：容器在 html 里、渲染点不是注释、画的顺序是「先藏起来，只有拿到数才亮」",
      html.includes('id="inc-queue"') &&
        /^(?! *\/\/) *loadReportQueue\(\);/m.test(appSrc) &&
        paintBody.includes('box.hidden = true;') &&
        paintBody.indexOf("box.hidden = true;") < paintBody.indexOf("if (!q) return;") &&
        paintBody.indexOf("box.hidden = true;") < paintBody.indexOf("box.hidden = false;") &&
        /^ {2}box\.hidden = false;/m.test(paintBody),
      `画的函数体${paintBody ? "找到了" : "没找到"}；少一件就是页面上永远没有那一行，而 selftest 照样绿`
    );
    check(
      "那一格说的两件事都在文案里：按模块数说、以及「截至」那一轮的时刻",
      /尚有 \$\{q\.artifacts\} 个模块等待下架/.test(appSrc) &&
        /截至 /.test(appSrc) &&
        /来自 \$\{q\.reports\} 条成立的举报/.test(appSrc)
    );
  }

  // ---- 舞台手势的输入区豁免（P0）/ 会话令牌的 transient 档（P1-1）/
  //      换包入口（P1-2）/ 会话档确认层不画签名行（P2-4）------
  // 这四组钉的都是「改回原样也不会报错」的边界：左右键在输入框里换卡、断网一次删令牌、
  // 换包按钮消失、会话档自相矛盾 —— 页面全都照常能跑，只是用户在别的地方吃亏。
  {
    // ① 键盘豁免：切片到 keydown 之后 600 字符内，必须有 input/textarea 这一道。
    // 为什么要切片而不是全文 includes：app.js 别处也有 closest("input…")，全文匹配等于
    // 拿一句无关的代码给这一处盖章（同一个假绿形状，painted() 的注释里写过一次）。
    const kdIdx = appSrc.indexOf('document.addEventListener("keydown"');
    const kdSlice = kdIdx >= 0 ? appSrc.slice(kdIdx, kdIdx + 600) : "";
    check(
      "舞台的键盘左右键在输入框里不换卡（keydown 里有 input/textarea 豁免）",
      kdIdx >= 0 && /closest\(\s*"input, textarea/.test(kdSlice),
      kdIdx < 0 ? "找不到 keydown 监听" : `切片里没有 input/textarea 豁免：${JSON.stringify(kdSlice.slice(0, 120))}…`
    );
    // ② 拖拽豁免：pointerdown 里同一道，跟 .stage__arrow 那串排除并列。
    const pdIdx = appSrc.indexOf('stage.addEventListener("pointerdown"');
    const pdSlice = pdIdx >= 0 ? appSrc.slice(pdIdx, pdIdx + 700) : "";
    check(
      "舞台的横向拖拽在输入框里不换卡（pointerdown 里有 input/textarea 豁免）",
      pdIdx >= 0 && /closest\(\s*"input, textarea/.test(pdSlice),
      pdIdx < 0 ? "找不到 pointerdown 监听" : "textarea 里横向拖选 >40px 会被当成一次翻页"
    );

    // ③ 令牌的 transient 档：api.js 那边要真的分档，app.js 那边要真的只在非 transient 时清。
    // 只查「有没有 transient 这个词」不够 —— 还得钉住三处返回：fetch 抛、5xx/429、读不懂的应答。
    const csIdx = apiSrc.indexOf("export async function checkSession");
    const csBody = csIdx >= 0 ? apiSrc.slice(csIdx, apiSrc.indexOf("export async function revokeSession")) : "";
    const transientReturns = (csBody.match(/return\s*\{\s*ok:\s*false,\s*transient:\s*true\s*\}/g) || []).length;
    check(
      "checkSession 分出 transient 档：网络异常 / 5xx·429 / 非 JSON 都不许当成「令牌无效」",
      csIdx >= 0 &&
        transientReturns >= 2 &&
        // 只有 401/403 是确定无效，其余非 ok 状态一律 transient（5xx / 429 / 404 端点没上线）
        /res\.status\s*!==\s*401\s*&&\s*res\.status\s*!==\s*403/.test(csBody),
      `transient 返回点 ${transientReturns} 处（期望 ≥2：fetch 抛 + 非 JSON 应答各一处）；` +
        "还缺「只有 401/403 非 transient」那一条 —— 少了它，一次 502 就能清空所有人的令牌"
    );
    check(
      "refreshSession 只在非 transient 时 clearSession（问不到答案的那一档不动 localStorage）",
      /if\s*\(\s*!res\s*\|\|\s*!res\.transient\s*\)\s*clearSession\(\);/.test(appSrc),
      "clearSession() 没被 transient 条件包住 —— 一次网络抖动就能销毁令牌"
    );

    // ④ 换包入口：zipCard() 里必须真的调 requestSwap，否则那 45 行是死代码。
    const zcIdx = appSrc.indexOf("function zipCard(card)");
    const rsIdx = appSrc.indexOf("function requestSwap(card)");
    const zcBody = zcIdx >= 0 && rsIdx > zcIdx ? appSrc.slice(zcIdx, rsIdx) : "";
    check(
      "队列墙每块有换包入口：zipCard() 里调 requestSwap(card)",
      zcIdx >= 0 && rsIdx > zcIdx && /requestSwap\(\s*card\s*\)/.test(zcBody),
      zcIdx < 0 ? "找不到 zipCard" : "requestSwap 全仓零调用点，换包链路是死代码"
    );
    check(
      "换包入口在启动序列里仍然被绑定（bindSwap() 还在 init 里）",
      /runStep\("bindSwap", \(\) => bindSwap\(\)\);|^ {2}bindSwap\(\);/m.test(appSrc),
      "bindSwap() 没被调用，点 ↻ 只会打开一个没人接的选包框"
    );

    // ⑤ 会话档的确认层不许再画「这一整套共用的签名」那一行 —— 会话档没有 nonce，
    //    那一行只会落到「现在没有可抄的一串」，与上面「这一次不用改签名」自相矛盾。
    const ocIdx = appSrc.indexOf("function openConfirm()");
    const ccIdx = appSrc.indexOf("function closeConfirm()");
    const ocBody = ocIdx >= 0 && ccIdx > ocIdx ? appSrc.slice(ocIdx, ccIdx) : "";
    check(
      "会话档的确认层整行不渲染「共用的签名」（被 viaSession 包住，连容器一起）",
      ocIdx >= 0 &&
        /const viaSession = sessionFor\(fieldValue\("coolapkUid"\)\);/.test(ocBody) &&
        /if\s*\(\s*!viaSession\s*\)\s*\{[\s\S]{0,400}?proofLine/.test(ocBody),
      "会话档仍会追加签名行，用户看到「不用改签名」与「没有可抄的一串」并排"
    );
    // 正向那一半也不能丢：非会话档必须照旧画出来（否则这一改就是把整行删了了事）。
    check(
      "非会话档的确认层照旧画签名行（proofTextOf 仍在 openConfirm 里）",
      /proofTextOf\(\)\.then\(/.test(ocBody) && /本次上传共用的签名：/.test(ocBody),
      "整行被删掉了 —— 会话档之外的人再也看不到要抄的那一串"
    );
  }

  // ---- 首屏性能三项（Turnstile 按需加载 / 字体长缓存 / 后端域 preconnect）------
  // 这三样都是「改回原样也不会报错」的改动：把它们换回无条件加载、换回通配、删掉 preconnect，
  // 页面照样能跑，只是每个访客多付一次第三方请求、或者拼错的字体路径被当字体缓存一年。
  // 所以钉的不是实现细节，是三条能被改坏的边界。
  {
    const headersPath = resolve(here, "../public/_headers");
    const headers = existsSync(headersPath) ? readFileSync(headersPath, "utf8") : "";
    // 逐文件列 + 每个块都要有同一句 Cache-Control：少一行就等于那个字重没长缓存。
    const woff2Files = ["chakrapetch-600", "chakrapetch-700", "plexmono-400", "plexmono-500", "plexmono-600"].map(
      (n) => `/fonts/${n}.woff2`
    );
    const missing = woff2Files.filter((p) => !headers.includes(p));
    check(
      "_headers 把 5 个真实字体文件逐个列了出来（通配换成清单，漏一个那个字重就没有长缓存）",
      headers !== "" && missing.length === 0,
      `缺：${missing.join("、") || "（整个文件都没读到）"}`
    );
    // 注释里要能写「别用 *.woff2 通配」这句话，所以只看去掉 `#` 注释行之后的规则本身。
    const headerRules = headers
      .split("\n")
      .filter((line) => !/^\s*#/.test(line))
      .join("\n");
    check(
      "_headers 不再用 /fonts/*.woff2 通配",
      headers !== "" && !/\*\.woff2/.test(headerRules),
      "Pages 的 _headers 没命中时回的是 200 + index.html，通配会给拼错的字体路径盖上 immutable"
    );
    check(
      "_headers 每条规则都带 immutable + 一年的 max-age",
      headers !== "" && (headers.match(/Cache-Control: public, max-age=31536000, immutable/g) || []).length === woff2Files.length,
      `Cache-Control 行数对不上字体文件数（${woff2Files.length}）`
    );
    // P3-37 / P3-45：全站无内联脚本、无内联样式之后，CSP 不该再带 'unsafe-inline'；补齐 nosniff /
    // frame-ancestors / worker-src；turnstile.html 的样式已外置（不再有 <style> 或 style= 属性）。
    const cspLine = (headerRules.match(/Content-Security-Policy:\s*(.+)/) || [, ""])[1];
    check(
      "_headers 的 CSP 已收紧：script-src/style-src 都不含 'unsafe-inline'，且带 nosniff / frame-ancestors 'none' / worker-src",
      headers !== "" &&
        cspLine !== "" &&
        !/unsafe-inline/.test(cspLine) &&
        /worker-src 'self'/.test(cspLine) &&
        /frame-ancestors 'none'/.test(cspLine) &&
        /X-Content-Type-Options: nosniff/.test(headers) &&
        /style-src 'self'/.test(cspLine) &&
        /script-src 'self' https:\/\/challenges\.cloudflare\.com/.test(cspLine),
      `CSP=${cspLine || "(没找到)"}`
    );
    const turnstileHtml = readFileSync(resolve(here, "../public/turnstile.html"), "utf8");
    check(
      "index.html 与 turnstile.html 都不再有内联脚本 / 内联样式：主题与身份预刷已外置为 boot-*.js，turnstile 样式已外置为 styles/turnstile.css",
      !/<style[\s>]/i.test(html) &&
        !/\sstyle="/i.test(html) &&
        !/<script(?![^>]*\bsrc=)/i.test(html) &&
        !/<style[\s>]/i.test(turnstileHtml) &&
        !/\sstyle="/i.test(turnstileHtml) &&
        !/<script(?![^>]*\bsrc=)/i.test(turnstileHtml) &&
        /<link rel="stylesheet" href="\.\/styles\/turnstile\.css"/.test(turnstileHtml) &&
        /<script src="\.\/scripts\/boot-theme\.js"><\/script>/.test(html) &&
        /<script src="\.\/scripts\/boot-auth\.js"><\/script>/.test(html) &&
        existsSync(resolve(here, "../public/styles/turnstile.css"))
    );

    const turnstileBridge = readFileSync(resolve(here, "../public/scripts/turnstile-bridge.js"), "utf8");
    check(
      "Turnstile bridge 透传错误码，并区分可重试错误(onError)与页面无法恢复错误(onFatalError)",
      /function notifyFatalError\(message\)/.test(turnstileBridge) &&
        /typeof b\.onFatalError === "function"/.test(turnstileBridge) &&
        /const reason = code \? `\$\{code\}:\$\{message\}` : message;/.test(turnstileBridge) &&
        /\{ code: code \|\| "" \}/.test(turnstileBridge) &&
        /\{ code: "render" \}/.test(turnstileBridge) &&
        /if \(retry\) notifyError\(reason\);\s*else notifyFatalError\(reason\);/.test(turnstileBridge),
      "bridge 丢错误码或把致命错误继续走可重试通道 —— App 日志看不到根因，或页面重试按钮变成摆设"
    );

    // Turnstile 脚本只该由 ensureTurnstile() 那一处拉起。首屏无条件加载是本仓库刚改掉的事，
    // 有人把 loadTurnstile() 加回 init() 或模块顶层，这三条断言里第一条会先响。
    const ensureIdx = appSrc.indexOf("function ensureTurnstile()");
    const loadDefIdx = appSrc.indexOf("function loadTurnstile()");
    const ensureBody = ensureIdx >= 0 && loadDefIdx > ensureIdx ? appSrc.slice(ensureIdx, loadDefIdx) : "";
    const loadCalls = (appSrc.match(/(?<![A-Za-z0-9_.$])loadTurnstile\(\)/g) || []).length;
    check(
      "loadTurnstile() 的定义在 ensureTurnstile() 之后，且全文件只有两处提及（定义 + 唯一调用）",
      ensureIdx >= 0 && loadDefIdx > ensureIdx && loadCalls === 2,
      `定义位置 ensure=${ensureIdx} load=${loadDefIdx}；loadTurnstile() 出现 ${loadCalls} 次（期望 2：定义里的 function 与 ensureTurnstile 里的那一句）`
    );
    check(
      "拉起脚本的那一句就在 ensureTurnstile() 体内（首屏不加载 Turnstile）",
      ensureBody.includes("loadTurnstile();"),
      "ensureTurnstile 体内找不到 loadTurnstile(); —— 脚本会被别处拉起来"
    );
    // 失败出口：没有 onerror + 超时，turnstileStarted 一旦置 true 就再也回不到 false，
    // 用户除了刷新页面没有第二条路。这两条一起钉住「可重试」这个能力本身。
    check(
      "Turnstile 加载有失败出口：script.onerror + 15 秒看门狗都会把 turnstileStarted 复位",
      /script\.onerror = \(\) => finish\(false\);/.test(appSrc) &&
        /setTimeout\(\(\) => finish\(false\), 15000\)/.test(appSrc) &&
        /function turnstileFailed\(\) \{\s*turnstileStarted = false;/.test(appSrc),
      "缺 onerror / 缺超时 / 缺 turnstileStarted 复位 —— 加载失败后用户只能刷新页面"
    );
    check(
      "Turnstile 三个失效回调都清空令牌并重画门禁（过期 / 超时 / 出错）",
      ['"expired-callback"', '"timeout-callback"', '"error-callback"'].every((k) => appSrc.includes(k)) &&
        /function dropTurnstileToken\(\) \{\s*state\.turnstileToken = "";\s*refreshGate\(\);/.test(appSrc),
      "少一个回调就是那种失效之后门禁还亮着，用户拿着废令牌去撞 403"
    );
    // 人机校验必须自己占一格门禁条目 —— 这是 P1-A 的根：没有它，确认层会在没校验时放行。
    const gateBody = appSrc.slice(appSrc.indexOf("function gateItems()"), appSrc.indexOf("function refreshGate()"));
    check(
      "gateItems() 里人机校验占一格：ok 走 turnstileOk()，没过校验时整页就绪判据跟着假",
      /if \(IS_TURNSTILE_CONFIGURED\) \{[\s\S]*?ok: turnstileOk\(\)/.test(gateBody) &&
        /function turnstileOk\(\) \{\s*return Boolean\(state\.turnstileToken\);/.test(appSrc),
      "门禁清单里没有 turnstile 这一格，确认层就还能在没校验时打开"
    );
    check(
      "确认层放行前会检查令牌（openConfirm 里配置了 sitekey 且 !turnstileOk() 直接 return）",
      /if \(IS_TURNSTILE_CONFIGURED && !turnstileOk\(\)\) \{[\s\S]*?return;\s*\}/.test(
        appSrc.slice(appSrc.indexOf("function openConfirm()"), appSrc.indexOf("function closeConfirm()"))
      ),
      "openConfirm 不看令牌就会把用户放进那个盖住校验部件的全屏层（没配 sitekey 时不该拦）"
    );
    check(
      "上传失败与重试都会先处理废令牌（catch 里 dropTurnstileToken，retryBatch 里配置了 sitekey 才判空）",
      /catch \(err\) \{[\s\S]*?dropTurnstileToken\(\);[\s\S]*?showFailure\(err\);/.test(appSrc) &&
        /if \(IS_TURNSTILE_CONFIGURED && !turnstileOk\(\)\) \{[\s\S]*?ensureTurnstile\(\);/.test(
          appSrc.slice(appSrc.indexOf("function retryBatch()"), appSrc.indexOf("function showSuccess("))
        ),
      "令牌是一次性的：不清零，重试发的是同一枚废令牌，用户永远读同一句失败"
    );

    // 后端域的 preconnect 是首屏提速那一半；challenges.cloudflare.com 现在按需加载，
    // 给它 preconnect 等于把刚省下的那条连接又提前建回来。preconnect 改为按 config 动态注入，
    // HTML 里不再写死第二份域名。
    check(
      "index.html 不写死 preconnect；app.js 按 CONFIG.API_BASE / INDEX_URL 动态预连且不预连 Turnstile 域",
      !/<link[^>]*rel="preconnect"/.test(html) &&
        !/preconnect[^>]*challenges\.cloudflare\.com/.test(html) &&
        /function injectPreconnects\(\)/.test(appSrc) &&
        /\[CONFIG\.API_BASE, CONFIG\.INDEX_URL\]/.test(appSrc) &&
        /injectPreconnects\(\);\s*\n\s*\$\("#brand-zh"\)/.test(appSrc),
      "HTML 写死了 preconnect，或 app.js 没有按 config 动态注入"
    );
    check(
      "配置来源 URL（INDEX_URL / ISSUES_URL）写进 DOM 前统一过 safeUrl",
      /const href = safeUrl\(CONFIG\.INDEX_URL\)/.test(appSrc) &&
        /const u = safeUrl\(\(CONFIG\.ISSUES_URL \|\| ""\)\.trim\(\)\)/.test(appSrc) &&
        /if \(!u\) \{/.test(appSrc.slice(appSrc.indexOf("function renderIncAppeal()"), appSrc.indexOf("function renderIncLegend()"))) &&
        /function mirrorDownloadUrl\(href\) \{\s*const clean = safeUrl\(href\);/.test(appSrc)
    );
    check(
      "国内镜像前缀是一组合法的 https 前缀（带尾斜杠、不重复、非空）",
      Array.isArray(CONFIG.GH_PROXY_PREFIXES) &&
        CONFIG.GH_PROXY_PREFIXES.length > 0 &&
        CONFIG.GH_PROXY_PREFIXES.every((p) => /^https:\/\/[^/\s]+\/$/.test(p)) &&
        new Set(CONFIG.GH_PROXY_PREFIXES).size === CONFIG.GH_PROXY_PREFIXES.length,
      "CONFIG.GH_PROXY_PREFIXES 为空、含非 https / 带路径 / 缺尾斜杠的前缀，或有重复"
    );
    check(
      "国内镜像支持多条前缀：浏览器内探测选最快 + 缓存 1 小时 + 兼容旧的 GH_PROXY_PREFIX",
      /const MIRROR_PREFIX_KEY = "sukisu-mirror-prefix";/.test(appSrc) &&
        /const MIRROR_PREFIX_TTL = 60 \* 60 \* 1000;/.test(appSrc) &&
        /Array\.isArray\(CONFIG\.GH_PROXY_PREFIXES\)/.test(appSrc) &&
        /const legacy = String\(CONFIG\.GH_PROXY_PREFIX \|\| ""\)\.trim\(\);/.test(appSrc) &&
        /async function probeMirrorPrefix\(prefix, timeoutMs\) \{/.test(appSrc) &&
        /text\.includes\("Hello World"\)/.test(appSrc) &&
        /function refreshMirrorPrefix\(\) \{/.test(appSrc) &&
        /probeMirrorPrefix\(prefix, MIRROR_PROBE_TIMEOUT_MS\)/.test(appSrc) &&
        /if \(state\.mirror\) refreshMirrorPrefix\(\);/.test(appSrc) &&
        /function readMirrorPrefixCacheEntry\(\) \{/.test(appSrc) &&
        /const at = Number\(saved\.at\);/.test(appSrc) &&
        /Number\.isFinite\(at\)/.test(appSrc) &&
        /state\.mirrorPrefixAt = entry\.at;/.test(appSrc) &&
        /Date\.now\(\) - Number\(state\.mirrorPrefixAt\) <= MIRROR_PREFIX_TTL/.test(appSrc) &&
        /mirrorPrefixes\(\)\.some\(\(p\) => clean\.startsWith\(p\)\)/.test(appSrc),
      "app.js 缺少多前缀探测选优 / 缓存 / 旧配置兼容的实现，或被改回单一 GH_PROXY_PREFIX"
    );
    const probeTimeout = appSrc.match(/const MIRROR_PROBE_TIMEOUT_MS = (\d+);/);
    check(
      "国内镜像探测超时不少于 3 秒（2.5 秒会把 v4 偶发 2.9 秒的 TLS 握手误判成不可用）",
      Boolean(probeTimeout) && Number(probeTimeout[1]) >= 3000,
      "MIRROR_PROBE_TIMEOUT_MS 缺失或小于 3000 毫秒"
    );
    check(
      "safeUrl 空串直接返回空：不会把空地址解析成站点根域名（作者行曾显示成 cool-module.pages.dev）",
      /function safeUrl\(href\) \{[\s\S]{0,220}?const raw = String\(href \?\? ""\)\.trim\(\);\s*if \(!raw\) return "";/.test(appSrc) &&
        /const coolUrl = safeUrl\(normalizeCoolapkUserUrl\(m\.authorCoolapkUrl\)\);/.test(appSrc) &&
        /const ghUrl = safeUrl\(normalizeGithubUserUrl\(m\.authorGithubUrl\)\);/.test(appSrc)
    );
    check(
      "模块卡「更多」浮层打开时整张卡抬高，且浮层限高可滚动，不被后面卡片盖住",
      /\.mod:hover,\s*\.mod:focus-within \{\s*z-index: 10;/.test(cssSrc) &&
        /\.mod:has\(\.mod__more\[open\]\) \{\s*z-index: 20;/.test(cssSrc) &&
        /\.mod\.mod--menu-open \{\s*z-index: 20;/.test(cssSrc) &&
        /classList\.toggle\("mod--menu-open", det\.open\)/.test(appSrc) &&
        /\.mod__menu \{[\s\S]{0,420}?max-height: min\(68vh, 460px\);[\s\S]{0,160}?overflow-y: auto;/.test(cssSrc)
    );
  }

  // ---- 版本更新说真话（契约 §4.1）/ 归属三态（§3.1）/ 我的模块与一键更新（§4.2 §4.3）----
  // 这一组钉的是本轮最容易「改回去也不报错」的那几处：
  //   ① 页面从前教人「版本更新永远进不去」，而它其实进得去 —— 假话比缺失更坏，
  //      因为它会让人放弃一次本来会成功的上传；
  //   ② 归属判据两条来源：Task G 起优先读 modules-repo 静态 ownership 快照本地推导，
  //      快照缺失/需归属而不可用时回落 GET /check 带 uid 之后后端回的 update_eligible；
  //      前端自己不做 git 对账（权威闸门仍在 Worker）。
  //      猜 true 会放人去烧一次性签名，猜 false 会诬告一次「这不是你的模块」；
  //   ③ 「我的模块」是便利不是闸：读不到、令牌失效、清单为空都不许挡首投、不许弹错。
  {
    const {
      checkModule,
      fetchMine,
      CHECK_STATUS,
      SUBMIT_ERROR_TEXT,
      __resetPubCachesForTest,
    } = await import("../public/scripts/api.js");

    const statusBody = (/function statusOf\(card\) \{([\s\S]*?)\n\}/.exec(appSrc) || [, ""])[1];
    const checkExtraBody = appSrc.slice(
      appSrc.indexOf("const CHECK_EXTRA = {"),
      appSrc.indexOf("const checkTimers")
    );
    const runCheckBody = appSrc.slice(
      appSrc.indexOf("async function runCheckFor("),
      appSrc.indexOf("function renderCheck(")
    );
    const batchBody = (/async function runBatchCheck\(cards\) \{([\s\S]*?)\n\}/.exec(appSrc) || [, ""])[1];
    const gateBody = appSrc.slice(
      appSrc.indexOf("function gateItems()"),
      appSrc.indexOf("function refreshGate()")
    );
    const paintMineBody = (/function paintMine\(\) \{([\s\S]*?)\n\}/.exec(appSrc) || [, ""])[1];
    const loadMineBody = (/async function loadMine\(\) \{([\s\S]*?)\n\}/.exec(appSrc) || [, ""])[1];
    const prefillBody = (/function prefillFromMine\(row\) \{([\s\S]*?)\n\}/.exec(appSrc) || [, ""])[1];
    const gapsBody = (/function cardGaps\(card\) \{([\s\S]*?)\n\}/.exec(appSrc) || [, ""])[1];
    const backendFailureBody = (/function backendFailure\(status, json, body, scene = "upload"\) \{([\s\S]*?)\n\}/.exec(apiSrc) || [, ""])[1];
    const successBody = (/function showSuccess\(res\) \{([\s\S]*?)\n\}/.exec(appSrc) || [, ""])[1];
    // 这些断言看的是**画到屏幕上的字**，不是注释：本轮改文案时注释里特意留了「这句原来说什么」，
    // 拿整份源码去匹配假陈述，会把「记录历史」当成「还在说假话」。
    const codeOnly = (src) => src.split("\n").filter((l) => !/^\s*(\/\/|\*|\/\*)/.test(l)).join("\n");

    // ① 假陈述清干净：三处界面文案 + 一句成功页，全都不许再说「不会被自动合进索引」。
    check(
      "版本更新这一档的正文不再说「不会被自动合进索引」，改说与首投同一套自动检查",
      checkExtraBody.length > 100 &&
        !/不会被自动合进索引/.test(codeOnly(checkExtraBody)) &&
        /同一套自动检查/.test(checkExtraBody) &&
        !/没有人可以签它进来/.test(codeOnly(apiSrc)) &&
        !/不会被自动合进索引/.test(CHECK_STATUS.version_update.hint) &&
        /通过后进入索引/.test(CHECK_STATUS.version_update.hint),
      `CHECK_EXTRA=${checkExtraBody.length}ch hint=${CHECK_STATUS.version_update.hint.slice(0, 20)}…`
    );
    check(
      "四个 status 键一个没动、version_update 由 warn 转 ok（可上传就不是「等审核」）",
      ["new", "version_update", "recorded", "unknown"].every((k) => CHECK_STATUS[k] && CHECK_STATUS[k].tone) &&
        CHECK_STATUS.version_update.tone === "ok",
      `tones=${["new", "version_update", "recorded", "unknown"].map((k) => CHECK_STATUS[k] && CHECK_STATUS[k].tone).join("/")}`
    );
    check(
      "statusOf 的 version_update 分支：可上传走 ok、归属不符的那一枚不许跟着变绿，且短标签认得这两个状态",
      /if \(status === "version_update"\) \{[\s\S]*?ownershipOf\(card\) === "other"[\s\S]*?tone: "warn", text: "更新 · 非首发账号"[\s\S]*?tone: "ok", text: "更新 · 可上传"/.test(
        statusBody
      ) &&
        /"更新 · 可上传": "可更新"/.test(appSrc) &&
        /"更新 · 非首发账号": "非首发"/.test(appSrc),
      `分支=${/更新 · 可上传/.test(statusBody)} 短标签=${/更新 · 非首发账号/.test(appSrc)}`
    );
    check(
      "成功页不再说「版本更新不会自动合入、没有人工放行这一格」",
      !/不会自动合入/.test(codeOnly(successBody)) &&
        !/人工放行/.test(codeOnly(successBody)) &&
        /更新额外校验发布者身份：仅原作者可发布/.test(successBody),
      "成功页那句是用户读得最认真的一段，留着就是让人以为更新永远进不去"
    );
    check(
      "说明页与确认项同步改口（三处），且第 5 步那一格仍是 gate 类",
      !/不会自动合入/.test(html) &&
        !/没有人可以签它进来/.test(html) &&
        !/可能一直进不去/.test(html) &&
        !/版本更新不自动合并/.test(html) &&
        html.includes('<li class="gate">') &&
        /更新仅限归属人/.test(html) &&
        /判定标准与首次上传相同/.test(html) &&
        !html.includes("人工审核"),
      "说明页还在教旧规矩，而上传页已经按新规矩放行"
    );

    // ② 归属三态：uid 传不传、后端给不给、给的是 true 还是 false，四种都要分得开。
    // Task G 起 checkModule 先走静态索引/ownership 推导；这一组专测 Worker 回落路径，
    // 因此把所有 /data/ 静态请求模拟成 404（快照不可用 → 整问回落 GET /check）。
    {
      __resetPubCachesForTest();
      const realFetch = globalThis.fetch;
      const calls = [];
      const run = async (body, { status = 200, uid } = {}) => {
        globalThis.fetch = async (u) => {
          const url = String(typeof u === "string" ? u : u.url);
          calls.push(url);
          if (url.includes("/data/")) return new Response("not found", { status: 404 });
          return new Response(typeof body === "string" ? body : JSON.stringify(body), {
            status,
            headers: { "content-type": "application/json" },
          });
        };
        try {
          return uid === undefined ? await checkModule("a".repeat(12), 7) : await checkModule("a".repeat(12), 7, uid);
        } finally {
          globalThis.fetch = realFetch;
        }
      };
      const checkCalls = () => calls.filter((u) => u.includes("/check"));
      try {
        const noUid = await run({ status: "version_update" });
        const withUid = await run({ status: "version_update", update_eligible: true, reason: "" }, { uid: "1234567" });
        const denied = await run(
          { status: "version_update", update_eligible: false, reason: "该模块已由其他投稿者收录" },
          { uid: "1234567" }
        );
        const notVer = await run({ status: "new", update_eligible: true }, { uid: "1234567" });
        const garbage = await run({ status: "whatever", update_eligible: "yes" }, { uid: "1234567" });
        const cc = checkCalls();
        check(
          "不传 uid 时请求里没有 uid 这一格（App 那条老路径逐字不变）",
          !cc[0].includes("uid=") && /versionCode=7/.test(cc[0]) && noUid.updateEligible === null,
          cc[0]
        );
        check(
          "传了 uid 就带上，且三态分得开：true / false / 缺省一律 null",
          cc[1].includes("uid=1234567") &&
            withUid.updateEligible === true &&
            denied.updateEligible === false &&
            denied.updateReason.length > 0 &&
            notVer.updateEligible === true &&
            garbage.updateEligible === null &&
            garbage.status === "unknown",
          `true=${withUid.updateEligible} false=${denied.updateEligible} 非版本更新=${notVer.updateEligible} 脏值=${garbage.updateEligible}/${garbage.status}`
        );
        check(
          "checkModule 返回对象而不是裸字符串（归属那两格必须与 status 一起回来）",
          typeof noUid === "object" && noUid !== null && typeof noUid.status === "string",
          `typeof=${typeof noUid}`
        );
        check(
          "网络抛错仍抛 BackendError，不被吞成 unknown",
          await (async () => {
            globalThis.fetch = async () => {
              throw new Error("断网");
            };
            try {
              await checkModule("a".repeat(12), 7);
              return false;
            } catch (e) {
              return e && e.kind === "network";
            } finally {
              globalThis.fetch = realFetch;
            }
          })(),
          "查重失败与「没重复」是两件事，吞掉就变成「可以传」"
        );
      } finally {
        globalThis.fetch = realFetch;
      }
    }
    check(
      "查重的缓存判据把 uid 一起比：换号而 (id, versionCode) 不变时结论会变",
      /card\.checkKey === key && \(card\.checkUid \|\| ""\) === uid/.test(runCheckBody) &&
        /card\.updateEligible = /.test(runCheckBody) &&
        /card\.updateReason = /.test(runCheckBody) &&
        /checkModule\(id, code, uid\)/.test(runCheckBody),
      "只比 (id, versionCode) 会让「换号之后界面还写着别人能发」"
    );
    // 这一条是踩出来的：`coolapkUid` 属于 SHARED_KEYS，不在 CARD_KEYS 里，而 cardValues()
    // 只按 CARD_KEYS 建（当前卡）或从 card.values 拷（别的卡）—— 两条路都拿不到它。
    // 所以 `cardValues(x).coolapkUid` 恒 undefined，uid 恒空串，后端只会回 null，
    // 归属闸在**逐枚与批量两条路上**都是从没生效过的。不许再退回去读卡。
    check(
      "两条查重路径都现读表单拿 uid：coolapkUid 是 SHARED_KEYS，卡上根本没有这一格",
      /const uid = fieldValue\("coolapkUid"\);/.test(runCheckBody) &&
        !/cardValues\([^)]*\)\.coolapkUid/.test(codeOnly(appSrc)) &&
        !/\bv\.coolapkUid\b/.test(codeOnly(runCheckBody)) &&
        /const uid = fieldValue\("coolapkUid"\);/.test(batchBody) &&
        /checkModulesBatch\(list\.map\(\(\{ id, versionCode \}\) => \(\{ id, versionCode, uid \}\)\)\)/.test(batchBody),
      `逐枚=${/const uid = fieldValue\("coolapkUid"\);/.test(runCheckBody)} 批量=${/const uid = fieldValue\("coolapkUid"\);/.test(batchBody)}`
    );
    check(
      "门禁里那一格只认明确的 false：null（不知道）不许拦人",
      /const notMine = targets\.filter\(\(c\) => cardValues\(c\)\.versionCode && ownershipOf\(c\) === "other"\);/.test(
        gateBody
      ) &&
        /if \(notMine\.length\) \{/.test(gateBody) &&
        // 判据收在 ownershipOf 一处：闸门与 chip 各写一份，迟早漂成「清单说能发、屏幕说不是你的」。
        // 它内部第一行就把 null 挡回去 —— 不知道就是不知道，不许折成 false。
        /function ownershipOf\(card\) \{[\s\S]*?if \(!card \|\| card\.updateEligible === null\) return null;/.test(appSrc) &&
        /return card\.updateEligible === true \? "mine" : "other";/.test(appSrc),
      "猜一个 false 就是诬告一次「这不是你的模块」，而它可能只是后端还没这一格"
    );
    check(
      "界面上「不知道」与「不行」分开说：gateNote 只在 false 时开口",
      /function gateNote\(card\) \{[\s\S]*?ownershipOf\(card\) !== "other"[\s\S]*?return "";/.test(appSrc) &&
        /gateNote\(card\)/.test(runCheckBody),
      "把 null 也说成「发不了」，等于替后端编了一个它没给的判决"
    );
    check(
      "归属两个码都在表里，且归属方分得开（not_owner 是你的问题 / owner_unknown 是我们的）",
      SUBMIT_ERROR_TEXT.not_owner &&
        SUBMIT_ERROR_TEXT.not_owner.owner === "you" &&
        SUBMIT_ERROR_TEXT.owner_unknown &&
        SUBMIT_ERROR_TEXT.owner_unknown.owner === "us" &&
        /首发/.test(SUBMIT_ERROR_TEXT.not_owner.text) &&
        /按最严规则拒绝/.test(SUBMIT_ERROR_TEXT.owner_unknown.text),
      `not_owner=${SUBMIT_ERROR_TEXT.not_owner && SUBMIT_ERROR_TEXT.not_owner.owner} owner_unknown=${SUBMIT_ERROR_TEXT.owner_unknown && SUBMIT_ERROR_TEXT.owner_unknown.owner}`
    );
    check(
      "backendFailure 不按状态码猜归属：403 表外照 serviceSideHint（按场景）说「没归到哪一种」",
      backendFailureBody.length > 100 &&
        /const detail = known \? known\.text : serviceSideHint\(status, reason, scene\);/.test(backendFailureBody) &&
        !/status === 403/.test(backendFailureBody) &&
        /owner: known \? known\.owner : status >= 500 \? "us" : "unknown"/.test(backendFailureBody) &&
        /const SCENE_NOUN = \{/.test(apiSrc) &&
        /report: "本次举报"/.test(apiSrc) &&
        /identity: "本次身份核实"/.test(apiSrc),
      "凭 403 猜一条文案，就是把「我们查不出来」说成「你不是本人」；举报页也不能说「拒绝了本次上传」"
    );
    check(
      "码表每一条都声明了归属方（you / us），没有第三档、也没有漏写",
      (() => {
        const body = apiSrc.slice(apiSrc.indexOf("export const SUBMIT_ERROR_TEXT"), apiSrc.indexOf("\n};", apiSrc.indexOf("export const SUBMIT_ERROR_TEXT")));
        const owners = [...body.matchAll(/^ {2}[a-z_][a-z0-9_]*: \{\s*\n {4}owner: "([^"]+)"/gm)].map((m) => m[1]);
        return owners.length >= 15 && owners.every((o) => o === "you" || o === "us");
      })(),
      "归属方决定失败页让用户改包还是让他等我们 —— 写错就是把责任推给了错的人"
    );

    // ③ 我的模块：便利不是闸。四种「问不到」全都不许弹错、不许清会话。
    {
      const realFetch = globalThis.fetch;
      const calls = [];
      let lastRequest = null;
      const run = async (body, { status = 200, token = "a".repeat(64) } = {}) => {
        globalThis.fetch = async (u, init) => {
          calls.push(String(typeof u === "string" ? u : u.url));
          lastRequest = { url: String(u), headers: new Headers(init && init.headers) };
          return new Response(typeof body === "string" ? body : JSON.stringify(body), {
            status,
            headers: { "content-type": "application/json" },
          });
        };
        try {
          return await fetchMine(token);
        } finally {
          globalThis.fetch = realFetch;
        }
      };
      try {
        const bad = await fetchMine("不是令牌");
        check("令牌形状不对一次请求都不发（别拿半截令牌去打后端）", calls.length === 0 && bad.ok === false, `calls=${calls.length}`);
        const good = await run({
          ok: true,
          degraded: false,
          modules: [
            { id: "abcdef12", name: "甲", author: "我", version: "2.1.0", versionCode: 21, sha256: "0".repeat(64), source: "" },
            { id: "", name: "没有 ID 的那一条" },
            null,
          ],
        });
        check(
          "ok:true ⇒ 归一化成白名单字段，没有 ID 的条目丢掉（空卡混进队列就预填不了）",
          good.ok === true &&
            good.degraded === false &&
            good.modules.length === 1 &&
            good.modules[0].id === "abcdef12" &&
            good.modules[0].versionCode === "21" &&
            good.modules[0].version === "2.1.0",
          JSON.stringify(good.modules)
        );
        check(
          "请求打到 /mine 且令牌走 Authorization: Bearer（不再进查询串）",
          /\/mine$/.test(lastRequest?.url || "") &&
            lastRequest?.headers.get("authorization") === `Bearer ${"a".repeat(64)}`,
          JSON.stringify(lastRequest)
        );
        const degraded = await run({ ok: true, degraded: true, modules: [] });
        check(
          "degraded:true 照样 ok:true（「这次没读到索引」不是失败，更不是「你没有模块」）",
          degraded.ok === true && degraded.degraded === true && degraded.modules.length === 0,
          JSON.stringify(degraded)
        );
        const expired = await run({ ok: false, error: "令牌失效，请重新验证" }, { status: 401 });
        const expired200 = await run({ ok: false, error: "令牌失效，请重新验证" });
        check(
          "令牌失效（401/403 或 ok:false）⇒ ok:false 且**不带** transient：这才是「服务端看了并拒了」",
          expired.ok === false && !expired.transient && expired200.ok === false && !expired200.transient,
          JSON.stringify({ expired, expired200 })
        );
        const broken = [];
        for (const st of [500, 502, 429]) broken.push(await run({ ok: true, modules: [] }, { status: st }));
        globalThis.fetch = async () => {
          throw new Error("断网");
        };
        let threw = null;
        try {
          threw = await fetchMine("b".repeat(64));
        } catch (e) {
          threw = "抛出来了";
        } finally {
          globalThis.fetch = realFetch;
        }
        const notJson = await run("{ 坏掉的");
        check(
          "5xx / 429 / 断网 / 非 JSON 一律 transient（部署中的 502 不该说成「你的令牌失效了」）",
          broken.every((x) => x.ok === false && x.transient === true) &&
            threw && threw.ok === false && threw.transient === true &&
            notJson.ok === false && notJson.transient === true,
          JSON.stringify({ broken: broken.map((x) => x.transient), threw, notJson })
        );
        check(
          "fetchMine 从不抛（附属信息不该把整页拖成失败态）",
          threw !== "抛出来了",
          String(threw)
        );
      } finally {
        globalThis.fetch = realFetch;
      }
    }
    check(
      "「我的模块」那一格默认是藏的，且容器/清单/注脚三件都在 html 里",
      /<div class="mine" id="mine-bar" hidden>/.test(html) &&
        html.includes('id="mine-list"') &&
        html.includes('id="mine-note"') &&
        html.includes('id="mine-n"') &&
        /\.mine__list \{[\s\S]{0,240}?max-height/.test(cssSrc) &&
        /\.mine__note:empty \{[\s\S]{0,40}?display: none/.test(cssSrc),
      "少一件就是页面上永远没有这一格，而 selftest 照样绿"
    );
    check(
      "只有会话成立（属于输入框那个人）才亮；读不到 / 空清单都不弹错、不清会话",
      /const show = sessionFor\(uid\) && \(mine\.loading \|\| mine\.rows\.length > 0 \|\| mine\.degraded\);/.test(
        paintMineBody
      ) &&
        /本次未能读取模块商店，清单可能不完整/.test(paintMineBody) &&
        !/clearSession\(\)/.test(loadMineBody) &&
        !/alert\(/.test(loadMineBody) &&
        /state\.mine\.asked = "";/.test(loadMineBody),
      "把「读不到」画成「你没有模块」，就是拿一次索引抖动骗用户说他没投过东西"
    );
    check(
      "藏起来时把清单内容一并清掉：退出验证之后 DOM 里不许还留着上一个人的模块名",
      (() => {
        // 只看 paintMine 里 `if (!show)` 那一段：清 list / note / n 三件都得在 return 之前。
        const hide = /if \(!show\) \{([\s\S]*?)\n {2}\}/.exec(paintMineBody);
        if (!hide) return false;
        const body = hide[1];
        return (
          /bar\.hidden = true;/.test(body) &&
          /\$\("#mine-list"\)/.test(body) &&
          /\$\("#mine-note"\)/.test(body) &&
          /\$\("#mine-n"\)/.test(body) &&
          /return;/.test(body)
        );
      })(),
      "现在它只是 hidden：任何一处「只切 hidden」的将来改动都会把别人的清单露出来"
    );
    check(
      "清单属于某一串令牌：asked 记的是哪一串，换人就重问、退出就清空",
      /if \(state\.mine\.asked === token\)/.test(loadMineBody) &&
        /state\.mine\.asked = token;/.test(loadMineBody) &&
        /\(state\.session \? state\.session\.token : ""\) !== token/.test(loadMineBody) &&
        /state\.mine = \{ asked: "", rows: \[\], degraded: false, loading: false \};/.test(appSrc) &&
        /runStep\("bindMine", \(\) => bindMine\(\)\);|^ {2}bindMine\(\);$/m.test(appSrc),
      "留着上一个人的清单，就是「看起来已经退出了其实没有」"
    );
    check(
      "一键更新三处留白：version 空、versionCode = 当前 +1、file 为 null（选包前不进提交集）",
      /makeCard\(null\)/.test(prefillBody) &&
        /version: ""/.test(prefillBody) &&
        /versionCode: base \? String\(base \+ 1\) : ""/.test(prefillBody) &&
        /requestSwap\(card\)/.test(prefillBody) &&
        /c\.file && !isRecorded\(c\) && !c\.ack/.test(appSrc),
      "替他猜版本串等于替他发错版；给预填卡补 file 就等于绕开 submitTargets 那道过滤"
    );
    check(
      "版本号必须大于已收录那一版（等号也不行），且这一格说的是「尚未选择安装包」而不是「坏包」",
      /const base = card\.fromMine \? Number\(card\.fromMine\.versionCode\) \|\| 0 : 0;/.test(gapsBody) &&
        /Number\(v\.versionCode\) <= base/.test(gapsBody) &&
        /gaps\.push\("尚未选择安装包"\)/.test(gapsBody),
      "混成一句会让从「我的模块」来的卡看起来像坏包，而它只是还没选包"
    );
    check(
      "卡上写出已收录的那一版读数，且编辑条不再裸用 cur.file.name（预填卡没有 file）",
      /zipcard__was/.test(appSrc) &&
        /\.zipcard__was \{/.test(cssSrc) &&
        /线上版本：/.test(appSrc) &&
        /cur\.file \? cur\.file\.name : "尚未选择安装包"/.test(appSrc) &&
        !/v\.id \|\| cur\.file\.name/.test(appSrc),
      "裸用 cur.file.name 会在预填卡上抛 TypeError，队列一多就整块画不出来"
    );

    // --- 模块资料共建：上传页完整度引导 + 完善资料页 ---
    check(
      "上传页有资料完整度提示（不阻断提交）且把作者/描述改为「建议填写」",
      /id="completeness"/.test(appHtml) &&
        /id="complete-score"/.test(appHtml) &&
        /id="complete-chips"/.test(appHtml) &&
        /暂时不知道的字段可以留空/.test(appHtml) &&
        (appHtml.match(/<span class="opt">建议填写<\/span>/g) || []).length >= 4 &&
        !/id="f-author"[\s\S]{0,200}<span class="opt">选填<\/span>/.test(appHtml),
      "「选填」会让人以为不重要；完整度提示不能变成新的提交门槛"
    );
    check(
      "完整度七个字段与判定只写一份，并挂在 refreshGate / applyView 上跟着表单刷新",
      (appSrc.match(/key: "[a-zA-Z]+", label: "[^"]+"/g) || []).length >= 7 &&
        /function completenessOf\(values\)/.test(appSrc) &&
        /renderIdentityGate\(\);\n {2}\/\/ 资料完整度跟着表单一起刷新/.test(appSrc) &&
        /syncIdentityLock\(card\);\n {2}paintCompleteness\(\);/.test(appSrc) &&
        /completenessOf\(values\)/.test(appSrc),
      "完整度如果各画各的，迟早会出现进度条说 7/7 而闸门还在拦"
    );
    check(
      "模块卡标题可点进详情页，「更多」菜单只留详情入口；完善资料入口已移到详情页的「共建」tab",
      /const nm = node\("a", "mod__nm mod__nm--link", m\.name\);/.test(appSrc) &&
        /nm\.href = moduleDetailHash\(m\.id\);/.test(appSrc) &&
        /mod__menu-detail/.test(appSrc) &&
        /moduleDetailHash\(m\.id, "info"\)/.test(appSrc) &&
        /\.mod__menu-detail\s*\{/.test(cssSrc) &&
        !/mod__menu-edit/.test(modMenuBody) &&
        !/edit\.href = `#\/edit\?id=\$\{encodeURIComponent\(m\.id\)\}`/.test(modMenuBody),
      "入口不放在详情页里，社区用户找不到共建的地方；卡片菜单里再留一份会重复"
    );
    check(
      "模块详情页：路由、五个分段（自述/信息/版本/评论/共建）与 APP 端字段对齐",
      /id="view-module"/.test(appHtml) &&
        /id="module-detail"/.test(appHtml) &&
        /module: \{ el: "#view-module", label: "模块详情" \}/.test(appSrc) &&
        /const DETAIL_TABS = \["readme", "info", "versions", "comments", "coedit"\];/.test(appSrc) &&
        /readme: "自述"/.test(appSrc) &&
        /info: "信息"/.test(appSrc) &&
        /versions: "版本"/.test(appSrc) &&
        /comments: "评论"/.test(appSrc) &&
        /coedit: "共建"/.test(appSrc) &&
        /if \(name === "module"\) openModuleDetail\(params\);/.test(appSrc) &&
        /function paintReadmeTab\(/.test(appSrc) &&
        /function paintInfoTab\(/.test(appSrc) &&
        /function paintVersionsTab\(/.test(appSrc) &&
        /function paintCommentsTab\(/.test(appSrc) &&
        /function paintCoeditTab\(/.test(appSrc),
      "详情页缺分段或路由没接上，点开模块就看不到完整信息"
    );
    const mdPath = resolve(dirname(fileURLToPath(import.meta.url)), "../public/scripts/markdown.js");
    const markdownSrc = readFileSync(mdPath, "utf8");
    const { renderMdBlocks } = await import("../public/scripts/markdown.js");
    check(
      "详情页自述：Markdown 安全渲染（先转义 HTML、只放行 http/https 链接、图片只认 https；渲染器已抽到 markdown.js）",
      /export function escHtml\(/.test(markdownSrc) &&
        /export function resolveMdUrl\(raw, baseUrl, isImage\)/.test(markdownSrc) &&
        /if \(u\.protocol !== "https:" && u\.protocol !== "http:"\) return "";/.test(markdownSrc) &&
        /if \(isImage && u\.protocol !== "https:"\) return "";/.test(markdownSrc) &&
        /export function sanitizeInlineHtmlTag\(/.test(markdownSrc) &&
        /function renderMarkdown\(md, baseUrl, linkBaseUrl\)/.test(appSrc) &&
        /renderMdBlocks\(lines, baseUrl, linkBaseUrl\)/.test(appSrc) &&
        /export function renderMdBlocks\(lines, baseUrl, linkBaseUrl\)/.test(markdownSrc) &&
        /s = escHtml\(s\)/.test(markdownSrc) &&
        /https:\/\/raw\.githubusercontent\.com\/\$\{ownerRepo\}\/\$\{branch\}\//.test(appSrc) &&
        /fetchModuleReadme\(m\)/.test(appSrc),
      "README 是外部内容，不先转义/校验 URL 会把脚本带进页面"
    );
    check(
      "Markdown 输出级 XSS 回归（P2-22）：脚本标签 / 事件属性 / javascript: 链接一律进不了输出，http 图片被拦、https 图片保留",
      (() => {
        const out = renderMdBlocks(
          [
            "<script>alert('x')</script>",
            "",
            "[bad](javascript:alert(1)) [ok](https://example.com/a)",
            "",
            "![http](http://example.com/a.png) ![https](https://example.com/b.png)",
            "",
            "<img src=x onerror=alert(1)>",
            "<a href=\"javascript:alert(1)\">raw</a>",
            "<iframe src=\"https://evil.example\"></iframe>",
          ],
          "https://raw.githubusercontent.com/o/r/HEAD/",
          "https://github.com/o/r/blob/HEAD/"
        );
        return (
          !/<script/i.test(out) &&
          !/onerror/i.test(out) &&
          !/href="javascript:/i.test(out) &&
          !/<iframe/i.test(out) &&
          !/<img[^>]+src="http:\/\//i.test(out) &&
          /<img[^>]+src="https:\/\/example\.com\/b\.png"/.test(out) &&
          /<a href="https:\/\/example\.com\/a"/.test(out)
        );
      })(),
      "转义/白名单只留在源码里不算数，要拿真实输出断言：脚本或事件属性漏出去就是 XSS"
    );
    check(
      "详情页自述优先读取仓库默认分支（HEAD），默认分支不是 main/master 时不会显示旧 README",
      /for \(const branch of \["HEAD", "main", "master"\]\)/.test(appSrc) &&
        /raw\.githubusercontent\.com\/\$\{ownerRepo\}\/\$\{branch\}\//.test(appSrc),
      "main/master 并排抢答会让旧分支的过期 README 抢先显示"
    );
    check(
      "详情页自述支持 GitHub 风格表格、徽章嵌套链接与白名单 HTML 标签（<kbd>/<details>/居中容器）",
      /export function splitTableRow\(/.test(markdownSrc) &&
        /export function joinMdSoftLines\(/.test(markdownSrc) &&
        /export function isTableDelimiterLine\(/.test(markdownSrc) &&
        /md__table-wrap/.test(markdownSrc) &&
        /unescHtml\(imgUrl\)/.test(markdownSrc) &&
        /md-badge/.test(markdownSrc) &&
        /md-align-center/.test(markdownSrc) &&
        /md__details/.test(markdownSrc) &&
        /sanitizeInlineHtmlTag\(tag, baseUrl, linkBaseUrl\)/.test(markdownSrc),
      "README 里的徽章、表格和 <kbd>/<details> 等标签要像 GitHub 一样渲染，同时不能执行脚本"
    );
    check(
      "版本 tab 按 GitHub Release 判定最新版与 Pre-release，并展示更新日志",
      /function pickLatestRelease\(/.test(appSrc) &&
        /const latestRelease = pickLatestRelease\(releases\)/.test(appSrc) &&
        /chip--pre", "预发布"/.test(appSrc) &&
        /ver__notes/.test(appSrc) &&
        /fetchModuleReleases\(m\)/.test(appSrc) &&
        !/const isLatest = i === 0;/.test(appSrc),
      "最新版必须是正式版（仓库有 Pre-release 时不能被更高的 versionCode 抢走），每条 Release 都要能带出更新日志"
    );
    check(
      "版本 tab：已清理旧版本保留更新日志快照、换归档底色并挂右下角 45°「已归档」绑带，不做 404 死链",
      /function versionReleaseUrl\(rel, m\)/.test(appSrc) &&
        /if \(!rel \|\| rel\.archived === true\) return "";/.test(appSrc) &&
        /const ghUrl = versionReleaseUrl\(rel, m\);/.test(appSrc) &&
        /a\.href = ghUrl;/.test(appSrc) &&
        /releaseCleaned\s*=\s*!rel/.test(appSrc) &&
        /const isArchived = Boolean\(rel && rel\.archived === true\) \|\| releaseCleaned;/.test(appSrc) &&
        /ver__rel-archived/.test(appSrc) &&
        /更新日志为清理前保存/.test(appSrc) &&
        /原 GitHub Release 已清理，ZIP 由本站归档，仍可下载/.test(appSrc) &&
        /ver__ribbon/.test(appSrc) &&
        /ver--archived/.test(appSrc) &&
        /else if \(isArchived\)/.test(appSrc) &&
        /background: var\(--arch-bg\)/.test(cssSrc) &&
        /background: var\(--arch-ribbon\)/.test(cssSrc) &&
        /ver__nm-link/.test(appSrc) &&
        /\.ver__nm-link\s*\{/.test(cssSrc) &&
        /\.ver--archived\s*\{/.test(cssSrc) &&
        /\.ver__ribbon\s*\{/.test(cssSrc) &&
        /rotate\(-45deg\)/.test(cssSrc) &&
        /\.ver__rel-archived\s*\{/.test(cssSrc),
      "清理过的 Release 在 GitHub 上是 404；标题应退回普通文字，历史更新日志继续可看，卡片用归档底色和绑带明确标识"
    );
    check(
      "归档版本下载按钮与绑带同底色，绑带直接覆盖卡片不额外留白",
      /\.ver--archived\s+\.ver__dl\s*\{[^}]*background:\s*var\(--arch-ribbon\)/.test(cssSrc) &&
        /\.ver--archived\s+\.ver__dl:hover/.test(cssSrc) &&
        !/\.ver--archived\s*\{[^}]*padding-bottom/.test(cssSrc) &&
        !/\.ver--archived \.ver__sha/.test(cssSrc) &&
        !/padding-right:\s*28px/.test(cssSrc),
      "用户要求已归档下载按钮沿用绑带底色，且绑带直接压在卡片上，不做内容避让"
    );
    check(
      "版本卡元信息窄屏分两行：容量与 Release 整体另起一行，且 Release 排在容量前面",
      /ver__meta-main/.test(appSrc) &&
        /ver__meta-sub/.test(appSrc) &&
        /ver__meta-size/.test(appSrc) &&
        /ver__meta-rel/.test(appSrc) &&
        /ver__meta-dot--split/.test(appSrc) &&
        /\.ver__meta-sub\s*\{[^}]*flex:\s*0 0 100%/.test(cssSrc) &&
        /\.ver__meta-rel\s*\{\s*order:\s*1;/.test(cssSrc) &&
        /\.ver__meta-size\s*\{\s*order:\s*3;/.test(cssSrc),
      "窄屏下元信息换行不能把 MB 和 Release 拆到两行，Release 标签也要挪到容量左边"
    );
    check(
      "详情页复用评论与共建：评论面板全局按 data-mid 现查，共建表单可挂进详情页",
      /const el = document\.querySelector\(`\.cmt\[data-mid="\$\{CSS\.escape\(String\(id\)\)\}"\]`\);/.test(appSrc) &&
        /function detailEditActive\(\)/.test(appSrc) &&
        /function editMountRoot\(\)/.test(appSrc) &&
        /id = "detail-edit-mount"/.test(appSrc) &&
        /params\.get\("next"\) === "module"/.test(appSrc) &&
        /if \(name !== "index"\) closeComments\(\);/.test(appSrc) &&
        /\.cmt--detail\s*\{/.test(cssSrc) &&
        /\.dtabs\s*\{/.test(cssSrc) &&
        /html\[data-view="module"\]/.test(cssSrc),
      "两套界面各画一套评论/表单会分叉；离开列表不关旧评论面板会污染详情页评论查询"
    );
    check(
      "模块商店改名：导航、标题与页面文案里不再出现旧称「模块商店」以外的叫法",
      !/模块库/.test(appHtml) &&
        !/模块库/.test(appSrc) &&
        !/模块库/.test(apiSrc) &&
        /<h1 id="h-index">模块<span class="hi">商店<\/span><\/h1>/.test(appHtml) &&
        /<a href="#\/index">模块商店<\/a>/.test(appHtml) &&
        /index: \{ el: "#view-index", label: "模块商店" \}/.test(appSrc),
      "旧称残留会让用户以为模块商店和模块库是两个东西"
    );
    check(
      "完善资料页：未登录给身份核实入口并带回原模块，登录后按分级规则展示、提交与审核",
      /id="view-edit"/.test(appHtml) &&
        /name === "edit"\) openEditView\(params\.get\("id"\)\)/.test(appSrc) &&
        /function editIdentityHref\(id\)/.test(appSrc) &&
        /#\/identity\?next=\$\{next\}&id=\$\{encodeURIComponent\(id\)\}/.test(appSrc) &&
        /function identityReturnHash\(\)/.test(appSrc) &&
        /fetchModuleEdits\(/.test(appSrc) &&
        /submitModuleEdit\(\{ token: editToken\(\)/.test(appSrc) &&
        /decideModuleEdit\(\{ token: editToken\(\)/.test(appSrc) &&
        /can_review/.test(appSrc) &&
        /补充空缺 · 提交后直接生效/.test(appSrc) &&
        /修改已有内容 · 进入社区评议/.test(appSrc),
      "等级门槛与审核提示必须和 Worker 的分级判据对齐，不能页面说直接生效、后端却拒绝"
    );
    check(
      "社区评议投票：api 调 /edits/vote，页面展示票数、认可/反对与改票，达标后自动刷新模块商店（裁决文案/规则在 coedit-model.js）",
      /export async function voteModuleEdit\(\{ token, id, vote \}\)/.test(apiSrc) &&
        /url\("\/edits\/vote"\)/.test(apiSrc) &&
        /voteModuleEdit\(\{ token: editToken\(\), id: e\.id, vote \}\)/.test(appSrc) &&
        /社区评议：认可/.test(appSrc) &&
        /addVoteBtn\([^\n]*, "yes"\)/.test(appSrc) &&
        /addVoteBtn\([^\n]*, "no"\)/.test(appSrc) &&
        /res\.data\.status === "applied"\) refreshIndexAfterEdit\(\)/.test(appSrc) &&
        /decidedNote/.test(appSrc) &&
        /voteRuleSentence\(rule\)/.test(appSrc) &&
        /社区投票通过/.test(readFileSync(resolve(dirname(fileURLToPath(import.meta.url)), "../public/scripts/coedit-model.js"), "utf8")) &&
        /社区投票否决/.test(readFileSync(resolve(dirname(fileURLToPath(import.meta.url)), "../public/scripts/coedit-model.js"), "utf8")) &&
        /\.edit-hist__votes\s*\{/.test(cssSrc),
      "只展示票数不给投票入口等于没做成；裁决后不刷新模块商店，用户会以为没生效"
    );
    check(
      "api.js 只认规范的会话令牌，并把 from/current 透传回页面处理 stale；Task G 起公共静态优先，登录本人视角强制 viewer=1",
      /export async function fetchModuleEdits\(moduleId, token\)/.test(apiSrc) &&
        /export async function submitModuleEdit\(\{ token, moduleId, changes, reason \}\)/.test(apiSrc) &&
        /export async function decideModuleEdit\(\{ token, id, action \}\)/.test(apiSrc) &&
        /SESSION_TOKEN_RE\.test\(t\)/.test(apiSrc) &&
        /json\.current/.test(apiSrc) &&
        /url\("\/edits"\)/.test(apiSrc) &&
        /url\("\/edits\/decide"\)/.test(apiSrc) &&
        /params\.set\("viewer", "1"\)/.test(apiSrc) &&
        /fetchPub\(`edits\/\$\{encodeURIComponent\(id\)\}\.json`\)/.test(apiSrc) &&
        /session_invalid/.test(apiSrc) &&
        /handleEditAuthLost\(\)/.test(appSrc),
      "令牌形状不对一次请求都不该发；stale 要把服务端当前值带回来刷新表单；登录视角必须带 viewer=1，401 不能被公共静态掩盖"
    );
    const modRowSrc = sliceBetween("function modRow(", "function modMenu(");
    check(
      "列表卡片只保留下载：不渲染点赞/评论条，也不批量回填点赞数",
      modRowSrc.length > 0 &&
        !/engageBar\(/.test(modRowSrc) &&
        !/commentPanel\(|toggleComments\(/.test(modRowSrc) &&
        /node\("div", "mod__act sp"\)/.test(modRowSrc) &&
        /下载 ZIP/.test(modRowSrc) &&
        !/backfillLikes\(shown\)/.test(appSrc) &&
        /state\.commentOpen = ""/.test(appSrc),
      "点赞与评论是详情页的内容，列表卡片再挂一份会既占位置又多发请求"
    );
    check(
      "详情页头部有独立点赞按钮，进详情按单模块回填点赞态",
      /node\("button", "detail-like"\)/.test(appSrc) &&
        /toggleLike\(m, paintLike\)/.test(appSrc) &&
        /engagePainters\.set\(m\.id, paintLike\)/.test(appSrc) &&
        /backfillLikes\(\[m\]\)/.test(appSrc) &&
        /\.detail-like\s*\{/.test(cssSrc) &&
        /\.detail-like\.is-on/.test(cssSrc),
      "列表去掉点赞后，详情页必须接住点赞入口，否则这个功能就消失了"
    );
    const cpSrc = sliceBetween("function paintCoolapkFeedTab(", "function renderMarkdown(");
    check(
      "自述 tab 支持酷安原帖：读取站点静态 JSON（不经过 Worker），展示标题/作者/正文/配图，且不拼 HTML",
      /export async function fetchCoolapkFeed\(source\)/.test(apiSrc) &&
        /\.\.\/data\/coolapk-feeds\/\$\{feedId\}\.json/.test(apiSrc) &&
        !/url\("\/coolapk-feed"\)/.test(apiSrc) &&
        /fetchCoolapkFeed\(feedSrc\)/.test(appSrc) &&
        /loadImage\(\)/.test(appSrc) &&
        /img\.src = url/.test(appSrc) &&
        /getBoundingClientRect\(\)/.test(appSrc) &&
        /window\.addEventListener\("scroll", onScroll/.test(appSrc) &&
        /window\.removeEventListener\("scroll", onScroll/.test(appSrc) &&
        /if \(!img\.isConnected\)/.test(appSrc) &&
        /cp__img-err/.test(appSrc) &&
        /cp__retry/.test(appSrc) &&
        /function coolapkFeedUrlOf\(source\)/.test(appSrc) &&
        /paintCoolapkFeedTab\(panel, m, feedSrc\)/.test(appSrc) &&
        cpSrc.length > 0 &&
        !/innerHTML|outerHTML|insertAdjacentHTML/.test(cpSrc) &&
        /cp__title/.test(cpSrc) &&
        /appendLinkified\(titleEl, post\.title\)/.test(cpSrc) &&
        /cp__img/.test(cpSrc) &&
        /appendLinkified\(/.test(cpSrc) &&
        /\.cp__img\s*\{/.test(cssSrc) &&
        /\.cp__img\[hidden\]\s*\{/.test(cssSrc) &&
        /\.cp__img-err\s*\{/.test(cssSrc) &&
        /\.cp__tag\s*\{/.test(cssSrc),
      "只填酷安帖子链接的模块不能只剩一句简介；原帖正文来自外部，必须用 textContent / 受控节点渲染，且必须走静态 JSON 而不是 Worker"
    );
    check(
      "酷安原帖出处链接优先保留索引里的原始链接（带分享凭证才能直接打开）",
      /const canonical = safeUrl\(feedSrc\) \|\| safeUrl\(post\.sourceUrl\);/.test(appSrc),
      "丢掉 ?s= 分享凭证后，点去酷安网页会被拦去扫码"
    );
    check(
      "酷安原帖出处收进标题右侧 i 浮层：点开显示「来自酷安原帖」并可跳原帖，不再单占正文上方出处区",
      /node\("details", "cp__src"\)/.test(cpSrc) &&
        /"来自酷安原帖"/.test(cpSrc) &&
        /link\.href = canonical/.test(cpSrc) &&
        !/detail-readme-hd/.test(cpSrc) &&
        /details\.cp__src\[open\]/.test(appSrc) &&
        /\.cp__src-pop\s*\{/.test(cssSrc) &&
        /\.cp__src-btn\s*\{/.test(cssSrc),
      "标题旁的来源说明必须保留带分享凭证的原帖链接，且点别处能收起浮层"
    );
    const emojiFiles = Object.values(COOLAPK_EMOJI_FILES);
    const emojiAssetDir = resolve(dirname(fileURLToPath(import.meta.url)), "../public/assets/coolapk_emojis");
    const richSrc = sliceBetween("function appendLinkified(", "function paintCoolapkFeedTab(");
    check(
      "酷安表情用 APP 同款内置 WebP 渲染：141 个官方表情资源随站点打包，不再请求酷安图床",
      emojiFiles.length >= 141 &&
        emojiFiles.every((f) => existsSync(resolve(emojiAssetDir, f))) &&
        /coolapkEmojiAsset\(name\)/.test(richSrc) &&
        /node\("img", "cp-emoji"\)/.test(richSrc) &&
        !/innerHTML|outerHTML|insertAdjacentHTML/.test(richSrc) &&
        /\.cp-emoji\s*\{/.test(cssSrc) &&
        coolapkEmojiAsset("耶").includes("coolapk_emotion_35_ye.webp") &&
        coolapkEmojiAsset("doge").includes("coolapk_emotion_37_doge.webp") &&
        coolapkEmojiAsset("不存在的表情") === "",
      "表情若还走远程图片，VPN 或图床 567 就会让它挂掉；短码映射缺失则表情会退回难看的纯文字"
    );
    const imageSwSrc = readFileSync(
      resolve(dirname(fileURLToPath(import.meta.url)), "../public/coolapk-image-worker.js"),
      "utf8"
    );
    check(
      "酷安配图只走浏览器直连：Service Worker 本地改 Accept 头绕开 567，不经过 Worker 图片代理、不消耗 Worker 额度",
      /headers\.set\("Accept", "\*\/\*"\)/.test(imageSwSrc) &&
        /referrerPolicy: "no-referrer"/.test(imageSwSrc) &&
        /https:\/\/image\.coolapk\.com/.test(imageSwSrc) &&
        /navigator\.serviceWorker\s*\.register\(/.test(appSrc) &&
        /coolapk-image-worker\.js/.test(appSrc) &&
        /coolapkImageSwReady/.test(appSrc) &&
        !/coolapkImageProxyUrl|cpFallback|\/coolapk-image["'?]/.test(appSrc + apiSrc),
      "没有 Service Worker 改 Accept 头，桌面浏览器直连会拿 567；既然已删除 Worker 图片代理，前端不许再保留兜底调用"
    );
    const syncScriptPath = resolve(dirname(fileURLToPath(import.meta.url)), "sync-coolapk-feeds.mjs");
    const syncWorkflowPath = resolve(dirname(fileURLToPath(import.meta.url)), "../.github/workflows/sync-all.yml");
    const syncScriptSrc = existsSync(syncScriptPath) ? readFileSync(syncScriptPath, "utf8") : "";
    const syncWorkflowSrc = existsSync(syncWorkflowPath) ? readFileSync(syncWorkflowPath, "utf8") : "";
    check(
      "酷安原帖正文由统一同步工作流定时/索引更新时抓成静态 JSON：索引直读 GitHub raw、不经过 Cloudflare，失败保留旧数据，有变化时统一构建部署一次 Pages",
      syncScriptSrc.length > 0 &&
        /raw\.githubusercontent\.com\/SukiSU-Community\/modules-repo/.test(syncScriptSrc) &&
        !/sukisu-module-api\.pages\.dev/.test(syncScriptSrc) &&
        /fetchCoolapkFeedView/.test(syncScriptSrc) &&
        /public", "data", "coolapk-feeds/.test(syncScriptSrc) &&
        /保留上一次成功的静态 JSON/.test(syncScriptSrc) &&
        syncWorkflowSrc.length > 0 &&
        /cron: "23 \*\/6 \* \* \*"/.test(syncWorkflowSrc) &&
        /repository_dispatch:/.test(syncWorkflowSrc) &&
        /coolapk-index-updated/.test(syncWorkflowSrc) &&
        /workflow_dispatch:/.test(syncWorkflowSrc) &&
        /contents: write/.test(syncWorkflowSrc) &&
        /node tools\/sync-coolapk-feeds\.mjs/.test(syncWorkflowSrc) &&
        /wrangler@4(?:\.\d+)* pages deploy dist/.test(syncWorkflowSrc) &&
        /CLOUDFLARE_API_TOKEN/.test(syncWorkflowSrc) &&
        /CLOUDFLARE_ACCOUNT_ID/.test(syncWorkflowSrc) &&
        /echo "changed=true" >> "\$GITHUB_OUTPUT"/.test(syncWorkflowSrc) &&
        /steps\.sync-coolapk\.outputs\.changed/.test(syncWorkflowSrc) &&
        /steps\.commit\.outputs\.any_changed == 'true'/.test(syncWorkflowSrc),
      "同步脚本不能请求 Cloudflare 镜像，抓取失败不能清掉旧 JSON；索引更新后要能立即触发，数据变化后要在统一工作流里提交并只部署一次（GITHUB_TOKEN 的 push 不会再触发别的 workflow）"
    );
    const extrasScriptPath = resolve(dirname(fileURLToPath(import.meta.url)), "sync-module-extras.mjs");
    const extrasWorkflowPath = resolve(dirname(fileURLToPath(import.meta.url)), "../.github/workflows/sync-all.yml");
    const extrasScriptSrc = existsSync(extrasScriptPath) ? readFileSync(extrasScriptPath, "utf8") : "";
    const extrasWorkflowSrc = existsSync(extrasWorkflowPath) ? readFileSync(extrasWorkflowPath, "utf8") : "";
    check(
      "README 与 Releases 由统一同步工作流同步成静态 JSON：网页只读 Pages 静态文件，不直连 GitHub API、不经过 Worker",
      extrasScriptSrc.length > 0 &&
        /join\(ROOT, "public", "data", "readmes"\)/.test(extrasScriptSrc) &&
        /join\(ROOT, "public", "data", "releases"\)/.test(extrasScriptSrc) &&
        /function fetchModuleReadmeForSync\(/.test(extrasScriptSrc) &&
        /function fetchReleasesForRepo\(/.test(extrasScriptSrc) &&
        /releases\?per_page=\$\{RELEASE_PAGE_SIZE\}/.test(extrasScriptSrc) &&
        /function mergeReleaseHistory\(/.test(extrasScriptSrc) &&
        /archived: true/.test(extrasScriptSrc) &&
        /for \(const branch of \["HEAD", "main", "master"\]\)/.test(extrasScriptSrc) &&
        extrasWorkflowSrc.length > 0 &&
        /cron: "41 \*\/6 \* \* \*"/.test(extrasWorkflowSrc) &&
        /repository_dispatch:/.test(extrasWorkflowSrc) &&
        /workflow_dispatch:/.test(extrasWorkflowSrc) &&
        /contents: write/.test(extrasWorkflowSrc) &&
        /GITHUB_TOKEN: \$\{\{ secrets\.GITHUB_TOKEN \}\}/.test(extrasWorkflowSrc) &&
        /node tools\/sync-module-extras\.mjs/.test(extrasWorkflowSrc) &&
        /wrangler@4(?:\.\d+)* pages deploy dist/.test(extrasWorkflowSrc) &&
        /echo "changed=true" >> "\$GITHUB_OUTPUT"/.test(extrasWorkflowSrc) &&
        /steps\.sync-extras\.outputs\.changed/.test(extrasWorkflowSrc) &&
        /steps\.commit\.outputs\.any_changed == 'true'/.test(extrasWorkflowSrc) &&
        /\.\.\/data\/readmes\//.test(appSrc) &&
        /\.\.\/data\/releases\//.test(appSrc) &&
        !/api\.github\.com\/repos\/\$\{[^}]*\}\/releases/.test(appSrc.slice(appSrc.indexOf("async function fetchModuleReleases"), appSrc.indexOf("async function fetchModuleReleases") + 800)),
      "README/Releases 不能再由浏览器实时打 GitHub；Releases 抓全并合并保留历史快照，访问者只读 Cloudflare Pages 静态资源，不占 Worker 额度"
    );
  }

  // ---- 网页端省 Worker 额度（首屏请求预算）----
  // 这些改动改回原样页面照样能跑，只是每个访客每次进站白花 1～4 次 Worker 请求。
  // 把「哪些路由才真的需要」「缓存多久」「哪个加载不该顺手拉」钉死，免得下次又无条件发。
  {
    const initBody = sliceBetween("function init() {", "let turnstileStarted");
    check(
      "上限改读静态 data/limits.json：按路由懒加载、不再请求 Worker、不再用 localStorage 缓存（改了静态文件即生效）",
      /data\/limits\.json/.test(apiSrc) &&
        !/fetchWithTimeout\(url\("\/"\)/.test(apiSrc) &&
        !/LIMITS_CACHE_KEY/.test(appSrc) &&
        /let limitsLoad = null;/.test(appSrc) &&
        /name === "submit" \|\| name === "about" \|\| \(name === "moderation" && tab === "report"\)/.test(appSrc) &&
        initBody.length > 0 &&
        !/syncLimits\(\);/.test(initBody),
      "上限仍然在打 Worker GET /，或还留着 localStorage 缓存 / 丢了路由门控"
    );
    const preloadBody = sliceBetween("function preloadIndex() {", "async function loadIndex()");
    check(
      "索引 preload 只在真的需要索引的路由触发（列表 / 详情 / 共建 / 举报）",
      preloadBody.length > 0 &&
        /const needsIndex =/.test(preloadBody) &&
        /name === "index" \|\| name === "module" \|\| name === "edit" \|\| \(name === "moderation" && tab === "report"\)/.test(preloadBody) &&
        /if \(!needsIndex\) return;/.test(preloadBody),
      "preloadIndex() 又会把 index.json 预取带回上传页 / 说明页 / 公示页"
    );
    const refreshSessionBody = sliceBetween("async function refreshSession() {", "async function logout()");
    check(
      "已登录访客不再每次刷新都打 /session/check 与 /mine：会话自检缓存 localStorage 30 分钟（多标签共享），「我的模块」只在记录页拉",
      /const SESSION_CHECK_KEY = "sukisu-session-check";/.test(appSrc) &&
        /const SESSION_CHECK_TTL = 30 \* 60 \* 1000;/.test(appSrc) &&
        /localStorage\.getItem\(SESSION_CHECK_KEY\)/.test(appSrc) &&
        /localStorage\.setItem\(\s*SESSION_CHECK_KEY/.test(appSrc) &&
        /localStorage\.removeItem\(SESSION_CHECK_KEY\)/.test(appSrc) &&
        !/sessionStorage\.(getItem|setItem|removeItem)\(SESSION_CHECK_KEY\)/.test(appSrc) &&
        /readSessionCheck\(saved\.token\)/.test(refreshSessionBody) &&
        /writeSessionCheck\(saved\.token, res\)/.test(refreshSessionBody) &&
        !/loadMine\(\)/.test(refreshSessionBody) &&
        /if \(name === "records"\) \{[\s\S]{0,180}?loadMine\(\);/.test(appSrc),
      "refreshSession 又在启动时拉 /session/check 或 /mine，或会话缓存没接上"
    );
    const bindMirrorBody = sliceBetween("function bindMirror() {", "function bindIncSearch()");
    check(
      "镜像测速改为渲染下载链接时懒触发，全部失败有 5 分钟冷却，不在启动时并发探测 6 条代理",
      bindMirrorBody.length > 0 &&
        !/^\s*if \(state\.mirror\) refreshMirrorPrefix\(\);$/m.test(bindMirrorBody) &&
        /if \(state\.mirror\) refreshMirrorPrefix\(\);/.test(appSrc) &&
        /const MIRROR_PROBE_RETRY_MS = 5 \* 60 \* 1000;/.test(appSrc) &&
        /mirrorProbeCooldownUntil = Date\.now\(\) \+ MIRROR_PROBE_RETRY_MS;/.test(appSrc),
      "bindMirror 又在 init 时探测镜像，或失败后的冷却没接上"
    );
    check(
      "详情点赞、UID 反查、下架队列都有短缓存，避免同标签页反复重进时重复打 Worker",
      /const LIKE_SNAPSHOT_KEY = "sukisu-like-snapshots";/.test(appSrc) &&
        /const UID_CHECK_CACHE_KEY = "sukisu-uid-checks";/.test(appSrc) &&
        /const REPORT_QUEUE_CACHE_KEY = "sukisu-report-queue-v1";/.test(appSrc) &&
        /writeSessionCheck\(s\.token, \{/.test(appSrc) &&
        /clearSessionCheck\(\);/.test(appSrc),
      "缓存键 / 写入点 / 清理点缺了一项"
    );
    check(
      "未登录访客进详情页不再请求 /likes：索引里已经带了点赞数，只有登录访客才回填「我赞过没有」",
      /if \(state\.auth === "in" && state\.session && state\.session\.token\) backfillLikes\(\[m\]\);/.test(appSrc),
      "backfillLikes([m]) 还对所有访客无条件调用"
    );
    // ---- 同源 API：去掉跨域预检，每次带令牌 / JSON 的请求少消耗一次 Functions/Worker 额度 ----
    const repoRoot = resolve(dirname(fileURLToPath(import.meta.url)), "..");
    const apiFnPath = resolve(repoRoot, "functions/api/[[path]].js");
    const apiFnSrc = existsSync(apiFnPath) ? readFileSync(apiFnPath, "utf8") : "";
    const routesPath = resolve(repoRoot, "public/_routes.json");
    const routesJson = existsSync(routesPath) ? JSON.parse(readFileSync(routesPath, "utf8")) : null;
    const wrConfigPath = resolve(repoRoot, "wrangler.toml");
    const wrConfigSrc = existsSync(wrConfigPath) ? readFileSync(wrConfigPath, "utf8") : "";
    check(
      "API 改走本站同源 /api/*：Pages Function 剥前缀转发 + 服务绑定，_routes.json 只让 /api/* 进 Function",
      /API_BASE: "https:\/\/cool-module\.pages\.dev\/api"/.test(configSrc) &&
        !/API_BASE: "https:\/\/sukisu-module-api\.pages\.dev"/.test(configSrc) &&
        apiFnSrc.length > 0 &&
        /export async function onRequest\(context\)/.test(apiFnSrc) &&
        apiFnSrc.includes("pathname.replace(/^\\/api(?=\\/|$)/, '')") &&
        /env\.API/.test(apiFnSrc) &&
        /api\.fetch\(proxied\)/.test(apiFnSrc) &&
        routesJson &&
        routesJson.include.length === 1 &&
        routesJson.include[0] === "/api/*" &&
        wrConfigSrc.length > 0 &&
        /pages_build_output_dir\s*=\s*"dist"/.test(wrConfigSrc) &&
        /binding\s*=\s*"API"/.test(wrConfigSrc) &&
        /service\s*=\s*"sukisu-module-submit"/.test(wrConfigSrc),
      "同源 API 必须只接管 /api/*（否则静态资源也会进 Functions 烧额度），且服务绑定不能丢（否则真实 IP 被覆写）"
    );
    check(
      "登录回填改走一次 GET /my-likes：30 分钟缓存按账号分桶，/my-likes 失败回落逐枚 /likes",
      /export async function fetchMyLikes\(token\)/.test(apiSrc) &&
        /url\("\/my-likes"\)/.test(apiSrc) &&
        /const MY_LIKES_KEY = "sukisu-my-likes-v1";/.test(appSrc) &&
        /const MY_LIKES_TTL = 30 \* 60 \* 1000;/.test(appSrc) &&
        /readMyLikesCache\(owner\)/.test(appSrc) &&
        /loadMyLikes\(token, owner\)/.test(appSrc) &&
        /patchMyLikesCache\(owner, m\.id, res\.liked\)/.test(appSrc) &&
        /if \(mine\.ok\) \{/.test(appSrc) &&
        /if \(token\) \{[\s\S]{0,200}?const mine = await loadMyLikes/.test(appSrc),
      "详情页仍逐枚问 /likes，或 /my-likes 失败后没有回落、换账号未隔离缓存"
    );

    // ---- 把最高频的只读接口搬去 Cloudflare Pages 静态托管 ----
    // 索引、公示、证据原来经 Pages 网关（Pages Functions）转 Worker，每次网页打开或管理器轮询都
    // 记一次请求额度；改由 GitHub Actions 同步成 public/data/ 下的静态文件后，静态请求免费且不限量。
    const dataSyncSrc = readFileSync(resolve(repoRoot, "tools/sync-module-data.mjs"), "utf8");
    const dataSyncWfPath = resolve(repoRoot, ".github/workflows/sync-all.yml");
    const dataSyncWf = existsSync(dataSyncWfPath) ? readFileSync(dataSyncWfPath, "utf8") : "";
    const headersSrc = readFileSync(resolve(repoRoot, "public/_headers"), "utf8");
    check(
      "索引与公示指向本站静态快照，公示与证据地址由 INDEX_URL 同目录推导",
      /INDEX_URL: "https:\/\/cool-module\.pages\.dev\/data\/index\.json"/.test(configSrc) &&
        /DISPOSITIONS_URL: ""/.test(configSrc) &&
        dispositionsUrl() === "https://cool-module.pages.dev/data/dispositions.json" &&
        evidenceUrlFor(`evidence/${"a".repeat(64)}.json`) ===
          `https://cool-module.pages.dev/data/evidence/${"a".repeat(64)}.json`,
      `INDEX_URL=${CONFIG.INDEX_URL} dispositionsUrl=${dispositionsUrl()}`
    );
    check(
      "静态数据文件已就位，且 _headers 给它们配了短缓存与跨域头（含 Task G 的 /data/pub/* 投影）",
      existsSync(resolve(repoRoot, "public/data/index.json")) &&
        existsSync(resolve(repoRoot, "public/data/dispositions.json")) &&
        /\/data\/index\.json\n\s+Cache-Control: public, max-age=60, must-revalidate\n\s+Access-Control-Allow-Origin: \*/.test(headersSrc) &&
        /\/data\/dispositions\.json\n\s+Cache-Control: public, max-age=60, must-revalidate\n\s+Access-Control-Allow-Origin: \*/.test(headersSrc) &&
        /\/data\/evidence\/\*\n\s+Cache-Control: public, max-age=300, must-revalidate\n\s+Access-Control-Allow-Origin: \*/.test(headersSrc) &&
        /\/data\/pub\/\*\n\s+Cache-Control: public, max-age=300, must-revalidate/.test(headersSrc) &&
        /\/data\/pub\/comments\/\*/.test(headersSrc) &&
        /\/data\/pub\/edits\/\*/.test(headersSrc) &&
        /\/data\/pub\/ownership\/\*/.test(headersSrc) &&
        /\/data\/pub\/manifest\.json\n\s+Cache-Control: public, max-age=60, must-revalidate/.test(headersSrc),
      "public/data/index.json 或 dispositions.json 缺失，或 _headers 规则没接上"
    );
    check(
      "sync-all 统一工作流（data 段）：15 分钟定时 + 索引更新触发，从 modules-repo json/pub manifest 增量同步，公示/证据走 GitHub raw，有变化才提交并统一部署",
      dataSyncWf.length > 0 &&
        /cron: "9,24,39,54 \* \* \* \*"/.test(dataSyncWf) &&
        /types: \[coolapk-index-updated\]/.test(dataSyncWf) &&
        /node tools\/sync-module-data\.mjs/.test(dataSyncWf) &&
        /git add public\/data\/index\.json public\/data\/dispositions\.json public\/data\/evidence public\/data\/pub/.test(dataSyncWf) &&
        /pages deploy dist/.test(dataSyncWf) &&
        /PUB_PREFIX = "json\/pub\/"/.test(dataSyncSrc) &&
        /`\$\{PUB_PREFIX\}manifest\.json`/.test(dataSyncSrc) &&
        /`\$\{PUB_PREFIX\}index\.json`/.test(dataSyncSrc) &&
        /json\/dispositions\.json/.test(dataSyncSrc) &&
        /EVIDENCE_FILE_RE = \/\^evidence\\\/\[0-9a-f\]\{64\}\\\.json\$\//.test(dataSyncSrc) &&
        /sha256/.test(dataSyncSrc) &&
        /jsdelivr/.test(dataSyncSrc) &&
        // C4：同步脚本不得再直连 Worker（旧 Worker base 常量/环境变量读取已删；注释里的历史说明不算）。
        !/sukisu-module-api/.test(dataSyncSrc) &&
        !/DEFAULT_WORKER_BASE\s*=/.test(dataSyncSrc) &&
        !/process\.env\.MODULE_DATA_WORKER_BASE/.test(dataSyncSrc) &&
        !/MODULE_DATA_WORKER_BASE/.test(dataSyncWf),
      "工作流触发器、同步脚本或部署步骤缺了一项"
    );
  }

  /* ------------------------------------------------ Task G：全站额度优化（静态优先 + Worker 兜底） */
  {
    const apiG = await import("../public/scripts/api.js");
    const {
      fetchPub,
      parseIndexVersionMap,
      classifyCheckStatus,
      parseReportQueue,
      checkModule,
      checkModulesBatch,
      fetchReportQueue,
      fetchMine,
      fetchComments,
      fetchModuleEdits,
      __resetPubCachesForTest,
    } = apiG;
    const gRoot = resolve(dirname(fileURLToPath(import.meta.url)), "..");
    const gAppSrc = readFileSync(resolve(gRoot, "public/scripts/app.js"), "utf8");
    const gSyncSrc = readFileSync(resolve(gRoot, "tools/sync-module-data.mjs"), "utf8");
    const gReadmeSrc = readFileSync(resolve(gRoot, "README.md"), "utf8");
    const realFetch = globalThis.fetch;
    const TOKEN64 = "a".repeat(64);

    check(
      "api.js 导出 Task G 静态优先所需函数（fetchPub / 推导纯函数 / 各消费端 / 测试缓存重置）",
      typeof fetchPub === "function" &&
        typeof parseIndexVersionMap === "function" &&
        typeof classifyCheckStatus === "function" &&
        typeof parseReportQueue === "function" &&
        typeof checkModulesBatch === "function" &&
        typeof fetchMine === "function" &&
        typeof fetchComments === "function" &&
        typeof fetchModuleEdits === "function" &&
        typeof __resetPubCachesForTest === "function",
      ""
    );

    // ---- mock fetch 路由：[匹配串/正则, 对象(200 JSON) | Response | 函数]，未命中 404 ----
    function installMock(routes) {
      const record = [];
      globalThis.fetch = async (input, init) => {
        const url = String(typeof input === "string" ? input : input.url);
        record.push({
          url,
          method: (init && init.method) || "GET",
          headers: (init && init.headers) || {},
        });
        for (const [match, body] of routes) {
          const hit = match instanceof RegExp ? match.test(url) : url.includes(match);
          if (!hit) continue;
          if (body instanceof Response) return body;
          if (typeof body === "function") return body(url, init);
          return new Response(JSON.stringify(body), {
            status: 200,
            headers: { "content-type": "application/json" },
          });
        }
        return new Response("not found", { status: 404 });
      };
      return record;
    }
    const jres = (status, body) =>
      new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json" } });
    const indexDoc = (mods) => ({ v: 1, modules: mods });
    const idxMod = (id, vcs, extra = {}) => ({
      id,
      name: id,
      versions: vcs.map((vc) => ({ versionCode: vc, version: String(vc) })),
      ...extra,
    });
    const ownershipDoc = (owners, extra = {}) => ({ v: 1, owners, mine: {}, subs: {}, ...extra });
    const restoreFetch = () => {
      globalThis.fetch = realFetch;
    };

    // 1) fetchPub 原语：成功对象 / 404 / 坏 JSON / 空路径 → null（不抛错）
    __resetPubCachesForTest();
    let rec = installMock([
      ["data/pub/ok.json", { a: 1 }],
      [
        "data/pub/bad.json",
        () => new Response("{坏 JSON", { status: 200, headers: { "content-type": "application/json" } }),
      ],
    ]);
    check(
      "fetchPub：合法 JSON 返回对象；404 / 坏 JSON / 空路径一律 null 且不抛错",
      (await fetchPub("ok.json")).a === 1 &&
        (await fetchPub("missing.json")) === null &&
        (await fetchPub("bad.json")) === null &&
        (await fetchPub("")) === null,
      ""
    );
    restoreFetch();

    // 2) 本地推导纯函数样本（与 Worker parseIndex/classifyStatus 同规则）
    const vmap = parseIndexVersionMap(
      indexDoc([idxMod("a", [1, 5], { versionCode: 3 }), idxMod("b", [2]), idxMod("c", [1], { versionCode: 9 })])
    );
    check(
      "parseIndexVersionMap 取 versions 最大 versionCode，并合并模块顶层 versionCode（对齐 Worker parseIndex）",
      vmap.get("a") === 5 && vmap.get("b") === 2 && vmap.get("c") === 9,
      JSON.stringify([...vmap])
    );
    const ids = new Map([
      ["a", 5],
      ["b", 10],
    ]);
    const vec = [
      [null, "a", 1, "unknown"],
      [ids, "", 1, "unknown"],
      [ids, "a", NaN, "unknown"],
      [ids, "a", undefined, "unknown"],
      [ids, "new", 1, "new"],
      [ids, "a", 6, "version_update"],
      [ids, "a", 5, "recorded"],
      [ids, "a", 4, "recorded"],
      [ids, "a", "6", "version_update"],
    ];
    const got = vec.map(([m, id, vc]) => classifyCheckStatus(id, vc, m));
    check(
      "classifyCheckStatus 四档与 Worker classifyStatus 同规则（含非法 vc / 字符串数字 / 无索引）",
      got.every((g, i) => g === vec[i][3]),
      JSON.stringify(got)
    );
    check(
      "parseReportQueue 严格校验 available/schema/by/非负整数，缺任一格返回 null",
      parseReportQueue({ available: true, schema: "sukisu-report-queue-v1", by: "ledger-cron", artifacts: 3, reports: 2 }).artifacts === 3 &&
        parseReportQueue({ available: false, schema: "sukisu-report-queue-v1", by: "ledger-cron", artifacts: 3, reports: 2 }) === null &&
        parseReportQueue({ available: true, schema: "wrong", by: "ledger-cron", artifacts: 3, reports: 2 }) === null &&
        parseReportQueue({ available: true, schema: "sukisu-report-queue-v1", by: "ledger-cron", artifacts: -1, reports: 2 }) === null &&
        parseReportQueue({ available: true, schema: "sukisu-report-queue-v1", by: "ledger-cron", artifacts: 3 }) === null,
      ""
    );

    // 3) checkModule 全本地命中：四档 + 归属三态，且不打 /check
    __resetPubCachesForTest();
    rec = installMock([
      [
        "/data/index.json",
        indexDoc([idxMod("upd", [5]), idxMod("openupd", [5]), idxMod("rec", [10])]),
      ],
      [
        "data/pub/ownership.json",
        ownershipDoc({
          upd: { uid: "10001", at: 1, updateJson: "https://x/u.json" },
          openupd: { uid: "99999", at: 1 },
        }),
      ],
    ]);
    const c1 = await checkModule("brandnew", 1);
    const c2 = await checkModule("upd", 6, "10001");
    const c3 = await checkModule("upd", 6, "20002");
    const c4 = await checkModule("openupd", 6, "20002");
    const c5 = await checkModule("rec", 10);
    const c6 = await checkModule("rec", 11);
    const c7 = await checkModule("ghost", 1);
    check(
      "checkModule 静态本地推导：new/version_update/recorded 与归属（owner 放行 / 非 owner 且带 updateJson 拒绝 / 无 updateJson 放行 / 无 uid 不判归属）",
      c1.status === "new" &&
        c1.updateEligible === null &&
        c2.status === "version_update" &&
        c2.updateEligible === true &&
        c3.status === "version_update" &&
        c3.updateEligible === false &&
        /updateJson/.test(c3.updateReason) &&
        c4.updateEligible === true &&
        c5.status === "recorded" &&
        c6.status === "version_update" &&
        c6.updateEligible === null &&
        c7.status === "new",
      JSON.stringify({ c1, c2, c3, c4, c5, c6, c7 })
    );
    check(
      "本地推导命中时不请求 Worker /api/check（只拉 index/ownership 静态文件）",
      !rec.some((r) => r.url.includes("/api/check")),
      rec.map((r) => r.url).join(" | ")
    );
    restoreFetch();

    // 4) ownership 缺失且需要归属 → 整问回落 GET /check
    __resetPubCachesForTest();
    rec = installMock([
      ["/data/index.json", indexDoc([idxMod("upd", [5])])],
      ["data/pub/ownership.json", () => new Response("nope", { status: 404 })],
      [
        "/api/check",
        jres(200, {
          status: "version_update",
          update_eligible: false,
          reason: "无法确认该模块的归属，请联系维护者",
        }),
      ],
    ]);
    const d = await checkModule("upd", 6, "10001");
    check(
      "索引可用但 ownership 缺失：需归属的版本更新整问回落 GET /check 并采用 Worker 结论",
      d.status === "version_update" &&
        d.updateEligible === false &&
        /无法确认/.test(d.updateReason) &&
        rec.some((r) => r.method === "GET" && r.url.includes("/api/check") && r.url.includes("uid=10001")),
      JSON.stringify(d)
    );
    restoreFetch();

    // 5) 批量查重本地分支
    __resetPubCachesForTest();
    rec = installMock([
      [
        "/data/index.json",
        indexDoc([idxMod("upd", [5]), idxMod("openupd", [5])]),
      ],
      [
        "data/pub/ownership.json",
        ownershipDoc({ upd: { uid: "10001", at: 1, updateJson: "https://x/u.json" } }),
      ],
    ]);
    const b1 = await checkModulesBatch([
      { id: "upd", versionCode: 6, uid: "10001" },
      { id: "brandnew", versionCode: 1 },
      { id: "openupd", versionCode: 6, uid: "20002" },
    ]);
    check(
      "checkModulesBatch 本地分支 via=local、Map 键带 versionCode、归属逐枚计算，且不 POST /check",
      b1.via === "local" &&
        b1.statuses.get("upd\u00006")?.status === "version_update" &&
        b1.statuses.get("upd\u00006")?.updateEligible === true &&
        b1.statuses.get("brandnew\u00001")?.status === "new" &&
        b1.statuses.get("openupd\u00006")?.updateEligible === true &&
        !rec.some((r) => r.method === "POST" && r.url.includes("/api/check")),
      JSON.stringify({ via: b1.via, keys: [...b1.statuses.keys()] })
    );
    restoreFetch();

    // 6) 批量有需归属枚但 ownership 缺失 → 回落 POST /check
    __resetPubCachesForTest();
    rec = installMock([
      ["/data/index.json", indexDoc([idxMod("upd", [5])])],
      ["data/pub/ownership.json", () => new Response("nope", { status: 404 })],
      [
        "/api/check",
        (url, init) =>
          (init && init.method) === "POST"
            ? jres(200, {
                results: [{ id: "upd", version_code: 6, status: "version_update", update_eligible: true }],
              })
            : jres(200, { status: "version_update", update_eligible: true }),
      ],
    ]);
    const b2 = await checkModulesBatch([{ id: "upd", versionCode: 6, uid: "10001" }]);
    check(
      "批量 ownership 缺失：回落 POST /check 并按 version_code 建键",
      b2.via === "batch" &&
        b2.statuses.get("upd\u00006")?.updateEligible === true &&
        rec.some((r) => r.method === "POST" && r.url.includes("/api/check")),
      JSON.stringify({ via: b2.via, why: b2.why })
    );
    restoreFetch();

    // 7) 评论：完整静态命中 / truncated 回落 / 翻页走 Worker
    __resetPubCachesForTest();
    rec = installMock([
      [
        "data/pub/comments/demo.json",
        { v: 1, ok: true, total: 1, comments: [{ id: "c1", content: "你好", created_at: 1 }], next_cursor: null, truncated: false },
      ],
      ["/api/comments", jres(200, { ok: true, comments: [{ id: "r1", content: "远端" }], next_cursor: null })],
    ]);
    const cm1 = await fetchComments("demo", { limit: 20 });
    check(
      "评论首页完整静态快照命中：source=static 且不请求 /api/comments",
      cm1.ok &&
        cm1.source === "static" &&
        cm1.comments.length === 1 &&
        cm1.total === 1 &&
        !rec.some((r) => r.url.includes("/api/comments")),
      JSON.stringify(cm1).slice(0, 200)
    );
    restoreFetch();

    __resetPubCachesForTest();
    rec = installMock([
      [
        "data/pub/comments/demo.json",
        { v: 1, ok: true, comments: [{ id: "c1" }], next_cursor: "cursor-2", truncated: true },
      ],
      [
        "/api/comments",
        jres(200, { ok: true, comments: [{ id: "r1", content: "远端" }], next_cursor: null, total: 1 }),
      ],
    ]);
    const cm2 = await fetchComments("demo", { limit: 20 });
    check(
      "评论静态快照 truncated 或带 next_cursor 时回落 Worker 取全",
      cm2.source === "remote" &&
        cm2.comments[0].id === "r1" &&
        rec.some((r) => r.url.includes("/api/comments")),
      ""
    );
    restoreFetch();

    __resetPubCachesForTest();
    rec = installMock([
      [
        "data/pub/comments/demo.json",
        { v: 1, ok: true, comments: [{ id: "c1" }], next_cursor: null, truncated: false },
      ],
      ["/api/comments", jres(200, { ok: true, comments: [{ id: "r2" }], next_cursor: null })],
    ]);
    const cm3 = await fetchComments("demo", { cursor: "cursor-2" });
    check(
      "评论翻页（带 cursor）一律走 Worker，不读静态首页",
      cm3.source === "remote" &&
        rec.some((r) => r.url.includes("cursor=cursor-2")) &&
        !rec.some((r) => r.url.includes("data/pub/comments")),
      ""
    );
    restoreFetch();

    // 8) 共建 edits：匿名静态优先 / 登录 viewer=1 / 401 不被静态掩盖 / 匿名缺失回落
    const editsPub = {
      v: 1,
      module_id: "demo",
      ok: true,
      current: {},
      base: {},
      blank_fields: {},
      total: 0,
      vote_rule: {},
      edits: [],
    };
    __resetPubCachesForTest();
    rec = installMock([
      ["data/pub/edits/demo.json", editsPub],
      ["/api/edits", jres(200, { ok: true, current: {}, base: {}, edits: [], total: 0, vote_rule: {} })],
    ]);
    const e1 = await fetchModuleEdits("demo", "");
    check(
      "共建记录匿名访问：公共静态优先，不请求 /api/edits",
      e1.ok && e1.source === "static" && !rec.some((r) => r.url.includes("/api/edits")),
      JSON.stringify(e1).slice(0, 160)
    );
    restoreFetch();

    __resetPubCachesForTest();
    rec = installMock([
      ["data/pub/edits/demo.json", editsPub],
      [
        /viewer=1/,
        jres(200, {
          ok: true,
          viewer_ok: true,
          can_review: true,
          can_vote_base: false,
          current: {},
          base: {},
          edits: [],
          total: 0,
          vote_rule: {},
        }),
      ],
      ["/api/edits", jres(200, { ok: true, current: {}, base: {}, edits: [], total: 0, vote_rule: {} })],
    ]);
    const e2 = await fetchModuleEdits("demo", TOKEN64);
    const viewerCall = rec.find((r) => r.url.includes("viewer=1"));
    check(
      "登录共建：先带 Bearer + viewer=1 取本人视角，成功即用且不回退公共静态",
      e2.ok &&
        e2.source === "viewer" &&
        !!viewerCall &&
        viewerCall.headers.Authorization === `Bearer ${TOKEN64}` &&
        !rec.some((r) => r.url.includes("data/pub/edits")),
      JSON.stringify({ source: e2.source, urls: rec.map((r) => r.url) })
    );
    restoreFetch();

    __resetPubCachesForTest();
    rec = installMock([
      ["data/pub/edits/demo.json", editsPub],
      [/viewer=1/, jres(401, { ok: false, code: "session_invalid", message: "会话已失效" })],
      ["/api/edits", jres(200, { ok: true, current: {}, base: {}, edits: [], total: 0, vote_rule: {} })],
    ]);
    const e3 = await fetchModuleEdits("demo", TOKEN64);
    check(
      "登录视角 401 session_invalid：直接返回失效错误，不用公共静态掩盖，也不发 legacy 第二枪",
      e3.ok === false &&
        e3.code === "session_invalid" &&
        rec.length === 1 &&
        rec[0].url.includes("viewer=1"),
      JSON.stringify({ code: e3.code, n: rec.length })
    );
    restoreFetch();

    __resetPubCachesForTest();
    rec = installMock([
      ["data/pub/edits/demo.json", () => new Response("nope", { status: 404 })],
      ["/api/edits", jres(200, { ok: true, current: {}, base: {}, edits: [], total: 0, vote_rule: {} })],
    ]);
    const e4 = await fetchModuleEdits("demo", "");
    check(
      "匿名公共静态缺失：回落 Worker /edits（不带 viewer、不带令牌）",
      e4.ok &&
        e4.source === "remote" &&
        rec.some(
          (r) =>
            r.url.includes("/api/edits") && !r.url.includes("viewer=1") && !r.headers.Authorization
        ),
      ""
    );
    restoreFetch();

    // 9) 举报队列：静态合法命中 / 校验失败回落
    __resetPubCachesForTest();
    rec = installMock([
      [
        "data/pub/reports.json",
        {
          v: 1,
          available: true,
          schema: "sukisu-report-queue-v1",
          by: "ledger-cron",
          artifacts: 3,
          reports: 2,
          opened: 1,
          at: "2026-12-26T00:00:00.000Z",
        },
      ],
      [
        "/api/reports",
        jres(200, {
          available: true,
          schema: "sukisu-report-queue-v1",
          by: "ledger-cron",
          artifacts: 9,
          reports: 8,
        }),
      ],
    ]);
    const rq1 = await fetchReportQueue();
    check(
      "举报队列静态 reports.json 合法时直接采用，不请求 /api/reports",
      rq1 && rq1.artifacts === 3 && rq1.reports === 2 && !rec.some((r) => r.url.includes("/api/reports")),
      JSON.stringify(rq1)
    );
    restoreFetch();

    __resetPubCachesForTest();
    rec = installMock([
      [
        "data/pub/reports.json",
        { available: true, schema: "wrong", by: "ledger-cron", artifacts: 3, reports: 2 },
      ],
      [
        "/api/reports",
        jres(200, {
          available: true,
          schema: "sukisu-report-queue-v1",
          by: "ledger-cron",
          artifacts: 9,
          reports: 8,
        }),
      ],
    ]);
    const rq2 = await fetchReportQueue();
    check(
      "举报队列静态校验不过时回落 Worker /api/reports",
      rq2 && rq2.artifacts === 9 && rec.some((r) => r.url.includes("/api/reports")),
      JSON.stringify(rq2)
    );
    restoreFetch();

    // 10) 我的模块：传 uid 本地拼装 / 无 uid 走 Worker / 静态缺失回落
    __resetPubCachesForTest();
    rec = installMock([
      [
        "data/pub/mine.json",
        {
          v: 1,
          mine: { "10001": ["demo"] },
          subs: { "10001": [{ id: "demo", versionCode: 2, pr: 12, at: 1700000000000 }] },
        },
      ],
      [
        "/data/index.json",
        indexDoc([
          idxMod("demo", [2], { name: "演示模块", author: "作者甲", repoUrl: "https://github.com/a/b" }),
        ]),
      ],
      ["/api/mine", jres(200, { ok: true, modules: [{ id: "remote", name: "远端" }] })],
    ]);
    const m1 = await fetchMine(TOKEN64, { uid: "10001" });
    check(
      "fetchMine 传 uid：mine.json + 索引本地拼装（含 subs 的 PR/版本/仓库），不请求 /api/mine",
      m1.ok &&
        m1.source === "static" &&
        m1.modules.length === 1 &&
        m1.modules[0].id === "demo" &&
        m1.modules[0].name === "演示模块" &&
        m1.modules[0].pr === "https://github.com/SukiSU-Community/modules-repo/pull/12" &&
        m1.modules[0].versionCode === "2" &&
        m1.modules[0].repoUrl === "https://github.com/a/b" &&
        !rec.some((r) => r.url.includes("/api/mine")),
      JSON.stringify(m1).slice(0, 240)
    );
    restoreFetch();

    __resetPubCachesForTest();
    rec = installMock([["/api/mine", jres(200, { ok: true, modules: [{ id: "x", name: "X" }] })]]);
    const m2 = await fetchMine(TOKEN64);
    check(
      "fetchMine 未传 uid（旧调用）直接走 Worker /api/mine",
      m2.ok && m2.modules[0].id === "x" && rec.some((r) => r.url.includes("/api/mine")),
      ""
    );
    restoreFetch();

    __resetPubCachesForTest();
    rec = installMock([
      ["data/pub/mine.json", () => new Response("nope", { status: 404 })],
      ["/data/index.json", indexDoc([idxMod("demo", [2])])],
      ["/api/mine", jres(200, { ok: true, modules: [{ id: "x", name: "X" }] })],
    ]);
    const m3 = await fetchMine(TOKEN64, { uid: "10001" });
    check(
      "mine.json 缺失时带 uid 也回落 Worker /api/mine",
      m3.ok && m3.modules[0].id === "x" && rec.some((r) => r.url.includes("/api/mine")),
      ""
    );
    restoreFetch();

    // 11) app.js 接线静态断言
    const uidCallCount = (gAppSrc.match(/lookupCoolapkUser\(/g) || []).length;
    check(
      "无有效会话不自动发 /user：lookupCoolapkUser 全文件仅旧方式函数内一个调用点，且被 uidLegacyMode 门禁",
      uidCallCount === 1 &&
        /if \(IS_UID_VERIFY_ON && !uidLegacyMode\)/.test(gAppSrc) &&
        /function lookupAndApplyUid\(uid\)/.test(gAppSrc) &&
        /核实身份（90 天）/.test(gAppSrc) &&
        /仍使用每次修改签名的旧方式/.test(gAppSrc) &&
        /uidLegacyMode = true/.test(gAppSrc),
      `calls=${uidCallCount}`
    );
    check(
      "Task G 其余 app.js 接线：local 批量结果放行、loadMine 传 uid、共建 401 走会话失效、TTL 调整",
      /r\.via !== "batch" && r\.via !== "local"/.test(gAppSrc) &&
        /fetchMine\(token,\s*\{ uid:/.test(gAppSrc) &&
        /handleEditAuthLost\(\)/.test(gAppSrc) &&
        /SESSION_CHECK_TTL = 30 \* 60 \* 1000/.test(gAppSrc) &&
        /MY_LIKES_TTL = 30 \* 60 \* 1000/.test(gAppSrc) &&
        /localStorage\.getItem\(SESSION_CHECK_KEY\)/.test(gAppSrc),
      ""
    );

    // 12) 同步管道静态断言（行为由 tools/sync-module-data.test.mjs 7 个 node:test 覆盖）
    check(
      "同步管道 manifest 增量：取 json/pub/manifest.json、按 sha256 校验、jsDelivr 兜底、清单外清理、ownership 分片、pub 落盘",
      /json\/pub\/manifest\.json/.test(gSyncSrc) &&
        /json\/pub\/index\.json/.test(gSyncSrc) &&
        /manifest\.files/.test(gSyncSrc) &&
        /createHash\("sha256"\)/.test(gSyncSrc) &&
        /cdn\.jsdelivr\.net/.test(gSyncSrc) &&
        /export function safePubRel/.test(gSyncSrc) &&
        /PUB_DIR_FILE_RE/.test(gSyncSrc) &&
        /ownership\//.test(gSyncSrc) &&
        /rmdir|rm\(/.test(gSyncSrc) &&
        /join\(pubDir/.test(gSyncSrc) &&
        /expectedRels/.test(gSyncSrc) &&
        !/sukisu-module-api/.test(gSyncSrc),
      ""
    );

    // 12b) README 端点表 / 同步章节 / 缓存与 TTL 文档同步
    check(
      "README 覆盖 Task G：pub manifest 增量与入库快照、viewer=1、静态优先回落、my-likes 30 分钟、UID 门禁、_headers 缓存",
      /json\/pub\/manifest\.json/.test(gReadmeSrc) &&
        /data\/pub/.test(gReadmeSrc) &&
        /viewer=1/.test(gReadmeSrc) &&
        /静态优先/.test(gReadmeSrc) &&
        /30 分钟/.test(gReadmeSrc) &&
        /核实身份（90 天）/.test(gReadmeSrc) &&
        /max-age=300/.test(gReadmeSrc) &&
        /max-age=60/.test(gReadmeSrc) &&
        /repo-import\/submit/.test(gReadmeSrc),
      ""
    );

    // 13) 与 Worker 源码做规则级对照（fork 无 contrib 时跳过，内嵌样本已覆盖同规则）
    const workerCandidates = [
      process.env.WORKER_INDEX_SRC,
      "../../sukisu/contrib/worker/src/index.ts",
      "../../contrib/worker/src/index.ts",
      "../contrib/worker/src/index.ts",
    ]
      .filter(Boolean)
      .map((p) => resolve(dirname(fileURLToPath(import.meta.url)), p));
    const workerFile = workerCandidates.find((p) => existsSync(p));
    if (workerFile) {
      const wSrc = readFileSync(workerFile, "utf8");
      check(
        "本地推导与 Worker classifyStatus/parseIndex 源码同规则（version_update 比较与顶层 versionCode）",
        /versionCode > recorded\s*\?\s*['"]version_update['"]\s*:\s*['"]recorded['"]/.test(wSrc) &&
          /const topVc = Number\(\(m as any\)\?\.versionCode\)/.test(wSrc),
        workerFile
      );
    } else {
      skip(
        "本地推导与 Worker classifyStatus/parseIndex 源码对照",
        "找不到 contrib/worker/src/index.ts（fork 无后端，内嵌黄金样本已覆盖）"
      );
    }
  }

  /* ------------------------------------------------ 性能专项回归（2026-12-26） */
  {
    const perfRoot = resolve(dirname(fileURLToPath(import.meta.url)), "..");
    const perfIndexHtml = readFileSync(resolve(perfRoot, "public/index.html"), "utf8");
    const perfBuildSrc = readFileSync(resolve(perfRoot, "tools/build.mjs"), "utf8");
    check(
      "首屏按需加载：zipread / moduleprop / markdown 不再静态 import 或 modulepreload，且都有按需 import",
      !/^import .* from "\.\/zipread\.js";/m.test(appSrc) &&
        !/^import .* from "\.\/moduleprop\.js";/m.test(appSrc) &&
        !/^import .* from "\.\/markdown\.js";/m.test(appSrc) &&
        /import\("\.\/zipread\.js"\)/.test(appSrc) &&
        /import\("\.\/moduleprop\.js"\)/.test(appSrc) &&
        /import\("\.\/markdown\.js"\)/.test(appSrc) &&
        !/modulepreload" href="\.\/scripts\/(zipread|moduleprop|markdown)\.js/.test(perfIndexHtml) &&
        /modulepreload" href="\.\/scripts\/api\.js"/.test(perfIndexHtml) &&
        /function renderMarkdown\(md, baseUrl, linkBaseUrl\)/.test(appSrc) &&
        /art\.innerHTML = renderMdBlocks\(lines, baseUrl, linkBaseUrl\)/.test(appSrc),
      "首屏又把按需解析模块拖回静态依赖，或 index.html 又给它们加了 modulepreload"
    );
    check(
      "懒加载模块加载失败有兜底：ZIP 解析失败明说、Markdown 失败退回纯文本",
      /解析组件加载失败，请刷新页面后重试/.test(appSrc) &&
        /art\.textContent = lines\.join\("\\n"\)/.test(appSrc),
      "按需 import 没有失败出口，加载失败时用户只看到空白或没反应"
    );
    check(
      "初始化瘦身：筛选控件延迟到首次进入模块商店才构建，说明页不再在 init 无条件重画",
      /let indexFilterControlsBuilt = false;/.test(appSrc) &&
        /function ensureIndexFilterControls\(\) \{/.test(appSrc) &&
        /ensureIndexFilterControls\(\);\n\s+paintIndexFilters\(modules\);/.test(appSrc) &&
        !/runStep\("buildIndexFilterControls"/.test(appSrc) &&
        !/runStep\("renderAbout"/.test(appSrc) &&
        /if \(parseHash\(\)\.name === "about"\) renderAbout\(\);/.test(appSrc),
      "init 又在启动时构建商店筛选控件或无条件重画说明页"
    );
    check(
      "酷安配图懒加载：有 IntersectionObserver 用共享观察者，无 IO 才退回 scroll/resize 监听（保留可清理）",
      /let coolapkFeedObserver = null;/.test(appSrc) &&
        /new IntersectionObserver\(/.test(appSrc) &&
        /rootMargin: "240px 0px"/.test(appSrc) &&
        /io\.observe\(fig\)/.test(appSrc) &&
        /observedBy\.unobserve\(fig\)/.test(appSrc) &&
        /window\.addEventListener\("scroll", onScroll/.test(appSrc) &&
        /coolapkFeedObserver\.disconnect\(\)/.test(appSrc),
      "IntersectionObserver 主路径或老浏览器兜底被改坏，或清理时没断开观察器"
    );
    check(
      "静态 JSON 遵循服务端缓存：readme/releases/coolapk-feeds/同源 index/dispositions/evidence 不再强制 no-cache，跨域仍 no-cache",
      !/fetchStaticJson[\s\S]{0,400}?cache: "no-cache"/.test(appSrc) &&
        !/fetchWithTimeout\(\s*target,\s*\{ headers: \{ Accept: "application\/json" \}, cache: "no-cache" \}/.test(apiSrc) &&
        /function readCacheOpts\(target\) \{/.test(apiSrc) &&
        /const evidenceInflight = new Map\(\);/.test(apiSrc) &&
        /evidenceInflight\.get\(f\)/.test(apiSrc) &&
        /fetchWithTimeout\(url, readCacheOpts\(url\), READ_TIMEOUT_MS\)/.test(apiSrc),
      "又回到每次强制 no-cache，或证据并发去重被删掉"
    );
    const syncAllWfPath = resolve(perfRoot, ".github/workflows/sync-all.yml");
    const syncAllWfSrc = existsSync(syncAllWfPath) ? readFileSync(syncAllWfPath, "utf8") : "";
    check(
      "复审修复：Pages 缺失资源返回真 404、表情通配不再 7 天缓存、三个同步工作流合并为统一编排且不再共用会取消 pending 的并发组",
      existsSync(resolve(perfRoot, "public/404.html")) &&
        /\/assets\/coolapk_emojis\/\*\n\s+Cache-Control: public, max-age=86400, must-revalidate/.test(
          readFileSync(resolve(perfRoot, "public/_headers"), "utf8")
        ) &&
        syncAllWfSrc.length > 0 &&
        /node tools\/sync-module-data\.mjs/.test(syncAllWfSrc) &&
        /node tools\/sync-module-extras\.mjs/.test(syncAllWfSrc) &&
        /node tools\/sync-coolapk-feeds\.mjs/.test(syncAllWfSrc) &&
        /pages deploy dist/.test(syncAllWfSrc) &&
        // 只禁止真正的 YAML 配置键（注释里解释历史问题提到旧组名不算）。
        !/^\s*concurrency\s*:/m.test(syncAllWfSrc) &&
        !/^\s*group:\s*pages-sync-deploy\s*$/m.test(syncAllWfSrc) &&
        !/^\s*cancel-in-progress\s*:/m.test(syncAllWfSrc) &&
        !existsSync(resolve(perfRoot, ".github/workflows/sync-module-data.yml")) &&
        !existsSync(resolve(perfRoot, ".github/workflows/sync-module-extras.yml")) &&
        !existsSync(resolve(perfRoot, ".github/workflows/sync-coolapk-feeds.yml")) &&
        /if \(state\.file !== file \|\| !state\.cards\.includes\(card\)\) return;/.test(appSrc) &&
        /state\.pendingSwitch = "";/.test(appSrc),
      "404.html 缺失、表情仍按 7 天通配缓存、统一同步工作流缺失/仍保留 pages-sync-deploy 公共并发组/旧工作流未删除，或解析取消竞态修复被回退"
    );
    check(
      "构建期压缩 HTML：只删注释/行首尾空白并保护 pre/textarea/script/style",
      /function minifyHtml\(source\) \{/.test(perfBuildSrc) &&
        perfBuildSrc.includes("<(pre|textarea|script|style)") &&
        perfBuildSrc.includes("<!--(?!\\s*\\[if)[\\s\\S]*?-->") &&
        /ext !== "\.html"/.test(perfBuildSrc),
      "build.mjs 没有 HTML 压缩阶段，或删掉了保护块"
    );
    // 用与 build.mjs 相同的规则模拟压缩一次：确认关键内容与 script 标签不被破坏、体积确实变小。
    const perfMinHtml = (() => {
      const kept = [];
      const masked = perfIndexHtml.replace(/<(pre|textarea|script|style)\b[^>]*>[\s\S]*?<\/\1\s*>/gi, (m) => {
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
    })();
    check(
      "HTML 压缩结果完好：体积明显变小、script 标签数量不变、脚本引用原样、注释清空",
      perfMinHtml.length < perfIndexHtml.length - 3000 &&
        (perfMinHtml.match(/<script\b/g) || []).length === (perfIndexHtml.match(/<script\b/g) || []).length &&
        /src="\.\/scripts\/boot-theme\.js"/.test(perfMinHtml) &&
        /src="\.\/scripts\/app\.js"/.test(perfMinHtml) &&
        !/<!--/.test(perfMinHtml),
      "HTML 压缩把脚本引用或结构弄坏了，或省下的体积远小于预期"
    );
  }

  /* =================== Task C（计划 §7.6）：网页端仓库导入 UI 静态钉 ===================
     纯静态断言：config 常量、index.html 六个节点 id 与位置、api.js 六个导出与轮询/缓存细节、
     app.js 事件绑定/互斥/提交分支、panel.css 样式、README 端点文档。Worker Task B 与 Actions
     Task A 落地前，这组保证前端三处文件的契约不漂移；端到端仍需部署后用测试仓库验证（计划 §13）。 */
  const repoHtmlIds = [
    "repo-import",
    "repo-url",
    "repo-fetch",
    "repo-hint",
    "repo-candidates",
    "repo-status",
  ];
  check(
    "Task C §7.1：index.html 仓库导入块六个 id 齐全，位于 #drop 与 #queue 之间，且 #repo-hint 全页唯一",
    repoHtmlIds.every((id) => appHtml.includes(`id="${id}"`)) &&
      appHtml.indexOf('id="drop"') >= 0 &&
      appHtml.indexOf('id="drop"') < appHtml.indexOf('id="repo-import"') &&
      appHtml.indexOf('id="repo-import"') < appHtml.indexOf('id="queue"') &&
      (appHtml.match(/id="repo-hint"/g) || []).length === 1 &&
      appHtml.includes('id="repo-field-hint"'),
    `位置 drop=${appHtml.indexOf('id="drop"')} import=${appHtml.indexOf('id="repo-import"')} queue=${appHtml.indexOf('id="queue"')}`
  );

  check(
    "Task C §7.2：config.js 新增 REPO_IMPORT_STATUS_RAW（GitHub raw 模板，{ticket} 占位）",
    /REPO_IMPORT_STATUS_RAW:\s*"https:\/\/raw\.githubusercontent\.com\/SukiSU-Community\/modules-repo\/import-\{ticket\}\/status\.json"/.test(
      configSrc
    )
  );

  const repoApiExports = [
    "normalizeRepoInput",
    "repoImportPrepare",
    "repoImportChoose",
    "repoImportSubmit",
    "fetchRepoImportStatus",
    "pollRepoImport",
    "buildRepoImportStatusUrl",
    "buildRepoImportStatusApiUrl",
    "createRepoImportStatusSeedSource",
  ];
  check(
    "Task C §7.3：api.js 导出仓库导入函数（含 raw 缓存绕过变体/API 兜底构造器）与 REPO_IMPORT_ERROR_TEXT 码表",
    repoApiExports.every((name) => new RegExp(`export (async )?function ${name}\\b`).test(apiSrc)) &&
      /export const REPO_IMPORT_ERROR_TEXT = \{/.test(apiSrc) &&
      // 仓库导入专用码一个不少（§4.1~4.3 / §7.4 + Task B 落地后的票据/候选码；
      // asset_changed 为 Actions status.json 码，Worker 不回但前端要能映射）
      [
        "session_required",
        "too_many_tickets",
        "repo_import_disabled",
        "dispatch_failed",
        "ticket_mismatch",
        "ticket_unreadable",
        "asset_changed",
        "plan_expired",
        "ticket_not_found",
        "ticket_forbidden",
        "ticket_submitted",
        "ticket_not_ready",
        "ticket_status_invalid",
        "bad_asset",
        "bad_request",
      ].every((code) => new RegExp(`^ {2}${code}: \\{`, "m").test(apiSrc)),
    `缺导出=${repoApiExports.filter((n) => !new RegExp(`export (async )?function ${n}\\b`).test(apiSrc)).join(",") || "无"}`
  );

  const repoFetchBody = apiSrc.slice(
    apiSrc.indexOf("export function buildRepoImportStatusUrl"),
    apiSrc.indexOf("export async function pollRepoImport")
  );
  const repoPollBody = apiSrc.slice(
    apiSrc.indexOf("export async function pollRepoImport"),
    apiSrc.indexOf("export async function fetchMine")
  );
  check(
    "Task C §7.3：状态读取先镜像后直连、路径编码变体 + ?t=、cache:no-store、404→null、自带超时",
    /mirrorPrefix/.test(repoFetchBody) &&
      /buildRepoImportStatusUrl\(/.test(repoFetchBody) &&
      /seedSource\(\)/.test(repoFetchBody) &&
      /charCodeAt\(0\)\.toString\(16\)/.test(repoFetchBody) &&
      /\?t=\$\{stamp\}/.test(repoFetchBody) &&
      /cache: "no-store"/.test(repoFetchBody) &&
      /res\.status === 404/.test(repoFetchBody) &&
      /if \(sawNotFound && !lastError\) return null;/.test(repoFetchBody) &&
      /REPO_STATUS_FETCH_TIMEOUT_MS/.test(repoFetchBody),
    "fetchRepoImportStatus 的镜像/编码变体/防缓存/404 语义被改动"
  );
  check(
    "Task C §7.3：轮询前 20s 每 1.5s、之后每 3s、默认 120s，单次错误吞掉继续，超时先做一次 API 兜底再返回最后状态/null",
    /timeoutMs = 120000/.test(repoPollBody) &&
      /elapsed < 20000 \? 1500 : 3000/.test(repoPollBody) &&
      /if \(typeof until === "function" && until\(status\)\) return status;/.test(repoPollBody) &&
      /if \(elapsed >= timeoutMs\) \{/.test(repoPollBody) &&
      /apiStatus = await fetchRepoImportStatusViaApi\(t, signal\)/.test(repoPollBody) &&
      /if \(typeof until === "function" && until\(apiStatus\)\) return apiStatus;/.test(repoPollBody) &&
      /return last;/.test(repoPollBody),
    "pollRepoImport 节奏/超时/兜底/停止条件被改动"
  );
  check(
    "raw 缓存绕过：路径 percent-encoding 纯函数 + 49 槽位种子源；GitHub Contents API 仅超时兜底一次、raw 媒体类型、禁止条件请求",
    /export function buildRepoImportStatusUrl\(/.test(apiSrc) &&
      /REPO_STATUS_VARIANT_BITS_MAX = 49/.test(apiSrc) &&
      /export function createRepoImportStatusSeedSource\(/.test(apiSrc) &&
      /export function buildRepoImportStatusApiUrl\(/.test(apiSrc) &&
      /REPO_IMPORT_STATUS_API_URL/.test(apiSrc) &&
      /application\/vnd\.github\.raw\+json/.test(apiSrc) &&
      // 只禁止真正配置条件请求头（注释里解释「不带 If-None-Match」不算违规）。
      !/If-None-Match["']?\s*:/.test(apiSrc) &&
      !/\.set\(\s*["']If-None-Match["']/.test(apiSrc) &&
      /async function fetchRepoImportStatusViaApi\(/.test(apiSrc),
    "编码变体/API 兜底的关键实现缺失，或重新引入了会扣额度的条件请求"
  );

  check(
    "Task C §7.4：app.js 绑定 #repo-fetch 点击与 #repo-url 回车，并在 init 序列注册 bindRepoImport",
    /const fetchBtn = \$\("#repo-fetch"\);/.test(appSrc) &&
      /fetchBtn\.addEventListener\("click", \(\) => startRepoImport\(\)\)/.test(appSrc) &&
      /const input = \$\("#repo-url"\);/.test(appSrc) &&
      /input\.addEventListener\("keydown"/.test(appSrc) &&
      /e\.key === "Enter"/.test(appSrc) &&
      /runStep\("bindRepoImport", \(\) => bindRepoImport\(\)\)/.test(appSrc)
  );

  check(
    "Task C §7.4：prepare→轮询 choose/ready/error；choose 渲染候选并调 choose 接口；ready 复用 applyParsedCard + runBatchCheck",
    /repoImportPrepare\(\{/.test(appSrc) &&
      /until: \(st\) => \["choose", "ready", "error"\]\.includes\(st\.state\)/.test(appSrc) &&
      /function renderRepoCandidates\(list\)/.test(appSrc) &&
      /addEventListener\("click", \(\) => onPickRepoCandidate\(c\)\)/.test(appSrc) &&
      /repoImportChoose\(\{/.test(appSrc) &&
      /until: \(st\) => \["ready", "error"\]\.includes\(st\.state\)/.test(appSrc) &&
      /await adoptRemoteReady\(gen, status, repoUrl\)/.test(appSrc) &&
      /applyParsedCard\(card, prop\)/.test(appSrc) &&
      /await runBatchCheck\(\[card\]\)/.test(appSrc),
    "仓库导入状态机主链缺失或轮询 until 条件被改"
  );

  const remoteSubmitBody = appSrc.slice(
    appSrc.indexOf("async function uploadRemoteBatch"),
    appSrc.indexOf("function repoStatusToError")
  );
  // P3：轮询段抽到 waitRemoteArchive，首次提交与失败层「继续查询进度」共用，until/180s 断言改看 helper。
  const waitRemoteBody = appSrc.slice(
    appSrc.indexOf("async function waitRemoteArchive"),
    appSrc.indexOf("async function resumeRemotePoll")
  );
  check(
    "Task C §7.4：提交走 /repo-import/submit → 轮询 done/failed（180s）→ 复用 showSuccess/showFailure；远程卡不 append zip",
    /repoImportSubmit\(payload\)/.test(remoteSubmitBody) &&
      /await waitRemoteArchive\(ticket, \{ setBar, setRunNote \}\)/.test(remoteSubmitBody) &&
      /until: \(st\) => \["done", "failed", "error"\]\.includes\(st\.state\)/.test(waitRemoteBody) &&
      /timeoutMs: 180000/.test(waitRemoteBody) &&
      /repo_import_pending/.test(waitRemoteBody) &&
      /repoStatusToError\(status\)/.test(waitRemoteBody) &&
      /showSuccess\(state\.batchResult\)/.test(remoteSubmitBody) &&
      /showFailure\(err\)/.test(remoteSubmitBody) &&
      !/FormData/.test(remoteSubmitBody) &&
      !/append\(["']zip["']/.test(remoteSubmitBody) &&
      /if \(res && res\.remote\) return showRemoteSuccess\(res\);/.test(appSrc) &&
      /remoteFail/.test(appSrc) &&
      /if \(remote\) return uploadRemoteBatch\(remote\);/.test(appSrc),
    "远程提交分支/结果复用/无 zip part 任一被破坏"
  );

  check(
    "Task C §7.4 首版互斥：本地包四个入口（选包 change、点击、拖拽、队列加包按钮）都过 blockLocalIntakeForRemote；仓库卡单独提交",
    (appSrc.match(/blockLocalIntakeForRemote\(\)/g) || []).length >= 5 &&
      /if \(remote\) return remoteGateItems\(remote\);/.test(appSrc) &&
      /if \(remote\) return openRemoteConfirm\(remote\);/.test(appSrc) &&
      /if \(remote\) return uploadRemoteBatch\(remote\);/.test(appSrc),
    `blockLocalIntakeForRemote 出现次数=${(appSrc.match(/blockLocalIntakeForRemote\(\)/g) || []).length}`
  );

  // 远程卡没有本地「选文件」动作，ensureTurnstile 必须在入队时（adoptRemoteReady）主动拉起：
  // 否则底栏「去确认」要等 turnstileOk 才启用，而 ensureTurnstile 只在确认层里调用，形成死锁。
  check(
    "Task C 防死锁：远程卡 ready 入队即调用 ensureTurnstile()，且 remoteGateItems 含人机校验条目",
    /async function adoptRemoteReady\([\s\S]*?\n\}\n/.test(appSrc) &&
      /async function adoptRemoteReady\([\s\S]*?\n\}\n/.exec(appSrc)[0].includes("ensureTurnstile();") &&
      /function remoteGateItems\(card\) \{[\s\S]*?ok: turnstileOk\(\)[\s\S]*?shown: Boolean\(turnstileStarted\)/.test(
        appSrc
      ),
    "远程卡入队后未自动加载 Turnstile，或远程门禁缺少人机校验格（提交按钮可能永久禁用）"
  );

  check(
    "Task C §7.4：repoUrl 自动填入且不被自动推断覆盖（先写值、删 data-auto、共用回填后再次纠正）",
    /repoEl\.value = repoUrl;/.test(appSrc) &&
      /delete repoEl\.dataset\.auto;/.test(appSrc) &&
      /card\.values\.repoUrl = repoUrl;/.test(appSrc) &&
      /if \(fieldValue\("repoUrl"\) !== repoUrl && repoEl\)/.test(appSrc) &&
      // 手填优先的纯函数判据仍在，且远程卡不打 auto 标记（继承函数看到非空值即跳过）
      /if \(!fromIndex \|\| values\[key\]\) continue;/.test(appSrc)
  );

  check(
    "Task C §7.5：panel.css 含 .repo-import 协调样式（同行布局、窄屏换行、候选列表、三态状态行）与仓库卡角标",
    panelCss.includes(".repo-import {") &&
      panelCss.includes(".repo-import__row") &&
      panelCss.includes(".repo-import__cand") &&
      panelCss.includes(".repo-import__status.is-busy") &&
      panelCss.includes(".repo-import__status.is-ok") &&
      panelCss.includes(".repo-import__status.is-error") &&
      /@media \(max-width: 560px\) \{[\s\S]*?\.repo-import__row \{[\s\S]*?flex-direction: column/.test(panelCss) &&
      panelCss.includes(".zipcard__repo-badge") &&
      panelCss.includes(".zipcard__repo-name") &&
      // 沿用现有变量，不硬编码一套新色板
      panelCss.includes("var(--amber-wash)") &&
      panelCss.includes("var(--mint-wash)") &&
      panelCss.includes("var(--red-wash)"),
    "repo-import 样式缺失或没有沿用主题变量"
  );

  /* ───────────────────────── P3：仓库导入失败层「重试」决策 ─────────────────────────
     背景：submit 票据一次性，终态/失效票据盲目重发 submit 只会反复撞 409/404。
     decideRepoImportRetry 是从 api.js 导出的纯函数，这里直接 import 跑全分支，
     再用源码静态检查钉住 app.js 失败层确实按动作接线（poll 不得调 submit 等）。 */
  const P3_ACTIONS = REPO_IMPORT_RETRY_ACTION;
  const p3Cases = [
    // —— status.json 终态 failed/error：一律重新 prepare（detail JSON 携带 state/code）——
    ["终态 failed + asset_changed（归档时资产被替换）→ reprepare",
      { code: "asset_changed", status: 200, detail: JSON.stringify({ state: "failed", code: "asset_changed" }) },
      P3_ACTIONS.REPREPARE, "terminal_status"],
    ["终态 failed + bad_payload（归档参数损坏）→ reprepare",
      { code: "bad_payload", detail: JSON.stringify({ state: "failed", code: "bad_payload" }) },
      P3_ACTIONS.REPREPARE, "terminal_status"],
    ["终态 failed + download_failed（归档段下载失败）→ reprepare",
      { code: "download_failed", detail: JSON.stringify({ state: "failed", code: "download_failed" }) },
      P3_ACTIONS.REPREPARE, "terminal_status"],
    ["终态 failed + worker_rejected（complete 被 Worker 拒，含 plan_expired 包装）→ reprepare",
      { code: "worker_rejected", detail: JSON.stringify({ state: "failed", code: "worker_rejected" }) },
      P3_ACTIONS.REPREPARE, "terminal_status"],
    ["终态 failed + archive_finalize_failed → reprepare",
      { code: "archive_finalize_failed", detail: JSON.stringify({ state: "failed", code: "archive_finalize_failed" }) },
      P3_ACTIONS.REPREPARE, "terminal_status"],
    ["终态 failed + action_failed（Actions 兜底码）→ reprepare",
      { code: "action_failed", detail: JSON.stringify({ state: "failed", code: "action_failed" }) },
      P3_ACTIONS.REPREPARE, "terminal_status"],
    ["终态 error + no_zip_asset（resolve 段失败，直接传 statusState/statusCode）→ reprepare",
      { statusState: "error", statusCode: "no_zip_asset" },
      P3_ACTIONS.REPREPARE, "terminal_status"],
    ["终态 error + missing_module_prop（module.prop 缺失）→ reprepare",
      { statusState: "error", statusCode: "missing_module_prop" },
      P3_ACTIONS.REPREPARE, "terminal_status"],
    ["终态 failed 但没有 code（repo_import_failed 兜底）→ reprepare",
      { statusState: "failed" },
      P3_ACTIONS.REPREPARE, "terminal_status"],
    ["status.json 终态可由 err.state 别名传入 → reprepare",
      { state: "error", code: "bad_zip" },
      P3_ACTIONS.REPREPARE, "terminal_status"],

    // —— 已受理/超时/网络中断：只轮询，不重发 submit ——
    ["轮询超时 repo_import_pending（已受理）→ poll",
      { code: "repo_import_pending", kind: "network", status: 0 },
      P3_ACTIONS.POLL, "accepted_pending"],
    ["submit POST 超时标记 repo_import_submit_timeout → poll（可能已落 submitted/archiving）",
      { code: "repo_import_submit_timeout", kind: "network", status: 0 },
      P3_ACTIONS.POLL, "ambiguous_submit"],
    ["submit 阶段断网（kind=network 无 HTTP 状态）→ poll（受理状态不明，先只读确认）",
      { kind: "network", status: 0, message: "Failed to fetch" },
      P3_ACTIONS.POLL, "ambiguous_submit"],
    ["dispatch_failed 502（新版 Worker 已回滚票据/plan/释锁）→ resubmit",
      { code: "dispatch_failed", status: 502 },
      P3_ACTIONS.RESUBMIT, "dispatch_rolled_back"],
    ["ticket_submitted 且最后状态 archiving（在途）→ poll",
      { code: "ticket_submitted", status: 409, lastState: "archiving" },
      P3_ACTIONS.POLL, "ticket_submitted_inflight"],
    ["ticket_submitted 且最后状态 done → poll",
      { code: "ticket_submitted", status: 409, lastState: "done" },
      P3_ACTIONS.POLL, "ticket_submitted_inflight"],

    // —— 一次性票据失效：重新 prepare ——
    ["ticket_submitted 无在途证据（默认死票）→ reprepare",
      { code: "ticket_submitted", status: 409 },
      P3_ACTIONS.REPREPARE, "ticket_submitted_dead"],
    ["ticket_not_found 404（过期/清理）→ reprepare",
      { code: "ticket_not_found", status: 404 },
      P3_ACTIONS.REPREPARE, "ticket_not_found"],
    ["plan_expired 410（导入计划过期）→ reprepare",
      { code: "plan_expired", status: 410 },
      P3_ACTIONS.REPREPARE, "plan_expired"],
    ["ticket_status_invalid 502（状态文件不完整）→ reprepare",
      { code: "ticket_status_invalid", status: 502 },
      P3_ACTIONS.REPREPARE, "ticket_status_invalid"],
    ["ticket_mismatch 400（id/vc/sha 不一致）→ reprepare",
      { code: "ticket_mismatch", status: 400 },
      P3_ACTIONS.REPREPARE, "ticket_mismatch"],
    ["bad_asset 400（候选资产非法）→ reprepare",
      { code: "bad_asset", status: 400 },
      P3_ACTIONS.REPREPARE, "bad_asset"],

    // —— 身份/会话：先重新核实 ——
    ["session_required 401 → reauth",
      { code: "session_required", status: 401 },
      P3_ACTIONS.REAUTH, "session_or_forbidden"],
    ["ticket_forbidden 403（UID 不一致）→ reauth",
      { code: "ticket_forbidden", status: 403 },
      P3_ACTIONS.REAUTH, "session_or_forbidden"],
    ["裸 401（无 code）→ reauth",
      { status: 401 },
      P3_ACTIONS.REAUTH, "session_or_forbidden"],

    // —— 显式瞬时错误：票据仍可提交 → resubmit ——
    ["429 IP 限流（Worker 该响应无 code）→ resubmit",
      { status: 429, message: "上传太频繁了，请稍后再试" },
      P3_ACTIONS.RESUBMIT, "rate_limited"],
    ["rate_limited code + 429 → resubmit",
      { code: "rate_limited", status: 429 },
      P3_ACTIONS.RESUBMIT, "rate_limited"],
    ["submit_in_progress 409（短锁）→ resubmit",
      { code: "submit_in_progress", status: 409 },
      P3_ACTIONS.RESUBMIT, "lock_busy"],
    ["ticket_unreadable 503（状态文件暂时读不到）→ resubmit",
      { code: "ticket_unreadable", status: 503 },
      P3_ACTIONS.RESUBMIT, "status_unreadable"],
    ["ticket_not_ready 409（后台还在解析）→ resubmit",
      { code: "ticket_not_ready", status: 409 },
      P3_ACTIONS.RESUBMIT, "not_ready"],
    ["裸 502（无 code，票据置 submitted 前的服务端错误）→ resubmit",
      { status: 502 },
      P3_ACTIONS.RESUBMIT, "server_5xx"],
    ["裸 500 → resubmit",
      { status: 500 },
      P3_ACTIONS.RESUBMIT, "server_5xx"],
    ["人机校验 403（无 code，文案识别）→ resubmit（先过校验）",
      { status: 403, message: "人机校验未通过" },
      P3_ACTIONS.RESUBMIT, "turnstile"],

    // —— 4xx 业务/表单/归属闸：返回修改，票据仍有效 ——
    ["裸 400 表单校验（如缺来源/仓库）→ edit",
      { status: 400, message: "请至少填写「来源」或「源码仓库」之一" },
      P3_ACTIONS.EDIT, "client_validation"],
    ["not_owner 403（归属闸）→ edit",
      { code: "not_owner", status: 403 },
      P3_ACTIONS.EDIT, "client_validation"],
    ["处置台账 403（无 code、非人机校验文案）→ edit，不误判 turnstile",
      { status: 403, message: "该模块因处置记录被拒绝：" },
      P3_ACTIONS.EDIT, "client_validation"],

    // —— 不可重试：只给关闭 ——
    ["repo_import_disabled 503 → dismiss",
      { code: "repo_import_disabled", status: 503 },
      P3_ACTIONS.DISMISS, "disabled"],
    ["too_many_tickets 429（票据数上限，显式码优先于通用 429）→ dismiss",
      { code: "too_many_tickets", status: 429 },
      P3_ACTIONS.DISMISS, "ticket_cap"],
    ["后端未配置 not-configured → dismiss（不是票据问题）",
      { kind: "not-configured", status: 0 },
      P3_ACTIONS.DISMISS, "not_configured"],

    // —— 兜底：未知错误绝不盲目重发 submit ——
    ["空对象（无任何上下文）→ edit 兜底",
      {}, P3_ACTIONS.EDIT, "unknown"],
    ["null 入参不抛错且给动作 → edit 兜底",
      null, P3_ACTIONS.EDIT, "unknown"],
  ];
  for (const [name, input, wantAction, wantReason] of p3Cases) {
    let got;
    let threw = null;
    try {
      got = decideRepoImportRetry(input);
    } catch (err) {
      threw = err;
    }
    check(
      `P3 决策：${name}`,
      !threw &&
        got.action === wantAction &&
        (!wantReason || got.reason === wantReason) &&
        typeof got.button === "string" &&
        got.button.trim().length > 0 &&
        typeof got.hint === "string" &&
        got.hint.trim().length > 0 &&
        Object.values(P3_ACTIONS).includes(got.action) &&
        (got.secondary === null ||
          (Object.values(P3_ACTIONS).includes(got.secondary.action) &&
            typeof got.secondary.button === "string" &&
            got.secondary.button.trim().length > 0)),
      threw ? `抛错：${threw.message}` : `action=${got && got.action} reason=${got && got.reason}，期望 ${wantAction}/${wantReason || "*"}`
    );
  }

  // 次动作（失败层第二个按钮）：主/次动作必须互为合理退路，且文案与按钮一致。
  const p3SecDead = decideRepoImportRetry({ code: "ticket_submitted", status: 409 });
  check(
    "P3 次动作：ticket_submitted 死票主动作 reprepare，次按钮给「继续查询进度」（归档可能其实在途）",
    p3SecDead.action === P3_ACTIONS.REPREPARE &&
      p3SecDead.secondary &&
      p3SecDead.secondary.action === P3_ACTIONS.POLL &&
      p3SecDead.secondary.button === "继续查询进度",
    JSON.stringify(p3SecDead.secondary)
  );
  const p3SecPoll = decideRepoImportRetry({
    code: "repo_import_submit_timeout",
    kind: "network",
    status: 0,
  });
  check(
    "P3 次动作：poll 主动作附 reprepare 退路（长时间卡 ready 时可放弃并重新获取）",
    p3SecPoll.action === P3_ACTIONS.POLL &&
      p3SecPoll.secondary &&
      p3SecPoll.secondary.action === P3_ACTIONS.REPREPARE &&
      p3SecPoll.secondary.button === "重新获取仓库",
    JSON.stringify(p3SecPoll.secondary)
  );
  check(
    "P3 次动作：resubmit/edit/dismiss 不强行加 secondary（沿用「返回修改/关闭」）",
    decideRepoImportRetry({ status: 429 }).secondary === null &&
      decideRepoImportRetry({ status: 400 }).secondary === null &&
      decideRepoImportRetry({ code: "repo_import_disabled", status: 503 }).secondary === null
  );
  const p3Dispatch = decideRepoImportRetry({ code: "dispatch_failed", status: 502 });
  check(
    "P3 文案：dispatch_failed 说明已回滚可直接重提，并提示 Turnstile 绕行不自动重发；原因码表不再说稍后重试",
    p3Dispatch.action === P3_ACTIONS.RESUBMIT &&
      p3Dispatch.reason === "dispatch_rolled_back" &&
      /已回滚/.test(p3Dispatch.hint) &&
      /人机校验/.test(p3Dispatch.hint) &&
      /确认并从仓库提交/.test(p3Dispatch.hint) &&
      /不会自动重发/.test(p3Dispatch.hint) &&
      /dispatch_failed:\s*\{[\s\S]{0,400}?已回滚本次提交并释放提交锁/.test(apiSrc) &&
      !/dispatch_failed:\s*\{[\s\S]{0,400}?请稍后重试/.test(apiSrc),
    `action=${p3Dispatch.action} hint=${p3Dispatch.hint}`
  );

  // BackendError 必须把 HTTP 状态带到决策层（backendFailure 透传，构造点缺省 0）。
  // 注意必须用真实 BackendError 实例：Error.message 不可枚举，若决策函数用展开拷贝会丢掉文案，
  // 人机校验（无 code、靠 403+message/detail 识别）就会误落到 edit。
  const p3Err = new BackendError("rejected", "x", "", { code: "submit_in_progress", status: 409 });
  const p3TurnstileErr = new BackendError(
    "rejected",
    "人机校验未通过，请完成校验后再提交。服务端原话：「人机校验未通过」",
    JSON.stringify({ ok: false, error: "人机校验未通过" }),
    { code: "", owner: "unknown", status: 403 }
  );
  const p3RateErr = new BackendError(
    "rejected",
    "上传太频繁了，请稍后再试。服务端原话：「上传太频繁了，请稍后再试」",
    JSON.stringify({ ok: false, error: "上传太频繁了，请稍后再试" }),
    { code: "", owner: "unknown", status: 429 }
  );
  check(
    "P3 决策输入：BackendError 携带 status，且可直接被 decideRepoImportRetry 消费",
    p3Err.status === 409 &&
      decideRepoImportRetry(p3Err).action === P3_ACTIONS.RESUBMIT &&
      decideRepoImportRetry(new BackendError("network", "断网")).action === P3_ACTIONS.POLL &&
      decideRepoImportRetry(p3TurnstileErr).action === P3_ACTIONS.RESUBMIT &&
      decideRepoImportRetry(p3RateErr).action === P3_ACTIONS.RESUBMIT,
    `status=${p3Err.status} turnstile=${decideRepoImportRetry(p3TurnstileErr).action} rate=${decideRepoImportRetry(p3RateErr).action}`
  );

  // —— app.js 接线静态检查：按钮动作与函数调用必须对得上，poll 路径禁止出现 submit ——
  const p3ShowBody = appSrc.slice(appSrc.indexOf("function showFailure"), appSrc.indexOf("function uidLine"));
  const p3ResumeBody = appSrc.slice(
    appSrc.indexOf("async function resumeRemotePoll"),
    appSrc.indexOf("function restartRepoImportFromFailure")
  );
  const p3RestartBody = appSrc.slice(
    appSrc.indexOf("function restartRepoImportFromFailure"),
    appSrc.indexOf("function resultBody")
  );
  check(
    "P3 接线：app.js 导入决策函数与动作枚举，showFailure 对 remoteFail 调用决策并渲染其按钮/提示",
    /import \{[^}]*decideRepoImportRetry[^}]*REPO_IMPORT_RETRY_ACTION[^}]*\} from "\.\/api\.js";/s.test(appSrc) &&
      /const remoteDecision = remoteFail\s*\?\s*decideRepoImportRetry\(err, \{ lastState: state\.repoImport\.status \}\)\s*:\s*null;/.test(appSrc) &&
      p3ShowBody.includes("remoteDecision.button") &&
      p3ShowBody.includes("remoteDecision.hint"),
    "导入/决策调用/按钮文案任一缺失"
  );
  check(
    "P3 接线：POLL 主动作走 resumeRemotePoll，且该函数只轮询、绝不调用 repoImportSubmit",
    /action === REPO_IMPORT_RETRY_ACTION\.POLL[\s\S]{0,260}resumeRemotePoll\(remote\)/.test(p3ShowBody) &&
      /async function resumeRemotePoll\(card\)/.test(appSrc) &&
      /waitRemoteArchive\(ticket/.test(p3ResumeBody) &&
      /pollRepoImport\(ticket/.test(p3ResumeBody) === false && // 轮询封装在 waitRemoteArchive 内
      !/repoImportSubmit\(/.test(p3ResumeBody),
    "poll 恢复路径必须是只读轮询"
  );
  check(
    "P3 接线：REPREPARE 主动作走 restartRepoImportFromFailure（删旧卡→复位→startRepoImport），不重发 submit",
    /action === REPO_IMPORT_RETRY_ACTION\.REPREPARE[\s\S]{0,200}restartRepoImportFromFailure\(remote\)/.test(p3ShowBody) &&
      /dropCard\(card\)/.test(p3RestartBody) &&
      /resetRepoImportState\(\{ clearUrl: false \}\)/.test(p3RestartBody) &&
      /startRepoImport\(\)/.test(p3RestartBody) &&
      !/repoImportSubmit\(/.test(p3RestartBody),
    "reprepare 必须重新 prepare 而不是重发 submit"
  );
  check(
    "P3 接线：RESUBMIT 主动作仍走 retryBatch（保留 Turnstile 门禁）；REAUTH 打开身份核实；EDIT 返回表单",
    /action === REPO_IMPORT_RETRY_ACTION\.RESUBMIT[\s\S]{0,160}retryBatch\(\)/.test(p3ShowBody) &&
      /action === REPO_IMPORT_RETRY_ACTION\.REAUTH[\s\S]{0,200}openAuthPrompt\(\)/.test(p3ShowBody) &&
      /action === REPO_IMPORT_RETRY_ACTION\.EDIT[\s\S]{0,120}closeAndFocusForm\(\)/.test(p3ShowBody) &&
      /if \(remote\) return uploadRemoteBatch\(remote\);/.test(appSrc),
    "resubmit/reauth/edit 三个分支接线缺失"
  );
  check(
    "P3 接线：submit 超时在 api.js 打 repo_import_submit_timeout 码，BackendError 透传 HTTP status",
    /this\.status = extra && Number\.isFinite\(Number\(extra\.status\)\)/.test(apiSrc) &&
      /\{ code, owner: known \? known\.owner : status >= 500 \? "us" : "unknown", status \}/.test(apiSrc) &&
      /code: "repo_import_submit_timeout"/.test(apiSrc) &&
      /REPO_IMPORT_SUBMIT_TIMEOUT_MS,[\s\S]{0,220}code: "repo_import_submit_timeout"/.test(apiSrc),
    "status 透传或 submit 超时标记缺失"
  );
  check(
    "P3 接线：失败层渲染 decision.secondary 次按钮，POLL/REPREPARE 次动作分别接 resume/restart",
    p3ShowBody.includes("remoteDecision.secondary") &&
      /secondary\.action === REPO_IMPORT_RETRY_ACTION\.POLL[\s\S]{0,180}resumeRemotePoll\(remote\)/.test(p3ShowBody) &&
      /secondary\.action === REPO_IMPORT_RETRY_ACTION\.REPREPARE[\s\S]{0,140}restartRepoImportFromFailure\(remote\)/.test(p3ShowBody),
    "次按钮渲染/分流缺失"
  );
  check(
    "P3 回归：旧的远程失败层无条件「可直接点重试」文案已移除，且决策函数从 api.js 导出",
    !appSrc.includes("仓库卡片会保留，可直接点「重试」") &&
      /export function decideRepoImportRetry\(/.test(apiSrc) &&
      /export const REPO_IMPORT_RETRY_ACTION = Object\.freeze\(/.test(apiSrc),
    "旧盲目重试文案残留或导出丢失"
  );

  const readmeSrc = readFileSync(
    resolve(dirname(fileURLToPath(import.meta.url)), "../README.md"),
    "utf8"
  );
  check(
    "Task C §7.6：README 端点一览新增 /repo-import/prepare|choose|submit，并写明已核实身份的 90 天会话令牌与单独提交流程",
    readmeSrc.includes("/repo-import/prepare") &&
      readmeSrc.includes("/repo-import/choose") &&
      readmeSrc.includes("/repo-import/submit") &&
      readmeSrc.includes("90 天") &&
      /单独提交|混批/.test(readmeSrc) &&
      /repo-import/.test(readmeSrc),
    "README 缺少仓库导入端点/鉴权/流程说明"
  );

  // 总结行不许把跳过藏进后缀。fork 里没有 contrib，跨仓库那几组永远不跑，
  // 而「全部通过」四个字会让所有人以为公式被验过 —— 恰恰在钉最少的地方写得最像钉住了。
  // 所以：有跳过时不说「全部通过」，且把缺席的条数写在同一行里。
  const head = fail === 0 ? (skipped ? "跑到的全通过" : "全部通过") : "有失败项";
  const summary = `${head}：${pass} passed, ${fail} failed${skipped ? `, 跳过 ${skipped} 条跨仓库检查` : ""}`;
  console.log(`\n${summary}`);
  if (skipped && !REQUIRE_BACKEND) {
    console.log(
      "注意：跳过的这些是跨仓库契约校验，在没有 contrib 的 fork 里一条都不跑。" +
        "口令公式在 fork 里只剩上面那组内嵌黄金值守着 —— CI 里请用 npm test -- --require-backend，别让它们静默消失。"
    );
  }
  if (fail) process.exitCode = 1;
}

main().catch((err) => {
  console.error(err);
  process.exitCode = 1;
});
