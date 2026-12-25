// module.prop 解析：形如 key=value，值里可能再次出现 '='（描述里常见），
// 所以只按第一个 '=' 切。兼容 LF / CRLF / 单独 CR（老 Mac 换行）与 BOM。
// key 统一按小写归一后再映回规范键名（`VERSIONCODE=1` 也认作 `versionCode`），
// 与后端 parseModuleProp 大小写不敏感的口径一致。
const KEYS = ["id", "name", "version", "versionCode", "author", "description"];
const CANON = new Map(KEYS.map((k) => [k.toLowerCase(), k]));

export function parseModuleProp(text) {
  const clean = String(text == null ? "" : text).replace(/^\uFEFF/, "");
  const out = {};
  for (const rawLine of clean.split(/\r\n?|\n/)) {
    const line = rawLine.trim();
    if (!line || line.startsWith("#")) continue;
    const eq = line.indexOf("=");
    if (eq <= 0) continue;
    const rawKey = line.slice(0, eq).trim().toLowerCase();
    const key = CANON.get(rawKey) || rawKey;
    const value = line.slice(eq + 1).trim();
    // 与后端 parseModuleProp 同口径：重复键以后出现的为准（空值同样覆盖前值），
    // 不在这里另造「空值不覆盖」的第二种语义。
    out[key] = value;
  }
  return out;
}

/** 六个可预填字段里缺了哪些（服务端必填的四项单独标出）。 */
export function missingRequired(prop) {
  const required = ["id", "name", "version", "versionCode"];
  return required.filter((k) => !prop[k]);
}

export function prefillable(prop) {
  const found = KEYS.filter((k) => prop[k]);
  return { keys: found, missing: KEYS.filter((k) => !prop[k]) };
}

export { KEYS as MODULE_PROP_KEYS };
