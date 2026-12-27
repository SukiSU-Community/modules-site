// ===========================================================================
//  SITE CONFIG —— 部署前唯一需要改的文件
//  源码目录（public/）可直接静态托管，改完这个文件即可生效；
//  CI/本地构建（tools/build.mjs）只会复制到 dist/ 并压缩 JS/CSS，没有别的编译步骤。
// ===========================================================================

export const CONFIG = {
  // --- 待填 ①：上传后端地址（本站同源 Pages Function 转发）------------------
  // 填法：根地址，结尾不要带斜杠。
  // 前端会请求 `${API_BASE}/check`、`${API_BASE}/user` 与 `${API_BASE}/submit`
  // （大小上限改读随站点部署的静态 data/limits.json，不再在这里请求 Worker）。
  // 留空字符串时上传页仍可正常填写，但 /check 与提交会被拦下并明确提示未配置。
  //
  // 这里填的是**本站自己的 `/api`**（Cloudflare Pages Function，见 functions/api/[[path]].js）：
  // 同一域名下浏览器不再发 CORS 预检 OPTIONS，每次带登录令牌或 JSON 的请求（点赞、评论、
  // 身份核实、投稿）少烧一次网关/Worker 请求额度。Function 再用服务绑定转发到投稿 Worker
  // （业务逻辑与凭据仍在 Worker 上），并保留真实客户端 IP。
  // 别填 Worker 自己的 `*.workers.dev`：那个后缀在国内被 DNS 投毒 + TLS SNI 双重阻断
  // （实测四路解析器给出的都是 Facebook / Twitter / Dropbox 的 IP，手工喂真实 CF 边缘 IP
  // 后握手仍被 RST），浏览器侧的表现是查重与身份核实全部失败。
  API_BASE: "https://cool-module.pages.dev/api",

  // --- 待填 ②：公开索引（MMRL JSON）地址 -------------------------------------
  // 「已收录模块」页直接 fetch 这个 URL。填 GitHub raw / jsDelivr / 自有 CDN 都行。
  //   例：'https://raw.githubusercontent.com/你的仓库/main/index.json'
  //   例：'https://cdn.jsdelivr.net/gh/你的用户名/你的仓库@main/index.json'
  // 注意：浏览器直连 raw.githubusercontent.com 在大陆不稳定，别把它当订阅地址。
  // 留空时浏览页显示「索引地址待配置」，不影响上传功能。
  //
  // 这里填的是**本站（Cloudflare Pages 静态托管）的静态快照**：GitHub Actions
  // （.github/workflows/sync-all.yml 的 data 段）定时从 modules-repo 的 pub 投影同步
  // “合并好的索引”（含点赞 / 评论 / Star / 社区共建字段），写成 public/data/index.json 并随站点部署。
  // 静态资源请求免费且不限量，网页每次打开、每台管理器每次轮询订阅地址都不消耗 Worker 请求额度。
  // 注意为什么不用 jsDelivr：实测它对 `@分支` 形式的地址回 `Cache-Control: public, max-age=604800`
  // （七天），源站清完缓存之后浏览器 / 管理器里那份旧的还能留七天 —— 而「这个模块被下架了」
  // 恰恰是最不能拿旧数据回答的问题。静态快照由我们自己的 GitHub Action 更新，头交回我们手里
  // （/data/index.json 在 _headers 里配 `max-age=60` + ETag）。
  // 后端镜像端点仍然存在，可当作兜底订阅地址：'https://sukisu-module-api.pages.dev/index.json'。
  // 公示地址不用单独填：按同目录换文件名推导出 /data/dispositions.json，证据在 /data/evidence/。
  INDEX_URL: "https://cool-module.pages.dev/data/index.json",

  // --- 处置公示（下架 / 拉黑）地址 -------------------------------------------
  // 这里是**留空**用的：留空就从 INDEX_URL 换文件名的到 —— 在索引仓库里
  // json/modules.json 与 json/dispositions.json 是同一目录下的两个文件，
  // 抄一整条 URL 只会多出一个会漂移的定义处。
  // 只有把公示放去了别处（另一个 CDN、另一个仓库）才需要显式填。
  //   例：'https://cdn.jsdelivr.net/gh/你的用户名/你的仓库@main/json/dispositions.json'
  DISPOSITIONS_URL: "",

  // --- 模块下载镜像（GitHub 加速代理）----------------------------------------
// 模块商店的「下载 ZIP」与管理器下载指向 github.com 的 release 资产。国内直连这条链路时好时坏，
// 大文件常在中间断流。右上角「国内镜像」开关打开时，下载地址改走下面的镜像前缀
// —— 约定就是「前缀 + 原始地址」，只对 GitHub 的下载域名生效。
// 2026-12 在本机用真实 Release 附件实测（与管理器 App 内置列表同批）：
//   v4.gh-proxy.org       最快（约 1.4 MB/s），但波动大、偶发卡住
//   ghproxy.monkeyray.net 稳定较快（约 760 KB/s）
//   v6.gh-proxy.org       较稳定（约 590 KB/s；DNS 有 AAAA，无 IPv6 的浏览器回落 IPv4）
//   gh.chjina.com         较快（约 620 KB/s）
//   cdn.gh-proxy.org      手机端实测快；本机 64 KB 分段约 1.6s、首包约 0.9s（早先曾偏慢）
//   gh-proxy.org          原主站，偏慢，留作兜底
// 页面加载后会在浏览器里并发探测各前缀（对一个小 raw 文件发 GET，4 秒超时；实测 v4 的
// TLS 握手偶发 2.7～2.9 秒，超时设太短会把能用的线路误判掉），自动选当下最快的一条，
// 结果缓存 1 小时（过期后后台重测）；全部失败时按顺序退回第一条。
// 留空数组 = 模块商店不出现这个开关（下载一律直连）。旧部署只配了单个字符串
// GH_PROXY_PREFIX 的，仍会被当作只有一条的列表继续生效。
GH_PROXY_PREFIXES: [
  "https://v4.gh-proxy.org/",
  "https://ghproxy.monkeyray.net/",
  "https://v6.gh-proxy.org/",
  "https://gh.chjina.com/",
  "https://cdn.gh-proxy.org/",
  "https://gh-proxy.org/",
],

// --- 仓库导入：后台票据状态文件（GitHub raw 模板，{ticket} 占位）----------------
// 由 GitHub Actions（repo-import.yml）在 import-<ticket> 分支上写出 status.json，
// 浏览器轮询这个静态 raw 地址读取 prepare/choose/ready/error/done/failed 状态，
// 不经过 Worker / Pages Functions，省额度。fetchRepoImportStatus 会自动套用上面的
// GH_PROXY_PREFIXES 镜像前缀（镜像失败再直连 raw）；由于 raw 前置 Fastly 忽略 query string
// 且 max-age=300，轮询 URL 会对 import-<ticket>/status.json 路径做 percent-encoding 变体
// （buildRepoImportStatusUrl，每次尝试换新掩码）绕开缓存，?t= 仅保留给兼容 query 的镜像层；
// 超时收口前再用一次 GitHub Contents API 兜底。
// 注意：这是**公开仓库** modules-repo 里的公开分支，status.json 不得放会话令牌等敏感信息。
REPO_IMPORT_STATUS_RAW:
  "https://raw.githubusercontent.com/SukiSU-Community/modules-repo/import-{ticket}/status.json",

// --- 申诉与治理入口（索引仓库的 issue 列表）--------------------------------
  // 「举报与处置」页的公示那一半（#/moderation?tab=ledger）末尾那段「不服去哪儿说话」用的就是这个地址。
  // 为什么单独填、不从公示里某条 by 指针反推：一条处置的证据可以指向**别的**仓库的
  // issue（处置记录本来就允许引用别的讨论），拿它当「本仓库申诉入口」是猜的；
  // 而公示为空时更是根本无从反推。申诉入口是一个决定，不是一个派生值。
  // 留空时那一段会明说「地址还没配置」，并把每条自己的「证据」链接指回可查的地方。
  //   例：'https://github.com/你的用户名/你的仓库/issues'
  ISSUES_URL: "https://github.com/SukiSU-Community/modules-repo/issues",

  // --- ③：Cloudflare Turnstile ------------------------------------------------
  //   TURNSTILE_SITEKEY 留空 → 界面显示一行「反机器人校验待接入」的说明，
  //   不加载任何部件、不做任何前端假验证码。
  //   填入 sitekey 后，脚本**按需**加载：第一次选包、或打开「上传前确认」时才去拉
  //   challenges.cloudflare.com 的 api.js，不占首屏带宽（只是来看一眼索引的人不该替
  //   真要上传的人付这条请求）。token 以 TURNSTILE_FIELD 为名一起 POST 到 /submit。
  // 下面这把是本站自己的 widget（managed 模式，允许域名 cool-module.pages.dev / localhost / 127.0.0.1）。
  // **sitekey 本来就是公开的**（它跟着页面发给浏览器），配不上的是那一侧的 secret key —— 它在 Worker
  // 的 `TURNSTILE_SECRET` 里，永远不进这个文件。要自建部署的人换一把自己的：
  // `npx wrangler turnstile widget create <名字> --domain <你的域名> --mode managed`。
  TURNSTILE_SITEKEY: "0x4AAAAAAFZQ6nFEKaxsDL2K",
  TURNSTILE_FIELD: "turnstile",
  // 若后端约定的字段名不同（例如 cf-turnstile-response），只改上面一行。

  // --- 待填 ④：酷安身份核实 ---------------------------------------------------
  // 上传者必须给酷安 UID（https://www.coolapk.com/u/<UID> 末尾那串数字）。
  // 昵称与 UID 分两个字段发出：
  //   uploader    = 昵称（索引里公开展示）
  //   <UID_FIELD> = 酷安 UID 数字
  COOLAPK_UID_FIELD: "coolapkUid",
  // 若后端约定的字段名不同（例如 uid / coolapk_uid），只改上面一行。
  //
  // 真实性核实必须由后端做：api.coolapk.com 不给浏览器开放跨域，而且 X-App-Token
  // 要 native 签名算法，前端拿不到。前端只是调你 Worker 上的这个路径。
  //   期望契约（照 /check 的风格：任何情况都回 HTTP 200，只读 status）：
  //     GET ${API_BASE}/user?uid=99999999
  //     → {"status":"verified","uid":"99999999","nickname":"…","avatar":"…"}
  //       只有真的反查过酷安、确认昵称与 UID 对应，才允许回这个值
  //     → {"status":"self_reported","uid":"…"}
  //       后端只是原样回显，这次没核实（核实开关被运维关掉，或 UID 形状不对）
  //       —— 别把它写成核实过：界面必须说「未经核实」
  //     → {"status":"not_found"}      查无此人（前端会拦住，不让提交）
  //     → {"status":"unavailable"}    想核实但没核实成（酷安不可达/超时）
  // 界面会把 self_reported 与 unavailable 分开写：前者是「这条能力还没接」，
  // 后者是「这次没查到，等等可能就好」。混在一起就是在骗人。
  // 留空字符串 = 不核实：界面显示「未经核实」，上传口令也就不会生成 —— 口令是清单里硬拦的一条，
  // 「上传前确认」因此一直按死。这条端点没接上时上传通道是关着的，不是「照常可提交」。
  COOLAPK_USER_PATH: "/user",

  // --- 文件大小上限：这里**不放数字**（一个都不放）--------------------------------
  // 上限的唯一来源是随站点部署的静态文件 `public/data/limits.json`：页面进入
  // 上传页 / 说明页 / 举报页时读一次同源静态资源（不请求 Worker、不消耗额度）：
  //   maxBytes       = 单枚上限
  //   maxTotalBytes  = 一整套的总字节上限
  //   maxModules     = 一次上传最多几枚
  // 要改上限：改 data/limits.json 并重新部署，同时同步改 Worker 里对应的常量与规则
  // （见 api.js 的 fetchServiceLimits 与说明页「这个站自己的状态」）。
  //
  // 为什么不在页面脚本里写死：这个站历史上漂过一次「前端写 8MB、后端实际 2MB」，
  // 用户按页面上的数字传到一半被 400 拒，而界面还写着允许 8MB。
  // 静态文件读不到时页面明说「未获取到上限」，不拿一个猜出来的数顶上去。

  // --- 管理器下载（顶栏「管理器下载」）----------------------------------------
  // 顶栏的「管理器下载」指向本仓库最新 Release 里的管理器 APK：
  // 运行时先用 GitHub API 查最新 release，取其中第一个 .apk 资产的下载地址；
  // 查不到（限流、断网、还没发过 release）就退回 MANAGER_RELEASE_PAGE 这一页，
  // 由用户自己点下载，不假装已经拿到文件。
  // MANAGER_REPO 是 owner/repo 形式，改了它 API 地址跟着变。
  MANAGER_REPO: "yufeng-liang/TsukiSU",
  MANAGER_RELEASE_PAGE: "https://github.com/yufeng-liang/TsukiSU/releases/latest",

  // --- 站点名称（只影响标题、导航与页脚铭牌）--------------------------------
  // 中文名在上、英文名在下。中文是主名（更亮更大），英文只作副行。
  // 取名「酷模」的寓意：这个索引主要收的就是从酷安来的模块。
  SITE_NAME: "酷模",
  SITE_NAME_EN: "COOL MODULE",
  SITE_SUBTITLE: "由社区共建的 KernelSU / Magisk 模块索引",
};

// 派生值，不要改这里以下的东西。
export const IS_API_CONFIGURED = CONFIG.API_BASE.trim() !== "";
export const IS_INDEX_CONFIGURED = CONFIG.INDEX_URL.trim() !== "";
export const IS_TURNSTILE_CONFIGURED = CONFIG.TURNSTILE_SITEKEY.trim() !== "";
export const IS_UID_VERIFY_ON =
  IS_API_CONFIGURED && CONFIG.COOLAPK_USER_PATH.trim() !== "";

export function url(path) {
  return `${CONFIG.API_BASE.replace(/\/+$/, "")}${path}`;
}
