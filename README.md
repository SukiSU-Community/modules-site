# 酷模（COOL MODULE）

给中文 KernelSU / Magisk 玩机社区用的**投稿站**：在浏览器里把 zip 投进「人人共建的模块索引」，
同时作为这个索引的对外门面。静态前端托管在 Cloudflare Pages，只在站点自己域名下挂一个很薄的
`/api/*` 同源转发 Function（剥掉 `/api` 前缀后经服务绑定交给投稿 Worker），业务逻辑与数据都在 Worker 上。

名字取「酷模」，寓意是这里收的主要就是从**酷安**来的模块。中文名在上、英文名在下：
`config.js` 的 `SITE_NAME` / `SITE_NAME_EN` 两行就是它的唯一定义处。

界面全中文，窄屏可用（手机与电脑同一个地址同一个界面）。

---

## 1. 你只需要改一个文件

**`public/scripts/config.js`** —— 改完直接静态托管 `public/` 即可生效（源码本身可直接托管）；`node tools/build.mjs` 会复制到 `dist/` 并用 esbuild 压缩 JS/CSS，CI 发布使用的是这份构建产物。

| 待填 | 位置 | 说明 |
|---|---|---|
| **后端地址** | `config.js` `API_BASE` | 后端根地址，结尾不带斜杠。当前填 `https://cool-module.pages.dev/api`：本站自己的同源入口，由 `functions/api/[[path]].js` 剥掉 `/api` 前缀后经服务绑定转发给投稿 Worker（配置在根目录 `wrangler.toml`；`public/_routes.json` 只让 `/api/*` 进 Function，其余静态资源仍然免费不限量）。同源后浏览器不再为带 `Authorization` / JSON 的请求先发 `OPTIONS` 预检，每次点赞、评论、身份核实、投稿都少花一次 Functions/Worker 请求额度。前端会请求 `${API_BASE}/check`、`${API_BASE}/user`、`${API_BASE}/submit`，大小上限改读随站点部署的静态 `data/limits.json`（不再请求 `${API_BASE}/` 拿上限，省一次 Worker 请求）；`/index.json`、`/dispositions.json` 的 Worker 镜像仍保留作兜底，网页默认已改读 Pages 上的静态快照（见下文「索引 / 公示 / 证据 / pub 投影静态同步」）。**别填 Worker 自己的 `*.workers.dev`**：那个后缀在国内被 DNS 投毒 + TLS SNI 阻断，浏览器侧会表现为查重与身份核实全部失败（见 `contrib/worker/gateway/README.md`）。**留空时投稿功能会被拦下并明确提示，不会静默失败。** |
| 公开索引地址 | `config.js` `INDEX_URL` | 「已收录模块」页直接 fetch 这个 MMRL JSON，同时也是**给管理器用的订阅地址**。现在指向本站 Pages 上的静态快照 `https://cool-module.pages.dev/data/index.json`（GitHub Actions 定时把 Worker 合并好的索引写成静态文件，静态请求免费且不限量、不消耗 Worker 额度；`_headers` 给它配了 `max-age=60` + ETag + 跨域头，避开 jsDelivr `@分支` 的七天缓存）。Worker 镜像端点 `https://sukisu-module-api.pages.dev/index.json` 仍保留作兜底。不填则浏览页显示「索引地址待配置」，投稿功能不受影响。 |
| 处置公示地址 | `config.js` `DISPOSITIONS_URL` | **留空就按 `INDEX_URL` 同目录换文件名推导**（推导出 `/data/dispositions.json`，证据在 `/data/evidence/`，由同一个 Action 一起同步成静态文件）。只有把公示放去了别处才显式填。「举报与处置」页的公示那一半（`#/moderation?tab=ledger`）读它。 |
| **反机器人校验** | `config.js` `TURNSTILE_SITEKEY` / `TURNSTILE_FIELD` | 留空 = 界面显示「待接入」说明，提交时只随表带一个空的 token 字段。填入 sitekey 后自动加载 Turnstile 脚本并渲染部件，token 用 `TURNSTILE_FIELD` 的字段名发出（后端字段名不同就只改这一行）。 |
| **酷安 UID 字段名** | `config.js` `COOLAPK_UID_FIELD` | 投稿人身份发两个字段：`uploader` = 昵称（索引里公开显示），`coolapkUid` = 酷安 UID 数字。后端约定的名字不同就改这一行。 |
| **酷安核实端点** | `config.js` `COOLAPK_USER_PATH` | 见下面第 2 节。路径留空 = 不核实，界面显示「未经核实」，**投稿口令也就生成不了** —— 口令是清单里硬拦的一条，于是「上传前确认」按钮一直按死：这条端点没接上之前投稿通道是不开放的（口令是这套流程的硬要求，不是可关的旁路）。核实这条**没有前端开关**：能在浏览器里改到的开关就能被绕过，判定在 Worker。前端一共认六种状态：`off`（核实端点未配置，前端不发请求）/ `invalid`（UID 形状不对，本地拦截，不发请求）/ `self_reported`（后端非 2xx、只回显，本次没有核实能力）/ `unavailable`（想核实但酷安不可达/超时/回包读不懂；这一条本身只提示，可口令同样不会生成，按钮也就不会亮）/ `not_found`（查无此人，拦住提交）/ `verified`（真反查到昵称，口令到这一步才生成）。各状态界面文案不同，不许混。 |
| **大小上限** | `public/data/limits.json`（静态文件） | **前端脚本里不写死任何上限数字。** 单枚 `maxBytes`、整套 `maxTotalBytes`、一次最多 `maxModules`（以及举报判定门槛 `reportLimits`、评论限制 `commentLimits`）统一放在随站点部署的静态文件 `data/limits.json`，进入上传页 / 说明页 / 举报页时读一次同源静态资源（`api.js` 的 `fetchServiceLimits()`），不请求 Worker、不消耗额度。要改上限：改 `public/data/limits.json` 重新部署，同时同步改 Worker（`contrib/worker/src/index.ts`）里对应的常量与规则，页面刷新即可看到新值。以前前端抄一份兜底值抄出过 8MB、后端实际 2MB：用户按页面写的数字传到一半被 400 拒；所以页面只认这一份文件，读不到就如实说未获取，不猜数字。 |
| 站名 | `config.js` `SITE_NAME` / `SITE_SUBTITLE` | 只影响标题、导航铭牌与 `<title>`。 |

> 这张表以前还带 `config.js:22` 这样的行号，已经去掉：每改一次 config.js 就要重数一遍，
> 而数错的行号比没有行号更坏 —— 它会指着另一项的注释让你以为那一项没配。按字段名 grep 就行。

说明页（`#/about`）最后有一块「这个站自己的状态」，会把上面几项的实际接线情况显示出来 —— 你自己或别人打开就能看出哪里还没配。

## 2. 需要你在 Worker 侧配合的事（重要）

**浏览器主线走同源 `/api`，不跨域。** 页面上的业务请求统一打到本站同源前缀 `${API_BASE}`（即 `/api/*`），由 Pages Function `functions/api/[[path]].js` 剥掉 `/api` 前缀后，经 `wrangler.toml` 里的服务绑定 `API`（Worker `sukisu-module-submit`）转交；同源请求浏览器不会发 `OPTIONS` 预检，也不带跨域头。
`/submit` 在 `submitContribution()`（`api.js`）里**不设置任何自定义请求头**；`multipart/form-data` 本身在 CORS 简单请求列表里，即便将来改回跨域网关，这个上传请求也不会触发预检。

Worker 侧保留了一套 CORS 响应头（`contrib/worker/src/index.ts`）：所有响应统一带
`Access-Control-Allow-Origin: *`（含 400 与 404，否则错误也会被 CORS 掩盖成看不懂的浏览器报错），
`OPTIONS` 预检回 204 并带 `Allow-Methods` / `Allow-Headers`。这套头**只服务公网镜像与兜底订阅等跨域直连方**，
不是浏览器主线；`GET /` 除状态外还自报 `maxBytes` / `maxTotalBytes` / `maxModules` 等上限
（保留给外部调试与其他客户端使用；网页端已不再向它请求上限，改读本站静态 `data/limits.json`，
 这样每次打开上传页不再消耗一次 Worker 请求额度）。

我**没有**在前端做任何绕过（没改 `no-cors`、没上 JSONP、没加代理）。联调时若还看到 CORS 报错，
先确认请求是不是被指回了跨域网关；那是部署配置的问题。

**错误原因会被原样显示。** 文档写「失败返回 400 加中文原因」，我按两种形态都做了兼容
（`api.js` 的 `readReason` / `stripHtml`）：

- JSON：依次读 `error` → `message` → `reason` → `detail` 字段
- 纯文本：直接当原因显示（超过 300 字截断）；如果返回的是 HTML 错误页（Cloudflare 那种），
  则退化成 `服务端拒绝了这次投稿（HTTP 400）。`

**`/check` 只读 `status`，不看状态码**，四种值 `new / version_update / recorded / unknown` 的文案
都在 `api.js` 的 `CHECK_STATUS` 里。非 2xx 或 JSON 解析失败会走「查不了重」分支，
照样允许投稿，不阻塞。

### 新增端点：`GET /user?uid=<酷安UID>`（核实投稿人身份）

**这件事前端做不了，只能你加。** 我核实过：`api.coolapk.com` 不给浏览器开放跨域，
而且它的鉴权要 `X-App-Token` —— 那个 token 由 `AuthUtils` 的 **native 库**用设备指纹 +
时间戳 + MD5 生成（见 `daimiaopeng/coolapk-desktop` 的 `docs/COOLAPK_API_DOCUMENTATION.md`
第 1.2 / 1.3 节），把签名逻辑写进一个纯静态站等于把它公开，而且照样会被 CORS 拦死。
所以浏览器直连酷安只会「静默失败」，正是你文档里点名不要的那种绕法。

请在 Worker 上加一个转发端点，契约照 `/check` 的风格 —— **任何情况都回 HTTP 200，前端只读 `status`**：

```
GET ${API_BASE}/user?uid=99999999
  → {"status":"verified","uid":"99999999","nickname":"某某","avatar":"https://avatar.coolapk.com/..."}
  → {"status":"self_reported","uid":"99999999"}   只回显、没有核实能力 —— 现在就该回这个
  → {"status":"not_found"}      查无此人 —— 前端会拦住，不让提交
  → {"status":"unavailable"}    酷安不可达/超时 —— 这一条只提示，但口令同样不会生成，按钮也就不亮
```

**这个端点已在 Worker 侧实现并上线**（2026-10-11，`contrib/worker/src/coolapk.ts`，线上实测
`verified` / `not_found` / `self_reported` 三态各归其位；实现说明见 worker README 的「GET /user」一节）。
前端对非 2xx 的处理是把它归为 `self_reported` 而不是 `unavailable`（兜底路径，正常应答不会走到）：
「这条能力压根没接」和「这次没查到」是两件事，界面文案不同 —— 前者显示「署名未经核实」，
后者才说「暂时无法核实」。`verified` 这个词只有真的反查到昵称与 UID 对应才允许返回；
将来违规公示要用真实昵称时，这个端点是唯一能证明「昵称属于这个 UID」的来源，
不要为了流程顺畅而提前升格它。

服务端要查的接口（同一份文档第 5.1 / 5.2 节）：

- `GET https://api.coolapk.com/v6/user/space?uid=<UID>`（主页头部信息，含昵称）
- 或 `GET https://api.coolapk.com/v6/user/profile?uid=<UID>`（基本公开资料）
- 必带请求头：`X-App-Id: com.coolapk.market`、`X-App-Version`、`X-App-Code`、
  `X-Api-Version: 16`、`X-App-Device`、以及那个 `X-App-Token`；只读公共接口不用登录 Cookie
- 响应形如 `{"data":..., "message":"", "status":0}`，`status:0` 才是成功；
  用户不存在时酷安一般回 `status` 非 0 或 `data` 为空 —— 这两种都映射成你的 `not_found`
- **建议加缓存**（KV 里存 UID → 昵称，TTL 按天）：一是酷安对无登录态的高频请求会限流，
  二是同一个人反复投稿没必要每次打过去。这个端点同样需要 `Access-Control-Allow-Origin`。

前端行为（`api.js` 的 `lookupCoolapkUser` + `app.js` 的 `runUidCheck`）：UID 输入停止 500ms 后自动查，
核实通过才让「投稿人酷安昵称」这一栏出现，值是反查回来的昵称且锁死（改署名只能改 UID），旁边显示头像与 UID；
`not_found` 会挡住提交按钮；UID 一改动，上一个 UID 的昵称当场清空，不留到核实回来之后。
端点没接或不可达时，核实**这一条**只标「未经核实」，不在这条上拦人；但投稿口令只在 `verified` 时才生成，
而口令是清单里硬拦的一条 —— 所以核实没接上时投稿通道整体是关着的。清单在这种情况下写的是
「后端没配置酷安身份核实，口令生成不了」，说的是站点欠的那一步，不是访客可疑。
前端在 UID 上拦人的只有「查无此人」与「UID 形状不对」两种。
这个选择没有开关：能在浏览器里改到的闸拦不住任何真想提交的人，而「这个账号是不是本人、签名里有没有口令」
本来就一律由 Worker 判。

### 本站前端调用的端点一览

下表按前端 `api.js` 的实际调用列出；路径相对 `${API_BASE}`，鉴权列「会话令牌」指
`Authorization: Bearer <token>`（由 `/session/issue` 签发）。Worker 另留 `GET /index.json`、
`GET /dispositions.json` 镜像端点作兜底订阅。

| 方法 | 路径 | 用途 | 鉴权 |
|---|---|---|---|
| GET | `/check?id=&versionCode=&uid=` | 单枚查重，只读 `status`；Task G 起优先用本站静态索引 + ownership 快照本地推导，快照缺失才回落此端点 | 无 |
| POST | `/check` | 批量查重（模块数组）；本地快照可推导时不发请求，需归属而快照缺失时回落此端点 | 无 |
| POST | `/submit` | 投稿（multipart/form-data；Turnstile token + 投稿口令） | 无 |
| POST | `/repo-import/prepare` | 仓库导入：校验公开仓库与身份会话，创建 32 位票据并派发 Actions 解析 Release 资产 | 已核实身份的 90 天会话令牌（请求体 `session`） |
| POST | `/repo-import/choose` | 多候选时提交用户选中的 release/asset，继续后台解析 | 同上 |
| POST | `/repo-import/submit` | 提交 ready 票据与模块声明，触发 Actions 归档并创建审核 PR | 同上 |
| GET | `/user?uid=` | 酷安身份核实（仅旧的「每次修改签名」方式显式触发；无会话默认不再自动调用，改为引导核实身份 90 天） | 无 |
| GET | `/` | 服务信息：大小/数量上限、举报限流配置、端点清单自报 | 无 |
| POST | `/session/issue` | 签发身份会话（带承诺 pledge） | 无 |
| POST | `/session/check` | 校验会话令牌（前端缓存 30 分钟，存 localStorage 多标签共享） | 会话令牌 |
| POST | `/session/revoke` | 吊销会话（退出登录） | 会话令牌 |
| GET | `/mine` | 当前账号已收录模块清单；Task G 起传 `uid` 时优先用 `data/pub/mine.json` + 静态索引本地拼装，失败回落此端点 | 会话令牌 |
| GET | `/comments?module_id=` | 评论列表；首屏优先读 `data/pub/comments/<id>.json`（完整未截断时），`truncated`/带 `next_cursor`/翻页回落此端点 | 无（可带令牌） |
| POST | `/comments` | 发布评论 | 会话令牌 |
| GET | `/likes?module_id=` | 点赞态与计数 | 无（可带令牌） |
| POST | `/likes` | 点赞 | 会话令牌 |
| DELETE | `/likes` | 取消点赞 | 会话令牌 |
| GET | `/my-likes` | 当前账号赞过的全部模块 ID（前端缓存 30 分钟，写操作本地 patch） | 会话令牌 |
| GET | `/reports` | 待审举报队列；优先读 `data/pub/reports.json`，校验不过回落此端点 | 会话令牌 |
| POST | `/report` | 提交举报 | 会话令牌 |
| GET | `/edits?module_id=&viewer=1` | 资料修改记录、我的票、可否投票/评议资格、`vote_rule`；匿名读公共静态 `data/pub/edits/<id>.json`，登录时带令牌并加 `viewer=1` 取本人视角（401 不被公共静态掩盖） | 会话令牌（`viewer=1` 必需） |
| POST | `/edits` | 提交资料修改（带 `from` 旧值做乐观并发校验） | 会话令牌 |
| POST | `/edits/vote` | 对一条待评议修改投票（认可 / 反对 / 撤销） | 会话令牌 |
| POST | `/edits/decide` | 采纳 / 拒绝 / 撤销（模块归属人） | 会话令牌 |

> **Task G 静态优先原则**：读路径先读 GitHub Actions 同步到 `public/data/pub/` 的公共投影
> （同源静态资源，不消耗 Worker / Pages Functions 请求额度），任何缺失、损坏、过期不完整
> （评论 `truncated`、ownership 分片拉取失败等）都静默回落上表的 Worker 原端点；写操作
> （投稿、评论、点赞、投票、会话、举报、仓库导入提交）与权威闸门（归属 git 对账、会话、
> 限流、Turnstile）仍实时走 Worker，不做静态化。

### 从 GitHub 仓库导入（`/repo-import/*`，Task C）

上传页「或从 GitHub 仓库获取」块：用户填公开 GitHub 仓库地址，由 GitHub Actions 从该仓库
Release 下载模块 ZIP、读取 `module.prop`，浏览器只持有票据与状态 JSON，**ZIP 字节不经过本站
Worker，也不经过浏览器**。

1. **获取**：输入完整 `https://github.com/owner/repo` 或 `owner/repo` 简写，`POST /repo-import/prepare`
   （8 秒超时）。服务端校验仓库，并要求**已核实身份的 90 天会话令牌**（请求体 `session`，由
   `/session/issue` 签发；令牌 UID 必须与酷安 UID 一致；旧的签名口令方式不支持仓库导入），
   随后创建 `import-<32 位票据>` 分支并派发 Actions。
2. **轮询状态**：浏览器直接读 GitHub raw 上的 `status.json`
   （`CONFIG.REPO_IMPORT_STATUS_RAW`，自动套用现有镜像前缀、`cache: 'no-store'`；镜像失败再直连 raw；
   全部候选 404 视为状态文件尚未写出、返回 `null`）。节奏为前 20 秒每 1.5 秒一次、之后每 3 秒一次，
   解析段最长 120 秒、归档段最长 180 秒；这部分请求不经过 Worker / Pages Functions，不消耗 Cloudflare 额度。
   - **绕开 Fastly 300 秒缓存（路径编码变体）**：raw 前置 Fastly 的缓存键**忽略 query string**
     （`?t=<时间戳>` 实测无效，随机参数仍 `X-Cache: HIT`），且 `Cache-Control: max-age=300`，
     明文路径在 300 秒内会一直命中旧对象——归档已合并却读到旧 `status.json`，最终超时误报。
     `buildRepoImportStatusUrl()` 把 `import-<ticket>` 目录段与 `status.json` 文件名里的
     `[A-Za-z0-9.]` 字符按 49 个 bit 槽做 percent-encoding 掩码（如 `%69mport-...`、
     `status%2Ejson`、`im%70ort-...`）：GitHub 解码后内容不变，但 Fastly 视为不同 cache key，
     每个候选/每次尝试都由 `createRepoImportStatusSeedSource()`（毫秒时间桶 + 单调计数）分配
     300 秒窗口内不重复的种子，首次请求 `X-Cache: MISS`。`?t=` 仍保留，用于兼容会看 query 的镜像层。
   - **超时前仅一次 GitHub API 兜底**：到达超时阈值、准备返回前，`pollRepoImport` 只调用一次
     Contents API `GET /repos/SukiSU-Community/modules-repo/contents/status.json?ref=import-<ticket>`
     （`Accept: application/vnd.github.raw+json`）做最终确认；未认证 60 次/小时，所以**不进轮询循环、
     不发 `If-None-Match`**（未认证 304 也扣额度），403 限流 / 404 / 网络失败 / 脏 JSON 一律静默忽略，
     退回「返回最后状态或 `null`」的原行为。
   - **超时文案不预设成败**：超时只表示「本页暂未取到最终回执」，不暗示已合并或已失败；提交若已受理，
     后台归档/同步可能仍在进行，可在「上传记录」（`#/records`）或稍后重试查看。
3. **选择候选**：状态为 `choose` 时列出 Release 候选资产（tag、是否预发布、资产名、大小），
   点击后 `POST /repo-import/choose` 并继续轮询；`ready` 后把模块信息填入现有表单、自动填入
   规范化后的源码仓库地址，并走与本地 ZIP 相同的 `/check` 查重与门禁，队列墙出现带「仓库」
   角标的远程卡片。
4. **首版互斥规则**：**仓库导入卡片必须单独提交，不能与本地 ZIP 混批**。已有本地包时点击
   「从仓库获取」会被提示先清空；队列中存在仓库卡片（或后台解析进行中）时，本地选包、拖拽入队、
   「继续加包」都会被拦截并在仓库导入状态行说明原因。
5. **提交与归档**：确认后 `POST /repo-import/submit`（20 秒超时，JSON 含票据、会话、
   `pledge: "pledge-v3"`、Turnstile 与模块字段），随后轮询 `archiving / done / failed`
   （最长 180 秒）。Actions 校验 sha256 与大小、归档到 modules-repo 并创建仅含模块信息的审核 PR。
   `done` 复用现有成功结果层展示 PR 链接与回执；`failed / error` 复用失败结果层。
   失败层不再对一次性票据盲目重发 submit，而是由 `api.js:decideRepoImportRetry(err, { lastState })`
   按错误码 / HTTP 状态 / 最后已知 `status.json` 状态决定主动作：
   - **重新获取仓库并导入（reprepare）**：`status.json` 终态 `failed/error`（含
     `asset_changed` / `bad_payload` / 归档失败码）、`ticket_submitted`（无在途证据）、
     `ticket_not_found` / `plan_expired` / `ticket_status_invalid` / `ticket_mismatch` / `bad_asset`
     等一次性票据失效场景；点击后移除旧卡、用同一仓库地址重新 `prepare`，不重发旧票据 submit。
   - **继续查询进度（poll）**：submit 超时（`repo_import_submit_timeout`，服务端可能已落
     `submitted/archiving`）、断网且无 HTTP 响应、已受理后的轮询超时（`repo_import_pending`）、
     以及 `ticket_submitted` 但最后状态为 `archiving/done`；该动作只轮询 `status.json`，
     绝不重新提交。
   - **重试提交（resubmit）**：显式瞬时错误且票据仍可提交——HTTP 429 限流、`submit_in_progress`
     提交锁（正常持有到归档完成，异常最长 300 秒自动过期）、`ticket_unreadable`、
     `ticket_not_ready`、其他 5xx，以及 `dispatch_failed`（新版 Worker 派发失败时已回滚 plan、
     票据回退到提交前快照并释放提交锁，可直接重新提交）。其中人机校验 403 的按钮是
     「重新完成校验」；所有 resubmit 分支在站点开启人机校验且令牌已收回时，点击主按钮都会
     关闭失败层并滚动到人机校验组件，完成后需重新打开确认层（底栏「前往确认」或页面上方的
     「上传前确认」）手动再点「确认并从仓库提交」（不会自动重发）。
   - **重新核实身份（reauth）**：`session_required` / `ticket_forbidden` / 401；
     **返回修改（edit）**：4xx 表单 / 归属 / 处置闸拒绝（票据在状态变更前被拒，改完可重提）；
     **关闭（dismiss）**：`repo_import_disabled` / `too_many_tickets` 等不可重试场景。
   主按钮之外，`poll` 动作附「重新获取仓库」次按钮作为长时间无进展时的放弃出口；
   `ticket_submitted` 死票主走「重新获取」，同时附「继续查询进度」次按钮，避免把可能仍在归档的票据误判为死票。
   超时不等于失败：提交可能已被受理，除失败层「继续查询进度」外，也可在右上角头像菜单的
   「上传记录」（`#/records`）查询；网页没有独立的 `/progress` 页面，请勿重复提交。
6. **票据与状态文件边界**：票据约 30 分钟有效；`status.json` 位于公开仓库 modules-repo 的
   公开分支，属于公开数据，不得写入会话令牌等敏感信息。常见错误码：`session_required`
   （未核实/令牌过期/UID 不一致）、`bad_repo_url`（仓库地址不合法）、`too_many_tickets`（同账号票据过多）、
   `repo_import_disabled`（服务端未开启）、`dispatch_failed`（Actions 调度失败）、
   `ticket_mismatch`（提交内容与解析结果不一致）、`ticket_unreadable`（状态文件暂时读不到）、
   `ticket_not_found` / `ticket_forbidden` / `ticket_submitted`（票据不存在、不属于当前 UID、已提交或已完结）、
   `ticket_not_ready` / `ticket_status_invalid`（后台尚未解析完 / 状态文件不完整）、
   `bad_asset`（候选资产不合法）、`submit_in_progress`（同模块正在提交，稍候重试）、
   `asset_changed`（Release 资产在归档时被替换，由 Actions 写入状态文件）、`plan_expired`（票据过期或已处理）。

前端对应函数：`api.js` 的 `normalizeRepoInput` / `repoImportPrepare` / `repoImportChoose` /
`repoImportSubmit` / `fetchRepoImportStatus` / `pollRepoImport` / `buildRepoImportStatusUrl` /
`buildRepoImportStatusApiUrl` / `createRepoImportStatusSeedSource` / `decideRepoImportRetry`
（失败层动作决策纯函数，`tools/selftest.mjs` 与 `tools/repo-import-status.test.mjs` 直接 import 覆盖）；交互状态机在 `app.js` 的
`startRepoImport` / `watchRepoResolve` / `onPickRepoCandidate` / `adoptRemoteReady` /
`uploadRemoteBatch` / `waitRemoteArchive`（归档轮询，首次提交与「继续查询进度」共用）/
`resumeRemotePoll`（只读轮询恢复）/ `restartRepoImportFromFailure`（重新 prepare）/ `showFailure`。

### 资料共建与社区评议（`/edits`）

模块收录后，知道情况的人可以补充或纠错资料，护栏全部在 Worker（`contrib/worker/src/edits.ts`）：

- **可编辑字段**：模块描述、模块作者、作者酷安主页、作者 GitHub 主页、模块名称、酷安帖子链接、源码仓库（GitHub），共 7 格；形状校验与投稿表单同一套规则，`repoUrl` 还必须过 GitHub 证据校验（zip sha256 对得上 Release/checksums.txt）。
- **实名门槛**：必须持有效酷安会话且酷安等级 Lv2 及以上（提交修改与投票同一条门槛）；每次编辑都记下 uid / 昵称 / 时间 / 修改理由。
- **分级放行**：
  - 模块归属人（首个成功上传者）提交的修改立即生效；
  - 其他贡献者只补「空缺 / 索引兜底占位」的格子，立即生效（加信息不改旧信息）；
  - 改动已有内容进入 `pending`，交社区评议。
- **投票裁决**：认可票 ≥3 且净胜 ≥3 自动生效；反对票 ≥3 且净胜 ≥3 自动拒绝；满 4 天按多数票兜底（无人投票则拒绝）。归属人仍可直接采纳 / 拒绝 / 撤销，直通不计入投票。投票门槛（最少票数、净胜差、期限天数）由后端在 `GET /edits` 的 `vote_rule` 下发，前端兜底 `{ min: 3, margin: 3, deadline_days: 4 }`。
- **状态**：`applied`（已生效）/ `pending`（待评议）/ `rejected`（已拒绝）/ `reverted`（已撤销）；记录不物理删除，公开只读。
- **乐观并发**：请求必须带客户端看到的旧值 `from`，与当前生效值不一致回 409，避免覆盖刚发生的变更。
- **限流**：每 uid 每小时 10 次资料修改、最多 10 条待审；投票每 uid 每小时 60 次。
- 前端对应函数：`api.js` 的 `fetchModuleEdits` / `submitModuleEdit` / `voteModuleEdit` / `decideModuleEdit`。

### 评论限流与正文长度

评论的裁决在 Worker（`contrib/worker/src/hotness.ts`）：

- 同一模块、同一人 60 秒内只能发 1 条；
- 每用户每 UTC 日最多 50 条；
- 正文 1–500 字（按 Unicode 码点计）。

前端只做字数计数与发送前提示，真正的裁决仍在服务端；超限回 429，前端按服务端返回的文案显示。

上面这四个数前端只在**静态上限文件还没读到或没写时**当作默认占位（`api.js` 的 `COMMENT_LIMITS`），读取 `data/limits.json` 的 `commentLimits` 后覆盖
`commentLimits`（`minChars / maxChars / moduleIntervalSec / dailyLimit`，由 `hotness.ts` 的 `commentLimits()` 导出）
原地覆盖；字数按 Unicode 码点计（`Array.from(str).length` / `codePointLength`，emoji 算 1 个字），与后端 `[...str].length` 同口径。

### 投稿口令绑的是「模块 ID + 整包 sha256」（`/submit` 多发一个 `sha256` 字段）

口令的形状没变（`8 位十六进制-6 位随机段`，整串 15 字符），变的是前缀怎么算：

```
整包 sha256  = 用户选中的那个文件的**全部字节**的 SHA-256，64 位小写十六进制
             （与 Worker 的 `contentId()`、App 端上报的那份同一个口径）
proofPrefix  = sha256(`${模块id}:${整包sha256}`) 的十六进制前 8 位
proofString  = `${proofPrefix}-${nonce}`
```

**为什么绑包体**（设计文档 §14.1）：这串口令的工作方式是**先公开、后消费** —— 投稿人得先把它填进
一个公开可读的字段（酷安签名），之后才在浏览器里提交，中间那段窗口里任何人读
`/v6/user/space?uid=…` 都能拿到整串。只绑模块 id 时，拿到串的人拿**自己的恶意包 + 同一个模块 id +
受害者的 UID 与昵称**提交，五道闸全过，归档的却是受害者的身份。绑了包体之后，复用这串口令就必须
提交受害者那个一模一样的文件 —— 那已经不是攻击。

**界面上的三个后果**：

- **换模块 ID 或换包都会换一串**。旧文案「提交成功后可以把签名改回去」已删 —— 那句话现在是错的；
  现在写的是「这串只对你此刻要上传的这个包有效；提交没成功要重新填一次」。
- **哈希没算完时不假装口令存在**：整包 sha256 是异步算的，没到货时口令行收起、门禁清单写的是
  「整包 sha256 还没算出来」，而不是「已生成」。前端**不**因为这条加第二道闸 —— 判定在 Worker。
- **派生值不缓存**：`state` 里只有 `nonce` 与 `zipSha` 这两个来源，屏幕上那串每次渲染现算，
  所以结构上不可能出现「换了包、还显示上一串的口令」。

**载荷多发一个 `sha256`**（`api.js` 在 `pledge` / `nonce` 之前 append，`sha256: fields.sha256 ?? ""`）：
前端把自己算的整包摘要交出去，Worker 的 ⑤-c 拿它和服务端实算值对一遍 —— 于是「哈希对不上」是 400、
「口令对不上」是 403，两种可分辨的失败，而不是第三种没人看得懂的拒绝。⑤-f 校验口令用的是 Worker
**自己实算**的那个值，绝不拿客户端这份当判据。哈希还没算出来时发的是空串，⑤-c 对空串跳过（老客户端
走的就是同一条路）。

**失败时什么时候换口令**：只有服务端明确说「这个口令已经用过」或「可能已经提交成功」才重掷随机段、
提示用户重新抄签名；其余失败（400 字段问题、403 平台侧读不出记录）保持同一串 —— 重试同一个口令是
有效的，无故轮换只是给用户加一次活。

这套公式有**四份实现**（本站 `public/scripts/proof.js`、Worker `contrib/worker/src/proof.ts`、
管理器 App 的提交端，以及索引仓库 CI 复核 pending 时逐条重算前缀的 `contrib/repo/scripts/verify-pending-proof.mjs`），
`contrib/worker/scripts/e2e-submit.mjs` **不是**第五份拷贝 —— 它直接 `import` Worker 那份 `src/proof.ts`，
所以真跑用的公式与线上跑的是同一份代码。本轮三处同改；`--require-backend` 的跨仓库自检把前端与 Worker
两份逐值对进黄金值。

**已上线（2026-10-12）**：Worker 已部署，本站已发布到 Pages `cool-module`。端到端真跑把酷安回包的
`data.bio` 逐字节比过（15 字符原样穿回来，两个域名一致），线上 ⑤-f 当场拒掉了签名里没有本次口令的投稿，
`COOLAPK_VERIFY=off` 杀不掉这道闸（先用 `/user` 从 `verified` 变 `self_reported` 证明开关真的生效，再打的）。
第四份实现（索引仓库 CI 侧复核）**还在 PR 里没合** —— 合进去之前「绕开 `/submit` 手写投稿」那条路仍然开着，
这句话不替它宣布完成。包体绑定也关不死全部抢投窗口，
两种残法仍在：把受害者已公开的口令串（他的签名与 pending JSON 都读得到）抄进**自己的**签名、
用自己的 UID 提交同一份包体成立——used-nonce 只认口令前缀与 nonce、不认 UID，先烧成功的人让
本人随后只收到「这个口令已经用过」；以及用**本人的 UID** 提交同一份包体、只换展示文案——
name/author/description 不在口令绑定范围，id 必与 module.prop 一致（包里缺 id 直接拒），
versionCode 只在 module.prop 声明了它时才被绑。

### 「来源」只收酷安站内链接，「源码仓库」只认 GitHub 形状

面板 03 的两格**至少填一项**：都空时报「请至少填写「来源」或「源码仓库」之一」，批量上传时每一枚
都按同一条规则判。两格的分工是「包从哪来」与「源码在哪」。

`normalizeCoolapkUrl()`（`api.js`）用 `URL` 解析而不是字符串正则：必须 `http(s)` 协议、
主机是 `coolapk.com` 或其子域，`coolapk.com.evil.tld`、`https://evil.tld/https://www.coolapk.com`、
`javascript:` 都会被拒。用户只粘 `www.coolapk.com/feed/123` 时会自动补上 `https://`。
**服务端已经按同一条规则复核过了**（`contrib/worker` 的 `coolapkSourceUrl()`，与 `normalizeCoolapkUrl()`
逐条对齐：协议白名单、`URL` 解析后比主机名、拒 `coolapk.com.evil.tld` 与路径藏域名、漏协议补 `https://`）。

`normalizeRepoUrl()`（`api.js`）比它更紧：只认 `https://github.com/<owner>/<repo>` 这一个形状 ——
https 且**不替人补协议**、主机必须正好是 `github.com`、路径正好两段（`/tree/main`、`?tab=readme` 一律拒），
只会顺手吃掉末尾的 `/` 与 `.git`。仓库地址要写进索引、将来由机器人照着它发版，所以半截地址在
来源那边可以宽容，在这边必须让用户自己补全。服务端同样会复核（`contrib/worker` 的 `normalizeRepoUrl()`
与 `REPO_URL_REJECT`），而且**只有模块归属人能设置或修改**这一格（`repo_locked`）：不是归属人就留空，
留空会沿用索引里作者登记的那个地址。

「源码仓库」还能从模块的**更新地址**自动推出来：包内 `module.prop` 的 `updateJson`（管理器模块页里显示的
「更新地址」）如果指向 GitHub 仓库——例如 `https://raw.githubusercontent.com/<owner>/<repo>/main/update.json`、
`https://github.com/<owner>/<repo>/releases/latest/download/update.json`、`https://api.github.com/repos/<owner>/<repo>/...`、
`https://cdn.jsdelivr.net/gh/<owner>/<repo>@main/...`，以及 githack / statically / gitcdn / kkgithub 等镜像，
和把原地址整段嵌进路径或查询参数的加速站（如 `https://ghproxy.net/https://raw.githubusercontent.com/...`、
`https://gh-proxy.com/raw.githubusercontent.com/...`）——`repoUrlFromUpdateJson()` 会按 `normalizeRepoUrl()` 的同一套
规则还原出仓库根地址，在上传解析 ZIP 时填进空着的「源码仓库」格（索引已登记的仓库、用户自己写下的值优先；
换包时上一枚包推出来的旧值会撤掉），并在下方挂一句「已根据模块的更新地址自动填入源码仓库，请核对」。
索引里没有 `repoUrl` 但有 `updateJson` 的模块，按 ID / 「上传更新版」继承时也走同一条推断。
App 端投稿（模块页投稿对话框、模块上传页）用同一套规则在 `GitHubRepoAddress.fromUpdateJson()` 里做了同步。
推断只做 URL 字符串解析，不发任何网络请求，不消耗 Worker 额度；认不出来（非 GitHub 域名、路径看不出仓库）就留空，不猜。

前端校验只是省一次上传，真正拦人的是服务端 —— 直接打接口的人不受前端约束。

### 作者主页：两格选填，画出来一律标「未验证」

面板 02「模块作者」下面还有两格**选填**：`作者酷安主页`（`https://www.coolapk.com/u/<4-12 位数字>`）
与 `作者 GitHub 主页`（`https://github.com/<账号>`）。它们说的是「名字背后是谁」，
与面板 03 那两格（包从哪来、源码在哪）不是一回事，所以跟着 `author` 走、每一枚一份。

- 归一函数是 `normalizeCoolapkUserUrl()` / `normalizeGithubUserUrl()`（`api.js`，契约 §3）：
  coolapk 只认 `/u/<digits>` 这一段路径（帖子链接、`m.` 子域、查询串都拒），GitHub 只认账号那一层
  （仓库地址、`www.` 子域、`settings` 这类保留字、连字符位置不对都拒）。空着合法，**填错才红**，
  红字由 `OPTIONAL_URL_FIELDS` 那张表统一判 —— 与入口闸门、载荷用的是同一批判据。
- 写了更新版时，索引里已登记的值会预填进这两格（`inheritOrigin()`，只填空格、不覆盖已输入的字），
  旁边挂一句「该模块已登记作者主页，留空将沿用」。这与服务端的规则是同一个意思：
  **键缺席 = 沿用，键在且变了 = 只有模块归属人能改**（`author_locked`）。
- 因为「空」表示「这次没说」，载荷里两格为空时 `buildManifest()` **直接不带这个键**；
  代价是网页端没有「清空已有作者主页」的入口（只有归属人从别处改）。
- 列表里那一行同时写「作者：…」与「上传人：…」：作者有主页就给链接，没有就只是名字（不画空壳）；
  作者链接旁永远有一枚「未验证」标记 —— 这一格是上传人代填的声明，本站没有核实它属于谁。
  上传人那侧不存链接，由索引里的 `coolapkUid` 现拼（4–12 位数字才拼得出来）。
- 点开列表项还能看到「作者主页（由上传人填写，未验证）」一行原始读数；一个链接都没有时这一块整个不出现。

前端同样是省一次上传：服务端按契约 §4 复核形状与归属，非法值回 `bad_author_coolapk_url` /
`bad_author_github_url` / `author_locked`。

### 索引里的仓库证据：chip 与「源码证据」

模块填了 `repoUrl` 之后，索引里会多出几项**可缺省**的字段（历史条目一个都没有，读取端一律容错）：
模块级 `repoUrl` / `repoVerified` / `repoCheckedAt` / `repoLicense` / `repoCoversLatest`，
版本级 `repoTag` / `repoDigest`。`repoUrl` 为空时列表**不显示任何仓库标记**，就当作「没提供公开源码」。

有仓库时 chip 只有一种状态（绿勾 / 灰字不会同时出现）：

| 索引里的样子 | 列表上显示 |
|---|---|
| `repoVerified: true` 且最新版本有 `repoTag` | `开源`（有 `repoLicense` 与仅公开源码统一文案） |
| `repoVerified: true` 但最新版本没命中 | 灰「最新版未覆盖」—— 源码在，只是还没对这版出证据 |
| `repoVerified: false` 或缺失 | 灰「源码校验失效」—— 记过仓库，但这次没核对上 |

点开列表项里的「源码证据」能看到这些原始读数：仓库链接、LICENSE（只在 `repoLicense` 有值时显示）、
命中的是 `Release · <repoTag>` 还是仓库根 `checksums.txt`、包体 digest 的前 12 位、
最近一次校验时间与复验状态。一个字段都没有时不编造，只写「作者未提供公开源码」。

### 索引与公示的静态快照（首选）与 Worker 镜像（兜底）

这条不是「前端要什么」，而是**下架到底多久到用户手里**：

- jsDelivr 对 `@分支` 形式的地址回 `Cache-Control: public, max-age=604800` —— 七天。实测复现过：
  源站清完边缘缓存之后，同一个页面里 `fetch(url)` 仍拿到 4 个已下架模块，
  `fetch(url, { cache: 'reload' })` 拿到 0 个。差的就是客户端那一层，而订阅地址一旦被人抄走就改不动了。
- **站点默认地址（`INDEX_URL`）现在指向 `public/data/index.json` 的 Pages 静态快照**：
  GitHub Actions（统一编排工作流 `sync-all.yml` 的 data 段）每 15 分钟、以及索引/公示更新后，从 modules-repo
  `json/pub/manifest.json` 按 sha256 增量同步导出器生成的 `pub/index.json`（含点赞/评论/Star/
  社区共建覆盖等 Worker 合并字段），字节原样落到 `public/data/index.json`，连同公示、证据与
  ownership/mine/reports/comments/edits 等 pub 投影一起提交并部署。
  静态请求不占 Worker 额度，网页每次打开与每台管理器轮询订阅地址都不再经过 Pages 网关 + Worker。
  响应头由 `_headers` 发 `public, max-age=60, must-revalidate` + 跨域头，新鲜度与原来的镜像一致。
- Worker 的镜像端点（`GET /index.json`、`GET /dispositions.json`）继续保留作兜底订阅地址：
  内容原样透传，头为 `public, max-age=60` + 弱 ETag；网页端在静态快照缺失/损坏时也会回落 Worker。
- 失败方向：**上游取不到时绝不发 200 错误体** —— MMRL 客户端会把 200 的 body 当索引进食，
  一个 `{"error":...}` 能把用户列表里的模块全冲掉。同步脚本任何一步失败都保留旧静态文件不覆盖；
  Worker 镜像有旧副本就发旧副本（`x-mirror: stale(...)` + `max-age=5` 明说它是旧的），
  一次都没成功过就 502，客户端会自己留着上一份好的。

`contrib/repo` 那边合并索引后会 purge 一次 jsDelivr，那是给**别人手里那份 jsDelivr 地址**兜底的；
我们自己的订阅地址走 Pages 静态快照，两件事不互相替代。

## 3. 功能对照

| 需求 | 实现位置 |
|---|---|
| 选 zip → 自动解析预填（可改） | `zipread.js` + `moduleprop.js` + `app.js:intake()/applyProp()` |
| 填完 ID 与版本号自动查重、实时显示 | `app.js:runCheckFor()`（防抖 420ms，`scheduleCheck` 调度），结果显示在 02 面板下方 |
| 来源 / 源码仓库二选一 + 署名必填 + 明确说明为什么要填 | 面板 03「来源与源码仓库」：来源限酷安站内链接、源码仓库限 GitHub 公开仓库（两格至少填一项）；署名与酷安 UID 双字段；说明页 D 节解释为什么必须是 UID |
| 酷安 UID 核实（含端点未接入时的降级） | `api.js:lookupCoolapkUser()` + `app.js:runUidCheck()`，六种状态 off / invalid / unavailable / self_reported / verified / not_found，通过后自动填昵称并显示头像。**Task G 起无有效会话时不再自动调用 `/user`**（避免每输入一次 UID 就打一次 Worker 并触发酷安限流）：先读 24h 本地缓存，否则引导「核实身份（90 天）」，只有用户显式点击「仍使用每次修改签名的旧方式」（`uidLegacyMode`，退出登录后重置）才走旧反查 |
| 投稿口令绑「模块 ID + 整包 sha256」 | `proof.js`（与 Worker `src/proof.ts` 同一套算法的第二份）+ `app.js:intake()` 算整包哈希、`renderProof()` 现算显示串；载荷只发 `sha256` / `pledge` / `nonce`，派生串不发 —— 见第 2 节 |
| 承诺分两层：账号级三条 + 本次级两条 | 身份页 `#ck-pledge`（90 天验一次，随 `/session/issue` 的 `pledge` 版本存档）；提交弹窗 `#layer-confirm` 只留一枚 `#ck-confirm` 确认「公开存储 / 机审判据」两条，勾上才解锁「上传」 |
| 成功给 PR 链接 | `app.js:showSuccess()`，含「点进去看审核进度」与后续流程说明 |
| 失败显示中文原因且能重试 | `app.js:showFailure()`：本地 ZIP 批量上传保留表单与已选文件，「重试」直接复用载荷；仓库导入远程卡由 `api.js:decideRepoImportRetry()` 按错误码/票据状态分流为「重新获取仓库并导入 / 继续查询进度（只轮询）/ 重试提交 / 重新核实身份 / 返回修改 / 关闭」，不对一次性票据盲目重发 submit（见上文第 5 点） |
| 已收录模块浏览页（MMRL） | `#view-index` + `api.js:fetchIndex()/normalizeIndex()`，搜索按 ID/名称/作者/描述过滤并高亮 |
| 模块商店筛选与排序 | 搜索框下方 `.filters` 筛选条（`index.html` + `app.js` + `panel.css`）：风险等级多选（OR）、排除能力特征多选（勾选「联网」= 只看不联网的，缺 `autoCheck` 的模块在风险/特征筛选启用时不显示）、只看开源（`repoUrl && repoVerified && repoCoversLatest`）、作者/上传者单选下拉（按当前索引动态去重，模块数多→少再按名称）。排序下拉：默认（索引原序）/ 热度（`likes + stars`，同分先比点赞再按名称）/ 最近更新（最新版 `publishedAt` / `time` 与 `submittedAt` 的最大值，缺时间的排最后）/ 名称 A→Z。筛选与搜索之间是 AND；口径全部在 `api.js:selectModules()/moduleFacets()`（`selftest.mjs` 逐条测），`app.js` 只传状态并渲染。状态写入地址栏参数 `q / sort / risk / feat / repo / author / uploader`（`history.replaceState` 原地替换，刷新/分享可还原）；筛选筛空时给「清除筛选」出口且不查公示，搜索本身无结果才走原有的下架公示查询 |
| 下架 / 拉黑的公示 | `#view-moderation?tab=ledger` + `api.js:fetchDispositions()/normalizeDispositions()`，读索引仓库那份 `json/dispositions.json` 原文，按 reason 分组、时间倒序。**前端不判公示**：判据在 `contrib/repo/scripts/dispositions.mjs`（推导与 CI 用同一份），这里只负责公开。读取层故意**一条都不丢**（未知 schema / kind / reason / 坏时间都标出来继续显示）—— 公示页丢掉一条就等于公示漏一项处置，而它在 CI 那份的失效方向是「读不懂就停住」，两边反着是有意的。另外浏览页搜不到时会拿这个查询去公示里精确比一次命中条件，命中就写「它不是没被投过，是被下架了」并给跳转。`by` 指针只在形状是 GitHub 评论永久链接时才渲染成链接（`api.js:byLink`，服务的是 main 上那 5 条旧记录），机器章 `ci:audit@<40hex>` 走 `api.js:bySeal` 渲染成「钉在哪一枚提交上」的文字 + 那条可复验命令（章里不带 owner/repo，拼不出能点的地址）；其它一律文本 —— 猜出来的链接等于公示页替一条它不知道去向的证据背书；这两个形状与写入端 `revoke.mjs` 的 `MACHINE_SEAL_RE` 由 selftest 逐样本比对 |
| 举报已上架的模块 | `#view-moderation?tab=report` + `app.js:submitReport()`、`api.js:reportModule()`。「处置公示」与「举报」原本是两屏，现在是同一屏的两半：tab 写在查询串里（`?tab=ledger` / `?tab=report`，**默认那一半也显式写**，刷新/收藏/贴给别人的落点都唯一），旧地址 `#/incidents`、`#/report` 只做一次性入口，进来后用 `history.replaceState` 收敛成规范写法（用 pushState 会在别名与规范地址之间来回弹）。tab 是完整的 ARIA tab 模式：左右箭头在 tablist 内移动焦点并立刻切换，`Tab` 跳出到面板。索引页每条模块的「举报这一枚」带着 id 与 versionCode 跳到举报那一半，用户不必重打。 |
| 人机校验（Turnstile）进提交门禁 | 部件按需加载（第一次选包 / 打开确认层），加载失败给可点重试的出口；令牌过期、超时、出错、上传失败都清空并重画门禁；`gateItems()` 里有一条独立条目，没过校验「上传前确认」就是灰的 |
| 上传大小 / zip 形态前端预检 | 超过上限、非 `.zip`、根目录无 `module.prop` 都在选文件那一刻就拒掉并把原因打出来 |
| 包内 `module.prop` 与表单一致性 | **服务端判**（`contrib/worker/src/index.ts` 的 ⑤-a）：`id` 必须一致，包内写了 `versionCode` 也必须一致；不一致 → 400 并把两边的值都打出来。前端不做同一条检查 —— 它已经解析过 module.prop，再判一次就是第二处规则，迟早和后端漂移（本站的做法是让前端问后端，不抄第二份，见「上限自报」）；服务端的原因原样显示在失败屏（`api.js:readReason`） |

关于「版本更新不会被自动合进索引」这条，界面在三个地方如实说明了：查重结果 `version_update` 的提示、
上传前确认的第三条勾选、以及说明页的流程管线里把那一格单独高亮。没有把上传写成「提交即上线」。
本站**没有人工审核**（owner 2026-10-21 拍：只做静态规则 + AI 复核），所以这三处都不许写成「等有人来看」——
判红的东西没有人可以签它进来，能做的只有把证据摆到机器看得见的位置。

## 4. 本地预览 / 自检

```bash
npm test                    # selftest.mjs + node --test 五个 .test.mjs
npm run test:ci             # 同上，但后端源码缺失时跨仓库契约组按失败处理
node tools/serve.mjs        # http://127.0.0.1:4321/   （PORT=xxxx 可换端口）
node tools/build.mjs        # 复制 public/ -> dist/ ，供静态托管商当输出目录
node tools/fetch-fonts.mjs  # 换字体时才需要：重新下载 woff2 子集
```

需要 **Node ≥22.6**（CI 钉 Node 24；`package.json` 的 `engines.node` 同此下限，跨仓库自检要直接 import `worker/src/proof.ts`，靠类型擦除）。站点**运行时零依赖、零框架**，但构建期有一个 devDependency `esbuild`：先跑一次 `npm ci`（仅 `npm test` / `serve.mjs` 本身不依赖它，`node tools/build.mjs` 和 CI 需要）。

**测试组成**：`npm test` = `node tools/selftest.mjs` 加 `node --test` 跑 `tools/` 下的
`coolapk-feed.test.mjs` / `coedit-model.test.mjs` / `markdown.test.mjs` / `module-extras.test.mjs` / `sync-module-data.test.mjs`；
`test:ci` 只在 selftest 上多带 `--require-backend`。selftest 里那几组「跨仓库后端契约校验」要直接读
`contrib/worker/src/index.ts` 与 `proof.ts`（候选路径含 `../contrib/...`，也可用 `WORKER_SRC` 环境变量指定）：
检出了 contrib 才跑；缺后端源码时默认整组 skip（总结里如实报出跳过条数），`--require-backend` 下缺源码直接判失败。
GitHub Actions 的 `deploy-pages.yml` 只检出本仓库、跑 `npm test`，不含后端契约校验。

**`serve.mjs` 只做静态预览**：它不起 `/api` 转发，也不做 hash 路由 fallback（深链刷新 404 是正常的）；
要联调后端接口，用 `wrangler pages dev` 起本地 Pages 预览。

`selftest.mjs` 会手搓真实字节（本地头 + 中央目录 + EOCD）喂给浏览器端同一份解析代码，覆盖：
deflate 与 stored 两种压缩、UTF-8 中文内容、`description` 里再出现 `=`、目录条目、
尾部注释导致 EOCD 要往回扫、`module.prop` 被套进子文件夹（要判为不可投并给出提示）、
以及非 zip 输入。另外还覆盖 MMRL 索引归一化（`versions` 乱序取最大 versionCode、缺字段回落、
非 MMRL 结构报错）和酷安规则（UID 位数/非数字、假域名 `coolapk.com.evil.tld`、
路径里藏域名、`javascript:` 协议、网盘链接不算来源、后端未接线时核实走 `off` 而不是抛错），
源码仓库形状（http、只有一段、`/tree/main`、带 query、假域名 `github.com.evil.tld`、末尾 `/` 与 `.git`
的容忍边界），以及索引里新字段的容错读法（缺 `repoVerified`/`repoCheckedAt`/`repoLicense` 不炸、
`repoCoversLatest` 缺省时由最新版有没有 `repoTag` 推导），
以及处置公示（带时区的 `at` 解析、选择器取法、未知 schema/kind/reason 一条都不丢、
公示地址按 INDEX_URL 同目录推导且保留 query、`by` 指针只有永久链接才给链接）。
跨仓库那几组还会直接 import 索引仓库的 `scripts/dispositions.mjs` 与 `scripts/revoke.mjs`，
把公示页的分类词表与它的封闭集合（`REASONS` / `KINDS` / `DISPOSITIONS_SCHEMA` / 选择器名）
对一遍，并逐样本比对写入端与公示页对指针形状的判定 ——
仓库新增一个分类而公示页没有对应标题、或两端对「什么样算链接」判法漂移时，这里就红。
（这里刻意不写「共 N 项断言」：那个数字每加一条检查就过期一次，而写着旧数字的 README
比不写更坏。跑一遍就有数，跳过几组总结里会明说。）

## 5. 部署

**当前走 Cloudflare Pages**：项目 `cool-module`，地址 <https://cool-module.pages.dev>。

```bash
node tools/build.mjs
npx wrangler pages deploy dist --project-name=cool-module --commit-dirty=true
```

站点以纯静态资源为主，**普通页面与静态文件请求免费且不限量、也没有带宽计量**；只有 `/api/*`
会进入 Pages Function（`functions/api/[[path]].js`）再经服务绑定调用投稿 Worker，消耗 Workers
免费池的请求额度（Functions 与 Worker 共用同一个每日池）。`public/_routes.json` 用来把 Function
的接管范围限定在 `/api/*`，避免静态请求被算进额度。

> 项目根目录的 `wrangler.toml` 声明了 `pages_build_output_dir = "dist"` 和指向 Worker
> `sukisu-module-submit` 的服务绑定 `API`；`wrangler pages deploy dist` 会自动打包 `functions/`
> 并上传 `_routes.json`。服务绑定不能省：绑定缺失时 Function 直接回 502，不再回退公网地址；
> 服务绑定模式保留真实 `cf-connecting-ip`，Worker 的按 IP 限流不会退化成全体共享配额。

**Qoder Sites（旧地址，待下线）**：`https://module-panel-k97iem2de1f.qoder.zone`。
搬走后它仍以旧品牌和旧后端地址对外服务（旧地址指向 `*.workers.dev`，在国内打不通），
要在 Qoder 里 **设置 → 发布与访问 → 暂停**（或 设置 → 删除站点）把它停掉，
否则那个链接会把用户带到一个查不了重的页面。

同一份源码，两种托管都只要求「一个含 `index.html` 的静态目录」。

**注意**：`API_BASE` 现在指向本站同源 `/api`，生产域名下不再触发 CORS 预检；如果改回跨域网关，
上面第 2 节的 CORS 响应头仍然必须保留。

### 酷安原帖静态同步（不消耗 Worker 额度）

模块详情页「自述」tab 展示的酷安帖子正文不再走 Cloudflare Worker，而是由统一编排工作流
`.github/workflows/sync-all.yml` 的 coolapk 段运行 `node tools/sync-coolapk-feeds.mjs`，
把模块索引里登记的酷安帖子抓取清洗后写进 `public/data/coolapk-feeds/<帖子号>.json` 并提交回仓库；
页面只读取 Pages 上的静态 JSON。脚本直读 GitHub raw 索引、不请求 Cloudflare 镜像；酷安临时抓取失败时保留上一次成功的 JSON。

触发方式有三种（均由 `sync-all.yml` 统一接收，详见下文「静态数据同步的统一编排」）：

- `modules-repo` 的 `json/modules.json` 更新后立即同步：人工合入时由该仓库的 `Notify Modules Site`
  工作流监听 push 发送 `repository_dispatch`（事件 `coolapk-index-updated`）；索引 PR 由
  `audit.yml` 自动合并时（用 `GITHUB_TOKEN` 合并的 push 不会触发其他 workflow），由
  `audit.yml` 的 `merge-index` 作业在合并后直接发送同一个 `repository_dispatch`；
- 每 6 小时定时兜底同步一次（cron `23 */6 * * *`）；
- 在 Actions 页面手动 `workflow_dispatch` 触发（可选 `segments=coolapk` 只跑本段，默认三段全跑）。

静态数据有变化时，`sync-all` 会在同一次运行里完成三段同步与提交，**只构建、部署一次**到 Cloudflare Pages。
要让自动部署真正执行，需要在 `modules-site` 仓库配置两个 Secrets：`CLOUDFLARE_API_TOKEN`（Pages:Edit）和
`CLOUDFLARE_ACCOUNT_ID`；可选变量 `PAGES_PROJECT`（默认 `cool-module`）。这不是可选项——本仓库默认
Actions 权限是 read，工作流里已显式声明 `contents: write` 用于提交数据；而 `GITHUB_TOKEN` 的 push
不会再触发另一个 workflow，所以部署必须放在同步工作流内部。

即时触发还需要在 `modules-repo` 仓库配置 Secret `MODULES_SITE_DISPATCH_TOKEN`：
一个对 `SukiSU-Community/modules-site` 有 **Contents: write** 权限的 fine-grained PAT（或带 `repo` 权限的 classic PAT）。
未配置时工作流只给 warning 并跳过，不影响索引仓库本身。

本地要立即生成/刷新这份数据时也可运行 `npm run sync:coolapk`（本机需能访问酷安和 GitHub raw）。

### 索引 / 公示 / 证据 / pub 投影静态同步（不消耗 Worker 额度）

`.github/workflows/sync-all.yml` 的 data 段运行 `node tools/sync-module-data.mjs`，数据源是
modules-repo `main` 分支的 `json/` 目录（GitHub raw，失败自动依次尝试 jsDelivr / fastly / gcore
三个镜像），**脚本不再请求 Worker**（旧的 `--worker-base` / `MODULE_DATA_WORKER_BASE` 与索引
新鲜度重试已删除）。同步内容分四类：

- `public/data/pub/manifest.json`：**增量同步清单**，由 Worker 导出器（`pub-export.ts`）生成，
  形状 `{ v, at, files: { "json/pub/<相对路径>": { sha256, bytes } } }`。脚本先拉清单，逐文件比对
  本地大小与 sha256，只下载变化文件；下载后再次校验字节数与 sha256，全部成功才落盘，
  `manifest.json` 自身最后原子写入（失败重跑仍以旧清单为准，不会读到半套新投影）。
- `public/data/pub/` 下的公共投影：`index.json`（与 `GET /index.json` 同形，含热度/计数/共建叠加层）、
  `ownership.json`（或超过 8 MiB 时的 `ownership/<kind>-<prefix>.json` 分片指针与分片体，
  脚本按清单通用同步，前端 `fetchPub` 负责合并）、`mine.json`、`progress.json`、`reports.json`、
  `comments/<id>.json`、`edits/<id>.json`。导出器**只增不删**，脚本会清理 `public/data/pub/` 下
  不在 `manifest.files`（外加 `manifest.json` 白名单）里的旧文件，并自底向上删除空目录。
- `public/data/index.json`：把 `pub/index.json` **字节原样复制**一份（不重新序列化），
  网页 `INDEX_URL` 与管理器订阅地址保持不变。
- `public/data/dispositions.json` 与 `public/data/evidence/<sha>.json`：沿用原链路，直接从
  `json/dispositions.json` 与 `evidence/` raw 读取，不碰 Worker。

`public/data/` 是**入库快照**（与 `index.json`、`dispositions.json`、`evidence/` 等既有文件一致）：
工作流检测到 `public/data/`（含 `public/data/pub/`）变化后由 Actions 机器人提交进仓库并随工作流
构建部署，生成物不手写。`public/_headers` 给 `/data/pub/*`（含 `comments/`、`edits/`、
`ownership/` 显式子目录块，兼容 Pages 对多层通配的匹配差异）配置
`Cache-Control: public, max-age=300, must-revalidate` + 跨域头，`/data/pub/manifest.json`
单独配 `max-age=60`；ETag 由 Pages 自动协商，浏览器/CDN 可做条件请求。

触发方式：每 15 分钟定时刷新（cron `9,24,39,54 * * * *`；动态字段会变）、`coolapk-index-updated`
事件（索引/公示/投影更新后立即同步，此时三段全跑）、手动 `workflow_dispatch`（可选 `segments=data`）。
任何一项拉取或校验失败都会保留旧静态文件不覆盖线上；若 pub 投影恰逢 `pub-export` 合并导致 manifest
与文件跨提交不一致，会重拉整份 manifest 再比（最多 4 次，仍不一致才判失败）。数据有变化时在
`sync-all` 同一次运行里提交、构建并部署 Pages（所需 Secrets 与酷安原帖同步相同）。本地刷新运行 `npm run sync:module-data`，可用 `--raw-base` / `--pub-mirrors` /
`--out-dir` 或对应环境变量（`MODULE_DATA_RAW_BASE` / `MODULE_DATA_PUB_MIRRORS` /
`MODULE_DATA_OUT_DIR`）覆盖默认地址与输出目录；`--out-dir` 可指向仓库外临时目录做冒烟，不污染工作区。

> **消费端回落约定（Task G）**：网页读 `data/pub/` 投影全部是「静态优先、失败回落 Worker 原端点」：
> 索引与 ownership 快照缺失/损坏时 `/check` 整问回落；评论静态快照 `truncated:true` 或仍带
> `next_cursor` 时回落翻页；共建匿名读公共静态、登录带 `viewer=1` 取本人视角（401 直接走会话失效，
> 不用公共静态掩盖）；举报队列校验 `schema/by/available` 不过则回落；「我的模块」传 `uid` 时用
> `mine.json` + 本地索引拼装，缺失则回落 `/mine`。`progress.json` 目前只同步留档，网页没有独立的
> `/progress` 页面或消费端；用户查看进度/结果的入口是右上角头像菜单的「上传记录」（hash 路由
> `#/records`，经 `mine.json` 的 `subs[].pr/at` 与仓库导入状态 JSON 承载）。

### README / Releases 静态同步（不消耗 Worker 额度）

`.github/workflows/sync-all.yml` 的 extras 段运行 `node tools/sync-module-extras.mjs`，把仓库 README 与
Releases 也写成静态 JSON：

- `public/data/readmes/<模块 id>.json`：模块仓库 README（有 `readmeUrl` 按它读，否则按 HEAD → main → master 顺序试）；
- `public/data/releases/<模块 id>.json`：该仓库 Releases 列表（每仓库一次 `/releases?per_page=30` 请求，只保留站点需要的字段并裁掉超长正文）。

触发方式与上一节相同：`coolapk-index-updated` 事件（三段全跑）、每 6 小时定时兜底（cron `41 */6`，
错开酷安同步整点）、手动 `workflow_dispatch`（可选 `segments=extras`）。抓到 404（仓库无 README /
Releases 不存在）时删掉该模块对应的旧快照；网络失败或临时错误保留旧文件不覆盖。本地刷新运行
`npm run sync:extras`，可用 `--index` / `--readme-out` / `--releases-out` / `--only` 覆盖。

### 静态数据同步的统一编排（`sync-all.yml`）

早期 data / extras / coolapk-feeds 是三个独立工作流，却共用同一个
`concurrency.group: pages-sync-deploy`（且 `cancel-in-progress: false`）。GitHub 同一并发组只保留
**1 个 running + 1 个 pending**：索引更新时三个 `repository_dispatch` 同时到达，新的 pending 会把
旧 pending 取消（历史上出现过 `cancelled` run，某一段数据因此整轮漏跑）；此外三个工作流各自
`npm ci` / build / wrangler deploy，还会互相覆盖部署产物。

现在合并为 `.github/workflows/sync-all.yml` 一个工作流、一个 job：

- **三段顺序执行**：`sync-module-data.mjs` → `sync-module-extras.mjs` → `sync-coolapk-feeds.mjs`，
  各自检测 `git diff` 并生成独立的中文提交（提交信息与旧工作流逐字一致，便于回溯），最后**只做一次**
  `npm ci` / `node tools/build.mjs` / `wrangler pages deploy`；三段都无变化时不构建、不部署。
- **不再配置任何公共 `concurrency` 组**：单工作流顺序执行天然不会互相取消；push 撞车由提交步骤的
  `git pull --rebase` + 最多 3 次重试消化，构建前再 `git merge --ff-only` 吸收并行运行刚推送的提交。
  手动部署用的 `deploy-pages.yml` 是独立工作流，保留它自己的并发组，不受影响。
- **对外触发语义不变**：`repository_dispatch` 仍接受 `coolapk-index-updated`（旧三处 `types` 的并集，
  当前只有这一个类型），收到后三段全跑；三条 cron 原样保留并由 `github.event.schedule` 映射到对应段
  （data 每 15 分钟、coolapk `23 */6`、extras `41 */6`）；`workflow_dispatch` 新增 `segments`
  选项（`all` / `data` / `extras` / `coolapk`，默认 `all`），旧的无参手动触发等价于 `all`。
- 工作流仍显式声明 `permissions.contents: write`，并在数据有变化但缺少
  `CLOUDFLARE_API_TOKEN` / `CLOUDFLARE_ACCOUNT_ID` 时明确标红，而不是静默成功。

### 酷安图床 Service Worker

详情页里的酷安配图直连 `image.coolapk.com`：浏览器默认图片请求的 `Accept` 头会被酷安 WAF 判成盗链返回 567。
`public/coolapk-image-worker.js` 这个 Service Worker 在浏览器本地把这一层处理掉，**不经过本站任何服务器**：

- 注册：`app.js` 启动时 `navigator.serviceWorker.register('/coolapk-image-worker.js')`，默认注册范围为本站源（同源页面）；
- 拦截条件：只接 `GET`、`destination: image`、`mode: no-cors` 且源为 `https://image.coolapk.com` 的图片请求，其余一律放行；
- 改写：`Accept` 置为 `*/*`，`referrerPolicy: no-referrer`（去掉 Referer），`cache: no-cache`；
- 缓存策略：不做本地缓存，每次仍直连酷安 CDN；正常情况下一张图都不消耗 Cloudflare Worker 请求额度。

浏览器不支持 Service Worker 或注册失败时，图片按普通直连加载，站点功能不受影响。

### 点赞态批量查询（GET /my-likes，不按详情页次数消耗 Worker 额度）

登录用户进模块详情页时需要知道「我赞过没有」。以前每进一个详情页都问一次
`GET /likes?module_id=<id>`，点开 N 个模块就是 N 次 Worker 请求。现在改为：

- 前端登录后调用一次 `GET /my-likes`（Worker 新增端点，Bearer 会话鉴权），一次取回当前账号赞过的全部模块 ID；
- 结果按账号分桶缓存在 `sessionStorage` 30 分钟，同一会话里点开多个模块不再重复请求；
  点赞/取消成功后同步更新这份集合缓存（写操作本地 patch 即时生效），服务端返回的 `like_count` 仍用于校正计数；
- `/my-likes` 不可用（旧 Worker 404 / 网络失败）时自动回落到原来的逐枚 `GET /likes`，功能不降级；
  App 端与其它调用方继续使用原有 `/likes` 接口，契约不变。

### CI 部署（GitHub Actions，手动触发）

`.github/workflows/deploy-pages.yml` **仅支持 `workflow_dispatch` 手动触发**，没有 push 自动部署；合入 `main` 不会自动更新线上，需要在 Actions 页面手动 **Run workflow**（或按上面的本地 wrangler 命令手动部署）。工作流会先 `npm ci`，再跑 `npm test` / `node tools/build.mjs`，最后把 `dist/` 发布到 Pages 项目 `cool-module`。触发前需要在仓库配置好下列 Secret；未配置时工作流会在部署步失败。

首次使用要在 GitHub 仓库 **Settings → Secrets and variables → Actions** 配好这些：

| 类型 | 名称 | 说明 |
| --- | --- | --- |
| Secret | `CLOUDFLARE_API_TOKEN` | API Token，权限组至少给 `Cloudflare Pages:Edit` |
| Secret | `CLOUDFLARE_ACCOUNT_ID` | 账号 ID，`npx wrangler whoami` 里能看到 |
| Variable（可选） | `PAGES_PROJECT` | 覆盖 Pages 项目名，不配就用 `cool-module` |

Node 版本在 workflow 里钉的是 **24**，别照着别的仓库改成 20：`package.json` 的 `engines.node`
是 `>=22.6`，`tools/selftest.mjs` 里跨仓库那组还要直接 import `contrib/worker/src/proof.ts`，
靠 Node ≥ 22.6 的类型擦除才能跑。

部署命令是 `npx --yes wrangler@4 pages deploy`（本仓库没有 wrangler 依赖，只能现抓）；
`--branch` 取 `GITHUB_REF_NAME`，所以 push `main` 是生产部署，手动从别的分支跑只会产生预览部署，
不会顶掉线上。

## 6. 技术选型与理由

- **零框架、零运行时依赖的原生 ES Module**。需求是纯静态站，而且面向国内手机用户：
  不引入 React/打包器，产物（HTML+CSS+JS+字体，不含 141 个表情 webp 与静态数据 JSON）未压缩约 0.5 MB、gzip 后约 200 KB（按上次构建产物实测；最新体积以 `node tools/build.mjs` 产物为准），源码可以直接读懂；
  只有构建期用 esbuild 做一次 JS/CSS 压缩（`tools/build.mjs`），源码目录本身可直接静态托管。
- **zip 前端解析自己写（`zipread.js`）而不是引 JSZip**。只用浏览器原生
  `DecompressionStream('deflate-raw')`（Chrome 80+ / Edge 84+ / Firefox 113+ / Safari 16.4+），
  少一个约 100 KB 的第三方包，也没有 CDN 依赖。不支持这个 API 的浏览器不会报错中断，
  而是退回「手动填表」并在开机读数里写明原因 —— 表单照常能用。
- **字体随站点静态托管**（`public/fonts/`，OFL 授权的 Chakra Petch + IBM Plex Mono 子集）。
  中文正文用系统字体栈（PingFang SC / HarmonyOS Sans / MiSans / 思源黑体 / 微软雅黑）：
  `fonts.googleapis.com` 在大陆不可达，如果依赖 CDN，整套视觉会在目标用户手机上直接塌成默认字体，
  而中文 webfont 动辄几 MB，不适合手机流量场景。
- **`/submit` 用 XMLHttpRequest 而不是 fetch**：只有这一个原因 —— fetch 拿不到上传进度，
  而单包 / 整套上限以后端启动时自报为准（可能达数 MB），没有进度条用户会以为页面卡死。
  `/check` 与索引仍用 fetch。
- **日/夜双主题**：全部颜色走 CSS 变量，`[data-theme="light"]` 只换色与氛围层，版式一套到底。
  默认跟随系统 `prefers-color-scheme`，用户点过右上角开关后写进 `localStorage`（键名 `panel-theme`）并固定下来；
  没手动选过时，系统换主题页面会跟着换。首帧不闪黑底靠 `index.html` 里那段 inline 脚本先设 `data-theme`
  （`app.js` 是 module、defer，等它就来不及了）。琥珀色分成两组变量：`--amber` 是**文字/描边**用的前景色
  （浅色模式下是深棕，保证对比度），`--amber-fill` 是**色块填充**（按钮底、勾选块、危险条纹、进度条），
  两者在夜间模式下同色、日间模式下不同色 —— 只用一个变量的话，浅色模式必然要么按钮文字看不清、要么正文对比度不够。
- **hash 路由（`#/submit` `#/index` `#/moderation?tab=ledger|report` `#/about`）**：静态托管上不需要 rewrite 规则就能刷新/深链接，
  拖到任何托管商都不用改配置。
- **索引/文件名/服务端错误等外部数据一律用 DOM 节点拼装**（`node()` + `textContent`，
  高亮走 `createTextNode` + `<mark>`），没有一处把外部内容塞进 `innerHTML`；
  下载链接和 PR 链接都过 `safeUrl()`，只放行 http/https。

## 7. 我看到的需求问题（按你说的，直接讲）

1. **`author` / `uploader` / `coolapkUid` 三者极易混淆**，含义完全不同：原作者、投稿人昵称、投稿人身份标识。
   现在分成两个面板 —— 「模块作者」留在 02 元数据里并标注「写原作者，不是投稿人」；
   03 面板专管身份，昵称（公开显示）与酷安 UID（审核与追责用）并排填，核实通过后昵称自动带入。
2. **`source` 现在限酷安站内链接**（按你的要求）。我用 `type=text` + 自己的 `normalizeCoolapkUrl()`
   而不是 `type=url`：`type=url` 会在浏览器层面拦住 `www.coolapk.com/feed/123` 这种漏写协议的粘帖，
   报错信息还是浏览器原生的英文提示，没法按我们的文案说话；现在会自动补 `https://` 并给出中文原因。
   代价是**这条规则前端挡不住直接打接口的人**，所以服务端也实现了一遍同样的规则（见上面第 2 节）。
3. **`coolapkUid` 现在是服务端必收字段**：缺失、非纯数字、位数不在 4~12 都直接 400。
   Worker 以前收到它就丢掉，索引发布后没人能回答「这个包是谁投的」，整套「溯源是追责的唯一抓手」
   等于空话；现在它一路写进 `pending/<id>/<versionCode>.json` 顶层，并出现在 PR 正文里
   （做成可点开的 `coolapk.com/u/<UID>` 链接）。**App 端投稿也必须带这个字段，否则会被拒。**
4. **`versionCode` 用 `type=number`** 会带来滚轮改值、`e` 字符等输入意外。现在前端只接受
   `/^\d+$/`，非整数会明确报错；但服务端最好同样按整数解析（文档写「整数版本号」，默认你会处理）。
5. **查重结果不是提交的前置条件**：`unknown` 和「查不了重」都允许继续投稿（符合你文档
   「任何情况下都返回 200、客户端只读 status」的设计意图）。只有 `recorded`（已收录且不更新）
   我给的文案是「不需要再投稿」，但没有硬拦 —— 让服务端做最终判断更稳。
6. **后端侧现状（已更新）**：`/submit` 有两道准入闸 —— 按 IP 每小时 5 次的 KV 滑动窗口限流，
   以及 Cloudflare Turnstile 人机校验（`contrib/worker` 的 `kvRateLimiter` / `turnstileVerifier`，
   不配对应环境变量就自动跳过）。其余限流都是按小时 / 按天的 KV 窗口，不存在「每人每天 5 次」这类日配额：
   `/session/check` 与 `/session/revoke` 每 IP 30 次/小时，`/session/issue` 每 IP 10 次/小时；
   评论同模块同人 60 秒 1 条、每用户每 UTC 日 50 条；资料修改每 uid 10 次/小时、最多 10 条待审，投票 60 次/小时；
   举报限流按静态 `data/limits.json` 里的 `reportLimits`（每 IP / 每 uid 各一小时窗口，与 Worker 同口径）。原先写的「无鉴权限流、第一个被刷的会是 PR 队列」已经不成立。
   两处仍要注意：① Turnstile 在 Cloudflare 自身故障时是 **fail-open**（放行，让限流兜底），
   ② 限流的 IP 只认 `cf-connecting-ip` —— 以前会回退读 `x-forwarded-for` 的第一段，
   而那个头是客户端自己写的，每次换一个伪造值就是一个新桶，限流形同虚设。
7. 站点没有自己的 favicon 文件，用了一个内联 SVG data-URI，省一个请求也不会有 404。
