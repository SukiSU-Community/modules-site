/**
 * 同源 API 入口：把本站的 `/api/*` 转发给投稿 Worker。
 *
 * 为什么挂在站点自己域名下：
 *   以前前端直接请求另一个 Pages 网关项目 `sukisu-module-api.pages.dev`。跨域请求只要带
 *   `Authorization` 或 `Content-Type: application/json`（点赞、评论、身份核实、投稿几乎
 *   全是这种），浏览器都会先发一次 `OPTIONS` 预检 —— 这次预检本身又要经过一遍网关
 *   Function + Worker，等于每次操作平白多烧一次请求额度。改成同源 `/api/*` 后浏览器不再
 *   预检，请求数直接减半。
 *
 * 转发方式与 contrib/worker/gateway 保持一致：
 *   - 优先走服务绑定 `env.API`（wrangler.toml 绑到 Worker `sukisu-module-submit`），
 *     保留真实客户端 IP（按 IP 限流不会退化成全局配额）。
 *   - 没配服务绑定时才回退公网 workers.dev，并留一条告警日志。
 *   - 这里只剥掉 `/api` 前缀并原样转发，不做任何业务判断。
 */

/** 兜底上游：没配服务绑定时才走它。改这里等于换后端。 */
const UPSTREAM = 'https://sukisu-module-submit.lyfsearch.workers.dev';

/** 把 `/api/xxx?q=1` 还原成 Worker 认识的 `/xxx?q=1`；`/api` 与 `/api/` 都落到根 `/`。 */
export function workerPathOf(pathname, search = '') {
  const rest = pathname.replace(/^\/api(?=\/|$)/, '') || '/';
  return rest + search;
}

export async function onRequest(context) {
  const url = new URL(context.request.url);
  const target = new URL(workerPathOf(url.pathname, url.search), UPSTREAM);

  // 用原始 Request 构造新 Request：method / body 流 / content-type（含 multipart 的
  // boundary）自动保留；Host 跟着目标 URL 走，不能带着 pages.dev 的 Host 打给上游。
  const proxied = new Request(target.toString(), context.request);
  proxied.headers.delete('host');

  const api = context.env && context.env.API;
  if (api) return api.fetch(proxied);
  console.warn('[modules-site api] env.API 服务绑定未配置，回退公网上游：真实客户端 IP 会被覆写，按 IP 限流会退化');
  return fetch(proxied, { redirect: 'manual' });
}