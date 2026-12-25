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
 *   - 只走服务绑定 `env.API`（wrangler.toml 绑到 Worker `sukisu-module-submit`），
 *     保留真实客户端 IP（按 IP 限流不会退化成全局配额）。
 *   - 服务绑定缺失时不再静默退化成公网 Worker：直接回 502 JSON 并在日志留痕，
 *     让「环境漏配绑定」在部署/联调阶段就暴露，而不是悄悄走公网导致 IP 限流退化。
 *   - 这里只剥掉 `/api` 前缀并原样转发，不做任何业务判断。
 */

/** 转发前必须剥离的可伪造代理类请求头：Worker 侧只认 cf-connecting-ip，这些头不能透传。 */
const STRIPPED_REQUEST_HEADERS = new Set([
  "x-forwarded-for",
  "x-forwarded-host",
  "x-forwarded-proto",
  "x-real-ip",
  "forwarded",
]);

/** 把 `/api/xxx?q=1` 还原成 Worker 认识的 `/xxx?q=1`；`/api` 与 `/api/` 都落到根 `/`。 */
export function workerPathOf(pathname, search = '') {
  const rest = pathname.replace(/^\/api(?=\/|$)/, '') || '/';
  return rest + search;
}

function backendUnavailableResponse() {
  const body = JSON.stringify({
    error: "backend_unavailable",
    message: "投稿后端服务绑定（env.API）未配置，请求无法转发。请检查 Pages 项目的服务绑定配置后重试。",
  });
  return new Response(body, {
    status: 502,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "no-store",
    },
  });
}

export async function onRequest(context) {
  const url = new URL(context.request.url);
  // 没有服务绑定就没有可用上游；这里只做路径拼接，真正的上游在 env.API 上。
  const targetPath = workerPathOf(url.pathname, url.search);

  const api = context.env && context.env.API;
  if (!api) {
    console.error(
      "[modules-site api] env.API 服务绑定未配置，无法转发到投稿 Worker；已按 502 返回，不再回退公网地址"
    );
    return backendUnavailableResponse();
  }

  // 用原始 Request 构造新 Request：method / body 流 / content-type（含 multipart 的
  // boundary）自动保留；Host 跟着目标走，不能带着 pages.dev 的 Host 打给上游。
  // 上游地址由服务绑定决定，target 仅用于保留路径与查询串。
  const proxied = new Request("http://local-proxy" + targetPath, context.request);
  proxied.headers.delete("host");
  for (const name of STRIPPED_REQUEST_HEADERS) {
    proxied.headers.delete(name);
  }
  // cf-connecting-ip 由 Cloudflare 边缘给出，服务绑定模式下保留它，Worker 只认这个头。

  return api.fetch(proxied);
}
