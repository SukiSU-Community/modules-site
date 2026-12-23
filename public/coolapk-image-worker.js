// 酷安图床图片的 Service Worker 拦截器（参考 coolapk-desktop/coolapk-desktop）。
// 浏览器直连 image.coolapk.com 时，默认的图片 Accept 头会被酷安 WAF 判成盗链返回 567；
// 这里不改走任何服务器，只在浏览器本地把请求的 Accept 改成 `*/*` 并去掉 Referer，然后继续直连酷安 CDN，
// 因此正常情况下一张图都不消耗 Cloudflare Worker 请求额度。
self.addEventListener("install", (event) => {
  event.waitUntil(self.skipWaiting());
});

self.addEventListener("activate", (event) => {
  event.waitUntil(self.clients.claim());
});

self.addEventListener("fetch", (event) => {
  const { request } = event;
  if (request.method !== "GET" || request.destination !== "image" || request.mode !== "no-cors") return;
  let origin = "";
  try {
    origin = new URL(request.url).origin;
  } catch {
    return;
  }
  if (origin !== "https://image.coolapk.com") return;

  const headers = new Headers(request.headers);
  headers.set("Accept", "*/*");
  // 重建跨站请求时保留无来源策略，并重新校验旧的 567 缓存。
  event.respondWith(fetch(new Request(request, { headers, referrerPolicy: "no-referrer", cache: "no-cache" })));
});