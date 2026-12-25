/* Optical 控制台 Service Worker（PWA）。
 *
 * 取舍：只缓存控制台外壳与图标，绝不缓存 /api/ 与任何鉴权响应——
 * 这是管理面，缓存接口数据等于把会话/配置留在 CacheStorage 里。
 * 离线时能打开登录页/外壳即可，数据一律实时从网络取。
 */
const CACHE = "optical-shell-v1";
const SHELL = [
  "/",
  "/manifest.webmanifest",
  "/icon-192.png",
  "/icon-512.png",
  "/apple-touch-icon.png",
];

self.addEventListener("install", (event) => {
  event.waitUntil(
    caches
      .open(CACHE)
      .then((cache) => cache.addAll(SHELL))
      .then(() => self.skipWaiting())
  );
});

self.addEventListener("activate", (event) => {
  event.waitUntil(
    caches
      .keys()
      .then((keys) =>
        Promise.all(keys.filter((k) => k !== CACHE).map((k) => caches.delete(k)))
      )
      .then(() => self.clients.claim())
  );
});

self.addEventListener("fetch", (event) => {
  const req = event.request;
  if (req.method !== "GET") return;
  const url = new URL(req.url);
  if (url.origin !== self.location.origin) return;
  // 接口与 WebSocket：直连网络，不缓存、不拦截
  if (url.pathname.startsWith("/api/")) return;

  // 页面导航：网络优先（保证拿到最新界面），离线回退到缓存外壳
  if (req.mode === "navigate") {
    event.respondWith(
      fetch(req).catch(() =>
        caches.match("/").then((hit) => hit || Response.error())
      )
    );
    return;
  }

  // 图标 / manifest：缓存优先，后台回填
  if (
    url.pathname === "/manifest.webmanifest" ||
    url.pathname.endsWith(".png") ||
    url.pathname === "/apple-touch-icon.png"
  ) {
    event.respondWith(
      caches.match(req).then(
        (hit) =>
          hit ||
          fetch(req).then((resp) => {
            if (resp.ok) {
              const copy = resp.clone();
              caches.open(CACHE).then((cache) => cache.put(req, copy));
            }
            return resp;
          })
      )
    );
  }
});
