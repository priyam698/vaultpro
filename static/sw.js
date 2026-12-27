const CACHE_NAME = 'zephyr-cache-v3';
const STATIC_ASSETS = [
  '/static/style.css',
  '/static/storefront-theme.css',
  '/static/icon-192.png',
  '/static/icon-512.png',
  '/static/icon.ico',
  '/static/js/zephyr-watchdog.js'
];

self.addEventListener('install', (event) => {
  event.waitUntil(
    caches.open(CACHE_NAME)
      .then((cache) => cache.addAll(STATIC_ASSETS).catch(() => {}))
      .then(() => self.skipWaiting())
  );
});

self.addEventListener('activate', (event) => {
  event.waitUntil(
    caches.keys()
      .then((keys) => Promise.all(keys.filter((k) => k !== CACHE_NAME).map((k) => caches.delete(k))))
      .then(() => self.clients.claim())
  );
});

self.addEventListener('fetch', (event) => {
  const req = event.request;
  if (!req || req.method !== 'GET') return;

  let url;
  try {
    url = new URL(req.url);
  } catch (_) {
    return;
  }

  // Strictly bypass API, auth, dynamic HTML pages, and service worker script itself
  const isSameOrigin = url.origin === self.location.origin;
  const isFontOrigin = url.hostname === 'fonts.googleapis.com' || url.hostname === 'fonts.gstatic.com';
  if (isSameOrigin) {
    if (
      url.pathname === '/static/sw.js' ||
      url.pathname.startsWith('/api/') ||
      !url.pathname.startsWith('/static/') ||
      req.destination === 'document'
    ) {
      return;
    }
  } else if (!isFontOrigin) {
    return;
  }

  // Stale-while-revalidate strictly for /static/* CSS/JS/icons and Google Fonts
  event.respondWith(
    caches.open(CACHE_NAME).then((cache) =>
      cache.match(req).then((cached) => {
        const networkFetch = fetch(req)
          .then((netRes) => {
            if (netRes && netRes.ok && (netRes.type === 'basic' || netRes.type === 'cors')) {
              cache.put(req, netRes.clone()).catch(() => {});
            }
            return netRes;
          })
          .catch(() => cached);
        return cached || networkFetch;
      })
    )
  );
});
