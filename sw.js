const CACHE_NAME = 'kulturkompas-pwa-v4';
const CORE_ASSETS = ['./', './index.html', './manifest.json', './icon.svg', './icon-192.png', './icon-512.png', './apple-touch-icon.png'];
const ALLOWED_SUFFIXES = ['/', '/index.html', '/gift_card.html', '/email_preview.html', '/manifest.json', '/icon.svg', '/events.ics', '/events.json', '/icon-192.png', '/icon-512.png', '/icon-maskable-512.png', '/apple-touch-icon.png', '/assets/email/hero.jpg', '/assets/email/swoosh.png', '/assets/email/footer.png', '/assets/email/quizzes.png', '/assets/email/books.png', '/assets/email/science_talks.png', '/assets/email/cinema_theater.png', '/assets/email/persian.png', '/assets/email/concerts.png', '/assets/email/deals.png', '/assets/email/cozy_culture.png'];
const SCOPE_PATH = new URL(self.registration ? self.registration.scope : './', self.location.href).pathname;

self.addEventListener('install', (event) => {
  event.waitUntil(caches.open(CACHE_NAME).then((c) => c.addAll(CORE_ASSETS)).then(() => self.skipWaiting()));
});

self.addEventListener('message', (event) => {
  if (event.data && event.data.type === 'KK_SKIP_WAITING') self.skipWaiting();
});

self.addEventListener('activate', (event) => {
  event.waitUntil(
    caches.keys().then((keys) => Promise.all(keys.filter((k) => k !== CACHE_NAME).map((k) => caches.delete(k)))).then(() => self.clients.claim())
  );
});

self.addEventListener('fetch', (event) => {
  if (event.request.method !== 'GET') return;
  let reqUrl;
  try { reqUrl = new URL(event.request.url); } catch (_e) { return; }
  if (reqUrl.origin !== self.location.origin || reqUrl.pathname.includes('/api/')) return;
  if (!reqUrl.pathname.startsWith(SCOPE_PATH)) return;
  const relPath = '/' + reqUrl.pathname.slice(SCOPE_PATH.length).replace(/^\/+/, '');
  if (!ALLOWED_SUFFIXES.includes(relPath)) return;
  const cleanUrl = new URL(reqUrl.href);
  cleanUrl.searchParams.delete('_t');
  const cacheKey = cleanUrl.href;
  const isHtml = event.request.mode === 'navigate' || relPath === '/' || relPath.endsWith('.html');
  const netReq = isHtml ? new Request(event.request, { cache: 'no-cache' }) : event.request;
  event.respondWith(
    fetch(netReq)
      .then((resp) => {
        if (resp && resp.status === 200 && resp.type === 'basic') {
          const clone = resp.clone();
          caches.open(CACHE_NAME).then((c) => c.put(cacheKey, clone)).catch(() => {});
        }
        return resp;
      })
      .catch(() => caches.match(cacheKey, { ignoreSearch: true }).then((hit) => hit || (event.request.mode === 'navigate' ? caches.match('./index.html') : Response.error())))
  );
});
