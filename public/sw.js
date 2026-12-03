// Bill Bex POS service worker: lets the till install as an app and open even with a bad connection.
// Always tries the network first, so a new deploy shows up straight away; falls back to the last copy offline.
// Never touches /api (sales, sign-in) so nothing private is cached.
const CACHE = 'billbex-v2';
const SHELL = ['/pos', '/manifest.webmanifest', '/icons/icon-192.png', '/icons/icon-512.png'];
self.addEventListener('install', e => { e.waitUntil(caches.open(CACHE).then(c => c.addAll(SHELL)).then(() => self.skipWaiting())); });
self.addEventListener('activate', e => { e.waitUntil(caches.keys().then(ks => Promise.all(ks.filter(k => k !== CACHE).map(k => caches.delete(k)))).then(() => self.clients.claim())); });
self.addEventListener('fetch', e => {
  const u = new URL(e.request.url);
  if (e.request.method !== 'GET' || u.origin !== location.origin || u.pathname.startsWith('/api/')) return;
  if (e.request.mode === 'navigate') {
    // The till (/pos) is kept for offline use; the website (/) falls back to the till when offline.
    const key = u.pathname === '/' ? '/' : '/pos';
    e.respondWith(fetch(e.request).then(r => { if (r.ok) { const c = r.clone(); caches.open(CACHE).then(x => x.put(key, c)); } return r; }).catch(() => caches.match(key).then(r => r || caches.match('/pos'))));
  } else if (SHELL.includes(u.pathname)) {
    e.respondWith(caches.match(e.request).then(r => r || fetch(e.request)));
  }
});
