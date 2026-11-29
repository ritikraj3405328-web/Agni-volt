/**
 * AGNI VOLT ELECTRONIC — Royal Tank
 * Offline Multi-Page PWA & Two-Way Push Notification Service Worker
 */

const CACHE_NAME = 'royal-tank-crystal-v1';
const APP_SHELL_URLS = [
  '/',
  '/index.html',
  '/warranty',
  '/warranty.html',
  '/tools',
  '/tools.html',
  '/apps',
  '/apps.html',
  '/admin',
  '/admin.html',
  '/manifest.json',
  '/assets/css/crystal-theme.css',
  '/assets/js/secure-client.js',
];

self.addEventListener('install', (event) => {
  event.waitUntil(
    caches.open(CACHE_NAME).then((cache) => cache.addAll(APP_SHELL_URLS)).catch(() => {})
  );
  self.skipWaiting();
});

self.addEventListener('activate', (event) => {
  event.waitUntil(
    caches.keys().then((keys) =>
      Promise.all(keys.filter((k) => k !== CACHE_NAME).map((k) => caches.delete(k)))
    )
  );
  self.clients.claim();
});

self.addEventListener('fetch', (event) => {
  const reqUrl = new URL(event.request.url);

  // Never cache /api/* calls so server timestamps, pricing & security checks remain real-time
  if (reqUrl.pathname.startsWith('/api/')) {
    return;
  }

  if (event.request.method !== 'GET') {
    return;
  }

  event.respondWith(
    fetch(event.request)
      .then((networkRes) => {
        if (networkRes && networkRes.status === 200 && reqUrl.origin === self.location.origin) {
          const copy = networkRes.clone();
          caches.open(CACHE_NAME).then((cache) => cache.put(event.request, copy));
        }
        return networkRes;
      })
      .catch(() =>
        caches.match(event.request).then((cached) => cached || caches.match('/index.html'))
      )
  );
});

// Two-Way Push Notification Listener (Customer + Admin)
self.addEventListener('push', (event) => {
  let payload = {
    title: 'Royal Tank — AGNI VOLT ELECTRONIC',
    body: 'New update available on your Royal Tank app.',
    url: '/',
  };

  try {
    if (event.data) {
      const parsed = event.data.json();
      payload = { ...payload, ...parsed };
    }
  } catch (_) {
    if (event.data) payload.body = event.data.text();
  }

  event.waitUntil(
    self.registration.showNotification(payload.title, {
      body: payload.body,
      tag: 'royal-tank-alert',
      data: { url: payload.url || '/' },
    })
  );
});

self.addEventListener('notificationclick', (event) => {
  event.notification.close();
  const targetUrl = (event.notification.data && event.notification.data.url) || '/';
  event.waitUntil(
    self.clients.matchAll({ type: 'window', includeUncontrolled: true }).then((clientsArr) => {
      for (const client of clientsArr) {
        if (client.url.includes(self.location.origin) && 'focus' in client) {
          client.navigate(targetUrl);
          return client.focus();
        }
      }
      return self.clients.openWindow(targetUrl);
    })
  );
});
