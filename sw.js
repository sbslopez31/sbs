// Guarda la app (nunca los datos) para que abra sin internet.
// Al publicar cambios, sube el número de VERSION aquí y en app.js.
const VERSION = 'sbs-18';
const ARCHIVOS = ['./', 'index.html', 'style.css', 'config.js', 'app.js', 'manifest.webmanifest', 'fonts/figtree.woff2', 'icon-180.png', 'icon-192.png', 'icon-512.png'];
// Si el servidor todavía entrega la app anterior, la instalación falla y el navegador lo intenta más tarde.
self.addEventListener('install', e => e.waitUntil((async () => {
  const estaba = await caches.has(VERSION), c = await caches.open(VERSION);
  try {
    await c.addAll(ARCHIVOS.map(u => new Request(u, { cache: 'reload' })));
    if (!(await (await c.match('app.js')).text()).includes(`VERSION = '${VERSION}'`)) throw new Error('versión anterior');
  } catch (x) { if (!estaba) await caches.delete(VERSION); throw x; }
  await self.skipWaiting();
})()));
self.addEventListener('activate', e => e.waitUntil(
  caches.keys().then(ks => Promise.all(ks.filter(k => k.startsWith('sbs-') && k !== VERSION).map(k => caches.delete(k)))).then(() => self.clients.claim())));
self.addEventListener('fetch', e => {
  if (e.request.method !== 'GET' || new URL(e.request.url).origin !== location.origin) return;
  e.respondWith(caches.open(VERSION).then(c => c.match(e.request, { ignoreSearch: true })).then(r => r || fetch(e.request)));
});
