// Déchiffre à la volée les fichiers de la visite. La clé est calculée dans le navigateur à partir du mot de
// passe, qui n'est envoyé nulle part ; elle est gardée dans ce navigateur pour les visites suivantes.
const RACINE = new URL('./', self.location.href), CACHE = 'visite-chiffree';
let etat = null;   // { cle, index }

addEventListener('install', () => skipWaiting());
addEventListener('activate', e => e.waitUntil(clients.claim()));

const octets = b64 => Uint8Array.from(atob(b64), c => c.charCodeAt(0));
const normaliser = m => m.toLowerCase().normalize('NFKD').replace(/[\u0300-\u036f]/g, '').replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '');
async function cle_du_mot(mot) {      // octets de la clé
  const rep = await fetch(new URL('sel.json', RACINE), { cache: 'no-cache' });
  if (!rep.ok) throw new Error('reseau');
  const { sel, iterations } = await rep.json();
  const base = await crypto.subtle.importKey('raw', new TextEncoder().encode(normaliser(mot)), 'PBKDF2', false, ['deriveBits']);
  return crypto.subtle.deriveBits({ name: 'PBKDF2', hash: 'SHA-256', salt: octets(sel), iterations }, base, 256);
}
async function cle_gardee() { return (await (await caches.open(CACHE)).match(new URL('cle', RACINE).href))?.arrayBuffer(); }
async function dechiffrer(cle, bloc, nom) {
  return crypto.subtle.decrypt({ name: 'AES-GCM', iv: bloc.slice(0, 12), additionalData: new TextEncoder().encode(nom) }, cle, bloc.slice(12));
}
async function ouvrir(brut) {
  const cle = await crypto.subtle.importKey('raw', brut, 'AES-GCM', false, ['decrypt']);
  const rep = await fetch(new URL('index.bin', RACINE), { cache: 'no-cache' });
  if (!rep.ok) throw new Error('reseau');
  const index = JSON.parse(new TextDecoder().decode(await dechiffrer(cle, await rep.arrayBuffer(), 'index')));
  return { cle, index };
}
const adresse = (index, lot) => new URL(`${lot}?v=${index.lots[lot].v}`, RACINE).href;
const en_cours = new Map();   // un même lot n'est téléchargé qu'une fois
async function telecharger(url, taille, avance) {
  const cache = await caches.open(CACHE), garde = await cache.match(url);
  if (garde) { const b = await garde.blob(); if (b.size === taille) { avance?.(taille); return b; } }
  const rep = await fetch(url);
  if (!rep.ok) throw new Error('reseau');
  const morceaux = [], flux = rep.body.getReader();
  for (let m; !(m = await flux.read()).done;) { morceaux.push(m.value); avance?.(m.value.length); }
  const b = new Blob(morceaux);
  if (b.size !== taille) throw new Error('reseau');
  try { await cache.put(url, new Response(b)); } catch { /* espace insuffisant : la visite marche sans cache */ }
  return b;
}
function lot(index, nom, avance) {
  const url = adresse(index, nom);
  if (!en_cours.has(url)) {
    const p = telecharger(url, index.lots[nom].n, avance);
    en_cours.set(url, p); p.catch(() => en_cours.delete(url));
  } else avance?.(index.lots[nom].n);
  return en_cours.get(url);
}

addEventListener('message', e => {
  const port = e.ports[0];
  e.waitUntil((async () => {
    try {
      const brut = e.data.mot ? await cle_du_mot(e.data.mot) : await cle_gardee();
      if (!brut) { port.postMessage({ erreur: 'absente' }); return; }
      etat = await ouvrir(brut);
      const index = etat.index, noms = Object.keys(index.lots), total = noms.reduce((t, n) => t + index.lots[n].n, 0);
      const cache = await caches.open(CACHE), url_cle = new URL('cle', RACINE).href;
      await cache.put(url_cle, new Response(brut));
      const utiles = new Set([...noms.map(n => adresse(index, n)), url_cle]);
      for (const r of await cache.keys()) if (!utiles.has(r.url)) await cache.delete(r);   // ancienne version publiée
      let recu = 0, dit = 0;
      await Promise.all(noms.map(n => lot(index, n, o => {
        recu += o; const part = Math.min(1, recu / total);
        if (part - dit >= 0.01 || part === 1) { dit = part; port.postMessage({ part }); }
      })));
      port.postMessage({ pret: true });
    } catch (err) { port.postMessage({ erreur: err.message === 'reseau' || err instanceof TypeError ? 'reseau' : 'cle' }); }
  })());
});

async function servir(nom) {
  if (!etat) {      // le navigateur a pu arrêter ce programme entre-temps
    const garde = await cle_gardee();
    if (!garde) return new Response('', { status: 404 });
    etat = await ouvrir(garde);
  }
  const f = etat.index.fichiers[nom];
  if (!f) return new Response('', { status: 404 });
  const clair = await dechiffrer(etat.cle, await (await lot(etat.index, f.l)).slice(f.d, f.d + f.n).arrayBuffer(), nom);
  const flux = f.z ? new Response(clair).body.pipeThrough(new DecompressionStream('gzip')) : clair;
  return new Response(flux, { headers: { 'Content-Type': f.t } });
}
addEventListener('fetch', e => {
  const url = new URL(e.request.url);
  if (url.origin !== RACINE.origin || !url.pathname.startsWith(RACINE.pathname)) return;
  const nom = decodeURIComponent(url.pathname.slice(RACINE.pathname.length));
  if (/^(visite|build)\//.test(nom)) e.respondWith(servir(nom));
});
