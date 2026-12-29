'use strict';
/* SBS: finanzas personales. Los datos se cifran aquí con la contraseña, antes de guardarse o subirse. */
{
const $ = s => document.querySelector(s);
const app = $('#app'), sheet = $('#sheet'), toastEl = $('#toast');
const DEMO = window.SBS_DEMO || null;
const NUBE = !DEMO && window.SBS_NUBE || null;
const LLAVE = 'sbs.boveda', VIEJA = LLAVE + '.anterior', ITER = 600000;

/* ---------- Utilidades ---------- */
const esc = v => String(v ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const id = () => crypto.getRandomValues(new Uint32Array(2)).reduce((a, n) => a + n.toString(36), '');
const p2 = n => String(n).padStart(2, '0');
const iso = d => `${d.getFullYear()}-${p2(d.getMonth() + 1)}-${p2(d.getDate())}`;
const hoy = () => iso(new Date());
const fecha = s => { const [y, m, d] = s.split('-').map(Number); return new Date(y, m - 1, d); };
const masDias = (s, n) => { const d = fecha(s); d.setDate(d.getDate() + n); return iso(d); };
const mesDe = s => s.slice(0, 7);
const masMes = (m, n) => { const [y, k] = m.split('-').map(Number); const d = new Date(y, k - 1 + n, 1); return `${d.getFullYear()}-${p2(d.getMonth() + 1)}`; };
// Día fijo del mes: el 31 cae el 28, 29 o 30 en los meses más cortos.
const diaEn = (m, dia) => { const [y, k] = m.split('-').map(Number); return `${m}-${p2(Math.min(dia, new Date(y, k, 0).getDate()))}`; };
const MESES = ['enero', 'febrero', 'marzo', 'abril', 'mayo', 'junio', 'julio', 'agosto', 'septiembre', 'octubre', 'noviembre', 'diciembre'];
const nomMes = m => `${MESES[+m.slice(5) - 1]} ${m.slice(0, 4)}`;
const corta = s => `${+s.slice(8)} ${MESES[+s.slice(5, 7) - 1].slice(0, 3)}`;
const larga = s => `${+s.slice(8)} de ${MESES[+s.slice(5, 7) - 1]}`;
const dias = s => Math.round((fecha(s) - fecha(hoy())) / 864e5);
const cuando = s => { const n = dias(s); return n === 0 ? 'Hoy' : n === 1 ? 'Mañana' : n === -1 ? 'Venció ayer' : n < 0 ? `Venció hace ${-n} días` : `En ${n} días`; };
const pesos = n => (n < 0 ? '-$' : '$') + Math.abs(Math.round(n)).toString().replace(/\B(?=(\d{3})+$)/g, '.');
const $$ = n => oculto ? '$•••' : pesos(n);
const aNum = s => +String(s || '').replace(/\D/g, '').slice(0, 13) || 0;
const suma = (a, f) => a.reduce((t, x) => t + f(x), 0);
const cuotas = n => n === 1 ? 'te falta 1 cuota' : `te faltan ${n} cuotas`;

const GASTOS = ['Mercado', 'Comida fuera', 'Transporte', 'Vivienda', 'Servicios', 'Suscripciones', 'Salud', 'Ropa', 'Diversión', 'Familia', 'Créditos', 'Otros'];
const LISTAS = ['mov', 'fijos', 'deben', 'deudas'];
const vacio = () => ({ v: 1, mov: [], fijos: [], deben: [], deudas: [], borrados: {}, cfg: { bloqueo: 5, copia: null } });

/* ---------- Cifrado: PBKDF2 + AES-GCM, del propio navegador ---------- */
const b64 = u => { let s = ''; for (const x of new Uint8Array(u)) s += String.fromCharCode(x); return btoa(s); };
const deB64 = s => Uint8Array.from(atob(s), c => c.charCodeAt(0));
// De la contraseña salen dos llaves independientes: una cifra y otra sirve para entrar a la cuenta.
// Al servicio solo llega la segunda, y con ella no se puede descifrar nada.
async function derivar(clave, sal, iter) {
  const u = t => new TextEncoder().encode(t);
  const base = await crypto.subtle.importKey('raw', u(clave.normalize('NFKC')), 'PBKDF2', false, ['deriveBits']);
  const raiz = await crypto.subtle.importKey('raw', await crypto.subtle.deriveBits({ name: 'PBKDF2', hash: 'SHA-256', salt: sal, iterations: iter }, base, 256), 'HKDF', false, ['deriveKey', 'deriveBits']);
  const h = info => ({ name: 'HKDF', hash: 'SHA-256', salt: new Uint8Array(), info: u(info) });
  return {
    key: await crypto.subtle.deriveKey(h('sbs cifrado'), raiz, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']),
    acceso: b64(await crypto.subtle.deriveBits(h('sbs ingreso'), raiz, 256)), sal, iter
  };
}
const flujo = async (u, t) => new Uint8Array(await new Response(new Blob([u]).stream().pipeThrough(t)).arrayBuffer());
async function cifrar(datos, s) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const zip = await flujo(new TextEncoder().encode(JSON.stringify(datos)), new CompressionStream('gzip'));
  return { app: 'SBS', v: 1, iter: s.iter, sal: b64(s.sal), iv: b64(iv), ct: b64(await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, s.key, zip)) };
}
const sana = b => b && b.app === 'SBS' && b.v === 1 && b.iter >= 1e5 && b.iter <= 5e6;
async function descifrar(b, s) {
  const pt = new Uint8Array(await crypto.subtle.decrypt({ name: 'AES-GCM', iv: deB64(b.iv) }, s.key, deB64(b.ct)));
  const d = JSON.parse(new TextDecoder().decode(await flujo(pt, new DecompressionStream('gzip'))));
  if (d.v !== 1 || !LISTAS.every(k => Array.isArray(d[k]))) throw new Error('formato');
  return { ...vacio(), ...d };
}
async function abrirBoveda(b, clave) {
  if (!sana(b)) throw new Error('formato');
  const ses = await derivar(clave, deB64(b.sal), b.iter);
  return { datos: await descifrar(b, ses), ses };
}
// Con cuenta, la sal sale del correo para que la misma contraseña funcione en cualquier dispositivo.
const salDe = async correo => new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode('sbs:' + correo))).slice(0, 16);
const nuevaSesion = async (clave, correo) => derivar(clave, correo ? await salDe(correo) : crypto.getRandomValues(new Uint8Array(16)), ITER);

/* ---------- Estado y guardado ---------- */
let S = null, ses = null, vista = 'inicio', mesVisto = mesDe(hoy()), oculto = false;
let visita = false, enMemoria = null, sinCopiar = false, cola = Promise.resolve();
let correo = '', token = null, vence = 0, visto, pend = false, rev = 0, estado = '', sinc = null, tSinc, cambiando = false;
const leer = () => { if (visita) return enMemoria; try { return JSON.parse(localStorage.getItem(LLAVE)); } catch { return null; } };
function escribir() {
  const datos = structuredClone(S), s = ses, v = visita, extra = NUBE ? { correo, pend } : {};
  return cola = cola.then(async () => {
    const b = { ...await cifrar(datos, s), ...extra };
    if (v) enMemoria = b; else localStorage.setItem(LLAVE, JSON.stringify(b));
  }).catch(() => aviso('No se pudo guardar en este dispositivo. Haz una copia de seguridad ahora.'));
}
function guardar() {
  if (DEMO) return Promise.resolve();
  pend = true; rev++;
  if (NUBE) { clearTimeout(tSinc); tSinc = setTimeout(sincronizar, 1200); }
  return escribir();
}
// Compara con el estado anterior y marca la hora de cada registro que cambió. Así dos dispositivos se pueden unir.
function marcar(antes) {
  const t = Date.now(), r = [];
  for (const l of LISTAS) {
    const a = new Map(antes[l].map(x => [x.id, x]));
    for (const x of S[l]) {
      const y = a.get(x.id); a.delete(x.id);
      if (!y || JSON.stringify(x) !== JSON.stringify(y)) { x.m = t; delete S.borrados[x.id]; r.push([l, x.id, y]); }
    }
    for (const [k, y] of a) { S.borrados[k] = t; r.push([l, k, y]); }
  }
  if (JSON.stringify(S.cfg) !== JSON.stringify(antes.cfg)) S.cfg.m = t;
  return r;
}
// Todo cambio pasa por aquí: guarda y, si hay mensaje, ofrece deshacer solo lo que tocó.
function cambiar(fn, msg) {
  const antes = structuredClone(S);
  fn(); const toca = marcar(antes); sinCopiar = true; pintar(); guardar();
  if (msg) aviso(msg, 'Deshacer', () => S && cambiar(() => {
    for (const [l, k, y] of toca) { S[l] = S[l].filter(x => x.id !== k); if (y) S[l].push(structuredClone(y)); }
  }));
}
// Une dos versiones registro por registro: gana el cambio más reciente.
function unir(a, b) {
  const r = { ...vacio(), cfg: (b.cfg.m || 0) > (a.cfg.m || 0) ? b.cfg : a.cfg, borrados: { ...a.borrados } };
  for (const [k, t] of Object.entries(b.borrados)) r.borrados[k] = Math.max(t, r.borrados[k] || 0);
  for (const l of LISTAS) {
    const o = new Map(a[l].map(x => [x.id, x]));
    for (const y of b[l]) {
      const x = o.get(y.id), g = !x || (y.m || 0) > (x.m || 0) ? y : x;
      o.set(y.id, x && l === 'fijos' ? { ...g, hecho: x.hecho > y.hecho ? x.hecho : y.hecho } : g);
    }
    r[l] = [...o.values()].filter(x => !(r.borrados[x.id] >= (x.m || 0)));
  }
  return r;
}

/* ---------- Cuenta y sincronización (Firebase, por su API web) ---------- */
class Fallo extends Error { constructor(c) { super(c); this.codigo = c; } }
async function pedir(url, op = {}) {
  let r;
  try { r = await fetch(url, { ...op, cache: 'no-store', referrerPolicy: 'strict-origin-when-cross-origin', signal: AbortSignal.timeout(20000) }); } catch { throw new Fallo('RED'); }
  const j = await r.json().catch(() => ({}));
  if (!r.ok) throw new Fallo(String(j.error?.status && !/accounts:/.test(url) ? j.error.status : j.error?.message || r.status).split(' ')[0]);
  return j;
}
const cuentaApi = (op, datos) => pedir(`https://identitytoolkit.googleapis.com/v1/accounts:${op}?key=${encodeURIComponent(NUBE.llave)}`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ returnSecureToken: true, ...datos }) });
function ficha(j) { if (!j.idToken) throw new Fallo('SIN_TOKEN'); return { id: j.idToken, uid: j.localId, vence: Date.now() + (+j.expiresIn - 300) * 1000 }; }
const ingresar = async (c, s) => ficha(await cuentaApi('signInWithPassword', { email: c, password: s.acceso }));
const BASE = () => `https://firestore.googleapis.com/v1/projects/${NUBE.proyecto}/databases/(default)/documents`;
const ruta = t => `projects/${NUBE.proyecto}/databases/(default)/documents/bovedas/${t.uid}`;
async function bajar(t) {
  let j; try { j = await pedir(`${BASE()}/bovedas/${t.uid}`, { headers: { authorization: `Bearer ${t.id}` } }); } catch (e) { if (e.codigo === 'NOT_FOUND') return null; throw e; }
  const f = j.fields, b = { app: 'SBS', v: 1, iter: +f.iter.integerValue, sal: f.sal.stringValue, iv: f.iv.stringValue, ct: f.ct.bytesValue };
  return { b, previo: f.previo ? JSON.parse(f.previo.stringValue) : null, hora: j.updateTime };
}
async function subir(t, b, hora, previo) {
  const fields = { iter: { integerValue: String(b.iter) }, sal: { stringValue: b.sal }, iv: { stringValue: b.iv }, ct: { bytesValue: b.ct } };
  if (previo) fields.previo = { stringValue: JSON.stringify(previo) };
  // Solo escribe si nadie más subió algo desde la última lectura.
  const j = await pedir(`${BASE()}:commit`, { method: 'POST', headers: { authorization: `Bearer ${t.id}`, 'content-type': 'application/json' }, body: JSON.stringify({ writes: [{ update: { name: ruta(t), fields }, currentDocument: hora ? { updateTime: hora } : { exists: false } }] }) });
  return j.writeResults[0].updateTime;
}
async function abrirRemota(r, s) {
  try { return await descifrar(r.b, s); } catch (e) { if (r.previo) return descifrar(r.previo, s); throw e; }
}
const CHOQUE = ['FAILED_PRECONDITION', 'ALREADY_EXISTS', 'ABORTED'];
function sincronizar() {
  if (!NUBE || !S || cambiando) return Promise.resolve();
  return sinc ||= (async () => {
    const s = ses, sigue = () => S && ses === s;
    let recien = false;
    try {
      for (let i = 0; i < 5 && sigue(); i++) {
        if (!token || Date.now() > token.vence) { const t = await ingresar(correo, s); if (!sigue()) return; token = t; recien = true; }
        const r = await bajar(token); if (!sigue()) return;
        if (r && r.hora !== visto) {
          let d; try { d = await descifrar(r.b, s); } catch (e) {
            // Otra contraseña: confirma primero que la de aquí sigue vigente, para no escribir con una vieja.
            if (!recien) { token = null; continue; }
            if (!r.previo) throw e;
            d = await descifrar(r.previo, s);
          }
          if (!sigue()) return;
          const antes = JSON.stringify(S); S = unir(S, d); visto = r.hora;
          if (JSON.stringify(S) !== antes) { escribir(); if (!sheet.open) pintar(); }
        }
        if (r && !pend) break;
        const n = rev, b = await cifrar(S, s); if (!sigue()) return;
        if (b.ct.length > 1.2e6) aviso('Tus datos se acercan al máximo que se puede subir. Haz una copia de seguridad.');
        try { visto = await subir(token, b, r?.hora); } catch (e) { if (CHOQUE.includes(e.codigo)) continue; throw e; }
        if (!sigue()) return;
        if (rev === n) { pend = false; escribir(); break; }
      }
      poner(pend ? 'espera' : 'listo');
    } catch (e) {
      if (!sigue()) return;
      if (MALA.includes(e.codigo)) { await escribir(); bloquear(); aviso('La contraseña cambió en otro dispositivo. Entra con la nueva.'); return; }
      if (e.codigo === 'UNAUTHENTICATED') token = null;
      poner(e.codigo === 'RED' ? 'sinred' : 'error');
    } finally { sinc = null; }
  })();
}
const MALA = ['INVALID_LOGIN_CREDENTIALS', 'INVALID_PASSWORD', 'EMAIL_NOT_FOUND', 'USER_DISABLED'];
const ERRORES = { PERMISSION_DENIED: 'Faltan las reglas de la base de datos en Firebase.', RED: 'No hay conexión. La primera vez en un dispositivo necesitas internet.', TOO_MANY_ATTEMPTS_TRY_LATER: 'Demasiados intentos. Espera unos minutos.', EMAIL_EXISTS: 'Ya hay una cuenta con ese correo. Entra con tu contraseña.', INVALID_EMAIL: 'Revisa el correo.', ADMIN_ONLY_OPERATION: 'Las cuentas nuevas están cerradas.', OPERATION_NOT_ALLOWED: 'Falta activar el ingreso con correo en Firebase.' };
const TEXTO = { '': 'Conectando…', listo: 'Al día en todos tus dispositivos.', espera: 'Subiendo cambios…', sinred: 'Sin conexión. Los cambios están guardados aquí y se suben cuando vuelva.', error: 'No se pudo sincronizar. Los cambios están guardados aquí y lo intento de nuevo.' };
function poner(e) { if (estado === e) return; estado = e; if (S && !sheet.open) pintar(); }

let tAviso;
function aviso(msg, boton, fn) {
  clearTimeout(tAviso); toastEl.textContent = '';
  const s = document.createElement('span'); s.textContent = msg; toastEl.append(s);
  if (boton) { const b = document.createElement('button'); b.textContent = boton; b.onclick = () => { toastEl.textContent = ''; fn(); }; toastEl.append(b); }
  tAviso = setTimeout(() => toastEl.textContent = '', boton ? 8000 : 5000);
}

/* ---------- Cuentas ---------- */
// Anota los movimientos fijos cuyo día ya llegó, incluidos los meses en que no se abrió la app.
function ponerAlDia() {
  const h = hoy(); let n = 0;
  for (const f of S.fijos) {
    for (let m = masMes(f.hecho, 1); m <= mesDe(h); m = masMes(m, 1)) {
      const d = diaEn(m, f.dia); if (d > h) break;
      const k = `${f.id}-${m}`;
      // Mismo id en todos los dispositivos, para que no se duplique.
      if (!S.borrados[k] && !S.mov.some(x => x.id === k)) S.mov.push({ id: k, t: f.t, monto: f.monto, cat: f.cat, desc: f.desc, fecha: d, con: f.con || '', fijo: f.id, m: 1 });
      f.hecho = m; n++;
    }
  }
  return n;
}
const activa = d => d.faltan == null || d.faltan > 0;
const cuenta = d => d.tipo === 'credito' || d.contar;
// Pagos que vencen hasta el final del mes, con los atrasados.
function porPagar(mes) {
  const r = [], fin = mes + '-31';
  for (const d of S.deudas) if (activa(d)) {
    let f = d.prox, k = d.faltan ?? Infinity;
    while (f <= fin && k > 0) { r.push({ d, fecha: f, monto: d.cuota, suma: cuenta(d) }); f = diaEn(masMes(mesDe(f), 1), d.dia); k--; if (d.tipo === 'tarjeta') break; }
  }
  for (const f of S.fijos) if (f.t === 'g' && f.hecho < mes) r.push({ f, fecha: diaEn(mes, f.dia), monto: f.monto, suma: true });
  return r;
}
function resumen(mes = mesDe(hoy())) {
  const ms = S.mov.filter(m => mesDe(m.fecha) === mes);
  const ing = suma(ms.filter(m => m.t === 'i'), m => m.monto), gas = suma(ms.filter(m => m.t === 'g'), m => m.monto);
  const pend = suma(porPagar(mes).filter(x => x.suma), x => x.monto);
  const llega = suma(S.fijos.filter(f => f.t === 'i' && f.hecho < mes), f => f.monto);
  return { ing, gas, pend, llega, libre: ing - gas - pend };
}
const saldo = p => Math.max(0, p.monto - suma(p.abonos, a => a.monto));

/* ---------- Pantallas ---------- */
const I = {
  inicio: '<path d="M4 11l8-7 8 7v9h-5v-6H9v6H4z"/>', mov: '<path d="M7 20V5M3 9l4-4 4 4M17 4v15M13 15l4 4 4-4"/>',
  deben: '<circle cx="9" cy="8" r="4"/><path d="M2 21c0-4 3-6 7-6s7 2 7 6M17 4c4 1 4 7 0 8M19 15c2 1 3 3 3 6"/>', deudas: '<rect x="2.5" y="5" width="19" height="14" rx="3"/><path d="M2.5 10h19M6 15h4"/>',
  mas: '<path d="M12 5v14M5 12h14"/>', ojo: '<path d="M2 12c4-8 16-8 20 0-4 8-16 8-20 0z"/><circle cx="12" cy="12" r="3"/>', noojo: '<path d="M2 12c4-8 16-8 20 0-4 8-16 8-20 0zM4 4l16 16"/>',
  opciones: '<path d="M4 7h10M18 7h2M4 17h2M10 17h10"/><circle cx="16" cy="7" r="2"/><circle cx="8" cy="17" r="2"/>', candado: '<rect x="5" y="11" width="14" height="9" rx="2"/><path d="M8 11V8a4 4 0 018 0v3"/>'
};
const svg = k => `<svg viewBox="0 0 24 24" aria-hidden="true">${I[k]}</svg>`;
const cab = t => `<header><h1>${t}</h1><button class="ico" data-a="ojo" aria-label="${oculto ? 'Mostrar' : 'Ocultar'} valores">${svg(oculto ? 'noojo' : 'ojo')}</button>${DEMO ? '' : `<button class="ico" data-a="bloquear" aria-label="Bloquear">${svg('candado')}</button>`}<button class="ico" data-a="ir" data-v="opciones" aria-label="Copia y seguridad">${svg('opciones')}</button></header>`;
const cajaDia = f => `<span class="day"><b>${+f.slice(8)}</b>${MESES[+f.slice(5, 7) - 1].slice(0, 3)}</span>`;

const V = {
  inicio() {
    const r = resumen(), mes = mesDe(hoy()), base = Math.max(r.ing, r.gas + r.pend) || 1;
    const w = n => Math.max(0, n / base * 100);
    const prox = [...porPagar(masMes(mes, 1)).filter(x => x.d), ...S.fijos.filter(f => f.t === 'g').map(f => ({ f, fecha: diaEn(masMes(f.hecho, 1), f.dia), monto: f.monto }))]
      .filter((x, i, a) => dias(x.fecha) <= 31 && (!x.d || a.findIndex(y => y.d === x.d) === i)).sort((a, b) => a.fecha < b.fecha ? -1 : 1).slice(0, 6);
    const deben = S.deben.filter(saldo).sort((a, b) => (a.acuerdo || '9') < (b.acuerdo || '9') ? -1 : 1);
    const cats = agrupar(S.mov.filter(m => m.t === 'g' && mesDe(m.fecha) === mes)).slice(0, 5);
    const copiar = !DEMO && S.mov.length + S.deben.length + S.deudas.length > 3 && (!S.cfg.copia || dias(S.cfg.copia) < -14);
    return `<div class="hero">${cab(nomMes(mes)[0].toUpperCase() + nomMes(mes).slice(1))}<div class="in">
      <p class="lab">${r.libre < 0 ? 'Este mes te falta' : 'Te queda libre este mes'}</p><p class="big num">${$$(Math.abs(r.libre))}</p>
      <div class="bar" aria-hidden="true"><i class="b1" data-w="${w(r.gas)}"></i><i class="b2" data-w="${w(r.pend)}"></i><i class="b3" data-w="${w(r.libre)}"></i></div>
      <div class="legend"><span><i class="b1"></i>Gastado<b class="num">${$$(r.gas)}</b></span><span><i class="b2"></i>Por pagar<b class="num">${$$(r.pend)}</b></span><span>Ingresos<b class="num">${$$(r.ing)}</b></span></div>
      ${r.llega ? `<p class="note">Aún te deben llegar ${$$(r.llega)} de ingresos fijos este mes. No están sumados.</p>` : ''}</div></div>
    <main class="home">${NUBE && /sinred|error/.test(estado) ? `<p class="aviso">${TEXTO[estado]}</p>` : ''}${NUBE && !visita && localStorage.getItem(VIEJA) ? '<div class="warn"><span>Este dispositivo tenía cambios sin subir, hechos con tu contraseña anterior.</span><button class="sec" data-a="recuperar">Recuperar</button></div>' : ''}${copiar ? `<div class="warn"><span>${S.cfg.copia ? 'Tu última copia es de hace más de dos semanas.' : 'Todavía no tienes una copia de seguridad.'}</span><button class="sec" data-a="copia">Hacer copia</button></div>` : ''}
      <section><div class="h"><h2>Próximos pagos</h2></div>${prox.length ? `<ul>${prox.map(x => `<li class="row ${dias(x.fecha) < 0 ? 'late' : ''}">${cajaDia(x.fecha)}<span class="tx"><b>${esc(x.d ? x.d.nombre : x.f.desc || x.f.cat)}</b><span class="mute">${cuando(x.fecha)}${x.d?.faltan != null ? ', ' + cuotas(x.d.faltan) : ''}</span></span><span class="amt num">${$$(x.monto)}</span>${x.d ? `<button class="sec" data-a="pagar" data-id="${x.d.id}">Pagar</button>` : ''}</li>`).join('')}</ul>` : vacioBox('No tienes pagos en los próximos 31 días.', 'nueva-deuda', 'Agregar tarjeta o crédito')}</section>
      <section><div class="h"><h2>Te deben${deben.length ? ' ' + $$(suma(deben, saldo)) : ''}</h2>${deben.length ? '<button class="lnk" data-a="ir" data-v="deben">Ver todo</button>' : ''}</div>${deben.length ? `<ul>${deben.slice(0, 4).map(p => `<li class="row"><button class="go" data-a="ir" data-v="deben"><span class="tx"><b>${esc(p.nombre)}</b><span class="mute ${p.acuerdo && dias(p.acuerdo) < 0 ? 'red' : ''}">${p.acuerdo ? cuando(p.acuerdo) : 'Sin fecha acordada'}</span></span><span class="amt num">${$$(saldo(p))}</span></button></li>`).join('')}</ul>` : vacioBox('Nadie te debe por ahora.', 'nuevo-deben', 'Anotar un préstamo')}</section>
      ${cats.length ? `<section><div class="h"><h2>En qué se ha ido</h2><button class="lnk" data-a="ir" data-v="mov">Ver movimientos</button></div>${barras(cats)}</section>` : ''}</main>`;
  },
  mov() {
    const ms = S.mov.filter(m => mesDe(m.fecha) === mesVisto).sort((a, b) => a.fecha < b.fecha ? 1 : a.fecha > b.fecha ? -1 : 0);
    const g = ms.filter(m => m.t === 'g'), i = ms.filter(m => m.t === 'i');
    const grupos = []; for (const m of ms) { if (grupos.at(-1)?.[0].fecha === m.fecha) grupos.at(-1).push(m); else grupos.push([m]); }
    const tarj = Object.fromEntries(S.deudas.map(d => [d.id, d.nombre]));
    return cab('Movimientos') + `<main class="movs"><div><div class="month"><button data-a="mes" data-n="-1" aria-label="Mes anterior">‹</button><b>${nomMes(mesVisto)}</b><button data-a="mes" data-n="1" aria-label="Mes siguiente">›</button></div>
      <div class="sum"><span class="mute">Ingresos<b class="num">${$$(suma(i, m => m.monto))}</b></span><span class="mute">Gastos<b class="num">${$$(suma(g, m => m.monto))}</b></span></div><br>
      ${grupos.length ? grupos.map(gr => `<p class="mute">${larga(gr[0].fecha)}</p><ul>${gr.map(m => `<li class="row"><button class="go" data-a="editar-mov" data-id="${m.id}"><span class="tx"><b>${esc(m.desc || m.cat)}</b><span class="mute">${esc(m.desc ? m.cat : m.t === 'g' ? 'Gasto' : 'Ingreso')}${m.con && tarj[m.con] ? ', con ' + esc(tarj[m.con]) : ''}${m.fijo ? ', fijo' : ''}</span></span><span class="amt num">${m.t === 'i' ? '+' : ''}${$$(m.monto)}</span></button></li>`).join('')}</ul><br>`).join('') : vacioBox('No hay nada anotado en este mes.', 'nuevo-mov', 'Anotar gasto o ingreso')}</div>
      <div class="side">${i.length ? `<section><div class="h"><h2>Cuánto ganas por cada cosa</h2></div>${barras(agrupar(i))}</section>` : ''}${g.length ? `<section><div class="h"><h2>Gastos por categoría</h2></div>${barras(agrupar(g))}</section>` : ''}
      ${S.fijos.length ? `<section><div class="h"><h2>Se repiten cada mes</h2></div><ul>${S.fijos.map(f => `<li class="row"><button class="go" data-a="editar-fijo" data-id="${f.id}"><span class="tx"><b>${esc(f.desc || f.cat)}</b><span class="mute">${f.t === 'i' ? 'Ingreso' : 'Gasto'}, el día ${f.dia}</span></span><span class="amt num">${$$(f.monto)}</span></button></li>`).join('')}</ul></section>` : ''}</div></main>`;
  },
  deben() {
    const l = [...S.deben].sort((a, b) => !saldo(a) - !saldo(b) || ((a.acuerdo || '9') < (b.acuerdo || '9') ? -1 : 1)), t = suma(l, saldo);
    return cab('Me deben') + `<main>${l.length ? `<div><p class="mute">En total</p><p class="total num">${$$(t)}</p></div>` : ''}<div class="cards">${l.map(p => {
      const s = saldo(p), ab = p.monto - s, tarde = s && p.acuerdo && dias(p.acuerdo) < 0;
      return `<article class="card"><div class="top"><b>${esc(p.nombre)}</b><button class="lnk" data-a="editar-deben" data-id="${p.id}">Editar</button></div>
      <div><p class="val num">${s ? $$(s) : 'Pagado'}</p><p class="mute">${ab ? `Ha abonado ${$$(ab)} de ${$$(p.monto)}` : `Desde el ${larga(p.fecha)}`}</p></div>
      ${ab ? `<div class="prog"><i data-w="${ab / p.monto * 100}"></i></div>` : ''}
      ${p.nota ? `<p>${esc(p.nota)}</p>` : ''}${s ? `<p class="${tarde ? 'red' : 'mute'}">${p.acuerdo ? `${cuando(p.acuerdo)} (${larga(p.acuerdo)})` : 'Sin fecha acordada'}</p>
      <div class="acts"><button class="pri" data-a="abono" data-id="${p.id}">Anotar abono</button><a class="btn" target="_blank" rel="noopener noreferrer" href="${esc(cobro(p, s))}">Cobrar por WhatsApp</a>${p.acuerdo ? `<button class="sec" data-a="recordar-deben" data-id="${p.id}">Recordarme</button>` : ''}</div>` : ''}</article>`;
    }).join('')}</div>${l.length ? '<div><button class="sec" data-a="nuevo-deben">Agregar persona</button></div>' : vacioBox('Anota a quién le prestaste, cuánto y para cuándo quedó. Prestar no cuenta como gasto.', 'nuevo-deben', 'Anotar un préstamo')}</main>`;
  },
  deudas() {
    const l = [...S.deudas].sort((a, b) => activa(b) - activa(a) || (a.prox < b.prox ? -1 : 1)), mes = mesDe(hoy());
    const cred = l.filter(d => d.tipo === 'credito' && d.faltan);
    return cab('Mis deudas') + `<main>${cred.length ? `<div><p class="mute">Lo que falta en cuotas de créditos</p><p class="total num">${$$(suma(cred, d => d.cuota * d.faltan))}</p></div>` : ''}<div class="cards">${l.map(d => {
      const ac = activa(d), tot = d.faltan != null ? d.faltan + d.pagos.length : 0, comp = suma(S.mov.filter(m => m.con === d.id && mesDe(m.fecha) === mes), m => m.monto);
      return `<article class="card"><div class="top"><span><b>${esc(d.nombre)}</b><br><span class="mute">${d.tipo === 'tarjeta' ? 'Tarjeta de crédito' : 'Crédito'}</span></span><button class="lnk" data-a="editar-deuda" data-id="${d.id}">Editar</button></div>
      <div><p class="val num">${ac ? $$(d.cuota) : 'Terminado'}</p>${ac ? `<p class="${dias(d.prox) < 0 ? 'red' : 'mute'}">${cuando(d.prox)} (${larga(d.prox)})</p>` : ''}</div>
      ${d.faltan != null && ac ? `<div><div class="prog"><i data-w="${d.pagos.length / tot * 100}"></i></div><p class="mute">${cuotas(d.faltan)[0].toUpperCase() + cuotas(d.faltan).slice(1)}</p></div>` : ''}
      ${comp ? `<p class="mute">Compras anotadas este mes: ${$$(comp)}</p>` : ''}
      ${ac ? `<div class="acts"><button class="pri" data-a="pagar" data-id="${d.id}">Ya pagué</button><button class="sec" data-a="recordar" data-id="${d.id}">Recordarme</button></div>` : ''}</article>`;
    }).join('')}</div>${l.length ? '<div><button class="sec" data-a="nueva-deuda">Agregar tarjeta o crédito</button></div>' : vacioBox('Agrega tus tarjetas y créditos para ver cuánto pagas, cuándo y cuántas cuotas faltan.', 'nueva-deuda', 'Agregar tarjeta o crédito')}</main>`;
  },
  opciones() {
    return cab('Copia y seguridad') + `<main class="opts"><div class="list">
      <div><h2>Copia de seguridad</h2><p>Un archivo cifrado con tu contraseña. Guárdalo en Drive o iCloud: sin ella nadie puede leerlo.</p><p class="mute">${S.cfg.copia ? `Última copia: ${larga(S.cfg.copia)}` : 'Aún no has hecho ninguna.'}</p><div class="acts"><button class="pri" data-a="copia">Hacer copia</button><button class="sec" data-a="restaurar">Abrir una copia</button></div></div>
      ${NUBE ? `<div><h2>Tu cuenta</h2><p>${esc(correo)}</p><p class="mute">${TEXTO[estado]}</p><p>Entra con el mismo correo y contraseña en cualquier celular o computador.</p><button class="sec" data-a="sinc">Sincronizar ahora</button></div>` : `<div><h2>Usar en otro dispositivo</h2><p>Haz una copia aquí, ábrela allá con la misma contraseña y sigue. Los dos no se actualizan solos: trabaja siempre desde la copia más reciente.</p></div>`}
      <div><h2>Bloqueo automático</h2><label class="f" for="bloqueo">Pedir la contraseña después de<select id="bloqueo">${[1, 5, 15, 30].map(n => `<option value="${n}" ${S.cfg.bloqueo === n ? 'selected' : ''}>${n} ${n === 1 ? 'minuto' : 'minutos'} sin usarla</option>`).join('')}</select></label></div>
      <div><h2>Contraseña</h2><p>Nadie puede recuperarla por ti. Si la olvidas, no se pueden abrir los datos ni las copias.</p><button class="sec" data-a="clave">Cambiar contraseña</button></div>
      ${visita ? '<div><h2>Modo visita</h2><p>Nada se está guardando en este equipo. ' + (NUBE ? 'Los cambios van directo a tu cuenta.' : 'Haz una copia antes de salir si cambiaste algo.') + '</p><button class="sec" data-a="salir">Salir y borrar de aquí</button></div>' : '<div><h2>Borrar de este dispositivo</h2><p>Quita los datos de SBS de este navegador. ' + (NUBE ? 'Tu cuenta y tus copias no se tocan.' : 'Tus copias no se tocan.') + '</p><button class="sec dan" data-a="borrar-todo">Borrar todo</button></div>'}</div></main>`;
  }
};
const vacioBox = (t, a, b) => `<div class="empty">${t}<button class="sec" data-a="${a}">${b}</button></div>`;
const agrupar = l => { const o = new Map(); for (const m of l) { const k = m.cat || 'Otros'; o.set(k, (o.get(k) || 0) + m.monto); } return [...o].sort((a, b) => b[1] - a[1]); };
const barras = l => `<ul class="cats">${l.map(([k, n]) => `<li><span>${esc(k)}</span><b class="num">${$$(n)}</b><span class="track"><i data-w="${n / l[0][1] * 100}"></i></span></li>`).join('')}</ul>`;
const anchos = r => r.querySelectorAll('[data-w]').forEach(e => e.style.width = e.dataset.w + '%');

function pintar() {
  if (!S) return;
  if (ponerAlDia()) guardar();
  const b = (v, t) => `<button data-a="ir" data-v="${v}" ${vista === v ? 'aria-current="page"' : ''}>${svg(v)}${t}</button>`;
  app.innerHTML = `<div class="shell">${DEMO ? '<p class="demo">Vista de muestra con datos inventados. No escribas aquí tus datos reales.</p>' : visita ? '<p class="demo">Modo visita: nada se guarda en este equipo.</p>' : ''}${V[vista]()}</div>
  <nav aria-label="Principal"><span class="brand">SBS</span>${b('inicio', 'Inicio')}${b('mov', 'Movimientos')}<button class="add" data-a="mas" aria-label="Anotar">${svg('mas')}<span>Anotar</span></button>${b('deben', 'Me deben')}${b('deudas', 'Deudas')}</nav>`;
  anchos(app);
}

/* ---------- Formularios ---------- */
const campo = (k, t, a = '', n = '') => `<label class="f" for="${k}">${t}${n ? `<small>${n}</small>` : ''}<input id="${k}" name="${k}" ${a}></label>`;
const plata = (k, t, v, n) => campo(k, t, `class="${k === 'monto' || k === 'cuota' ? 'money' : ''}" data-money inputmode="numeric" autocomplete="off" placeholder="$0" value="${v ? pesos(v) : ''}"`, n);
const dia = (k, t, v, req = 'required') => campo(k, t, `type="date" ${req} value="${v || ''}"`);
const texto = (k, t, v, a = '', n) => campo(k, t, `value="${esc(v)}" autocomplete="off" maxlength="120" ${a}`, n);
function abrir(titulo, html, boton, alGuardar, borrar) {
  sheet.innerHTML = `<form novalidate><div class="top"><h2>${titulo}</h2><button type="button" class="lnk" data-cerrar>Cerrar</button></div>${html}<p class="err" role="alert"></p>${boton ? `<button class="pri">${boton}</button>` : ''}${borrar ? '<button type="button" class="dan" data-borrar>Eliminar</button>' : ''}</form>`;
  const f = sheet.firstChild, err = f.querySelector('.err');
  f.querySelector('[data-cerrar]').onclick = () => sheet.close();
  if (borrar) f.querySelector('[data-borrar]').onclick = () => { sheet.close(); borrar(); };
  f.onsubmit = async e => {
    e.preventDefault(); err.textContent = '';
    const mal = [...f.elements].find(x => x.willValidate && !x.checkValidity());
    if (mal) { err.textContent = `Completa el campo "${mal.labels[0]?.firstChild.textContent.trim() || 'pendiente'}".`; mal.focus(); return; }
    const d = Object.fromEntries(new FormData(f)), b = f.querySelector('.pri');
    f.querySelectorAll('[data-money]').forEach(i => d[i.name] = aNum(i.value));
    b.disabled = true;
    try { const r = await alGuardar(d); if (r) { err.textContent = r; return; } sheet.close(); } catch { err.textContent = 'No se pudo completar. Inténtalo de nuevo.'; } finally { b.disabled = false; }
  };
  if (!sheet.open) sheet.showModal();
  if (matchMedia('(pointer:fine)').matches) f.querySelector('input:not([type=radio])')?.focus();
  return f;
}
sheet.addEventListener('close', () => { if (!sheet.open) sheet.innerHTML = ''; });
sheet.addEventListener('click', e => { if (e.target === sheet) sheet.close(); });
document.addEventListener('input', e => { if (e.target.matches('[data-money]')) { const n = aNum(e.target.value); e.target.value = n ? pesos(n) : ''; } });

const sinMonto = 'Escribe un valor mayor que cero.';
function formMov(m) {
  const cats = [...new Set([...GASTOS, ...S.mov.filter(x => x.t === 'g').map(x => x.cat)])];
  const fuentes = [...new Set(S.mov.filter(x => x.t === 'i').map(x => x.cat))];
  const tarj = S.deudas.filter(d => d.tipo === 'tarjeta'), t = m?.t || 'g';
  const f = abrir(m ? 'Editar movimiento' : 'Anotar movimiento', `
    <div class="seg"><label><input type="radio" name="t" value="g" ${t === 'g' ? 'checked' : ''}><span>Gasto</span></label><label><input type="radio" name="t" value="i" ${t === 'i' ? 'checked' : ''}><span>Ingreso</span></label></div>
    ${plata('monto', 'Valor', m?.monto)}
    <div data-solo="g"><label class="f" for="cat">Categoría<select id="cat" name="cat">${cats.map(c => `<option ${c === (m?.cat || 'Mercado') ? 'selected' : ''}>${esc(c)}</option>`).join('')}</select></label></div>
    <div data-solo="i">${texto('fuente', '¿De dónde viene?', m?.t === 'i' ? m.cat : '', 'list="fuentes" placeholder="Ej.: sueldo, un cliente, arriendo"')}<datalist id="fuentes">${fuentes.map(c => `<option value="${esc(c)}">`).join('')}</datalist></div>
    ${texto('desc', 'Detalle (opcional)', m?.desc)}
    ${dia('fecha', 'Fecha', m?.fecha || hoy())}
    ${tarj.length ? `<div data-solo="g"><label class="f" for="con">Pagado con<select id="con" name="con"><option value="">Efectivo, débito o transferencia</option>${tarj.map(d => `<option value="${d.id}" ${m?.con === d.id ? 'selected' : ''}>${esc(d.nombre)}</option>`).join('')}</select></label></div>` : ''}
    ${m ? '' : '<label class="chk"><input type="checkbox" name="rep">Se repite todos los meses</label>'}`, 'Guardar', d => {
    if (!d.monto) return sinMonto;
    if (d.t === 'i' && !d.fuente.trim()) return 'Escribe de dónde viene el ingreso.';
    const x = { t: d.t, monto: d.monto, cat: d.t === 'i' ? d.fuente.trim() : d.cat, desc: d.desc.trim(), fecha: d.fecha, con: d.t === 'g' ? d.con || '' : '' };
    cambiar(() => {
      if (m) return Object.assign(S.mov.find(y => y.id === m.id), x);
      const n = { id: id(), ...x };
      if (d.rep) { const { fecha: _, ...r } = x; n.fijo = id(); S.fijos.push({ id: n.fijo, ...r, dia: +d.fecha.slice(8), hecho: mesDe(d.fecha) }); }
      S.mov.push(n);
    }, m ? 'Cambio guardado' : d.t === 'g' ? 'Gasto anotado' : 'Ingreso anotado');
  }, m && (() => cambiar(() => {
    S.mov = S.mov.filter(y => y.id !== m.id);
    // Si era el último pago de una deuda, la cuota vuelve a quedar pendiente.
    const q = S.deudas.find(y => y.pagos.at(-1)?.mov === m.id); if (q) devolver(q);
  }, 'Movimiento eliminado')));
  const ver = () => { const v = f.elements.t.value; f.querySelectorAll('[data-solo]').forEach(e => e.hidden = e.dataset.solo !== v); };
  f.addEventListener('change', ver); ver();
}
function formFijo(x) {
  abrir(esc(x.desc || x.cat), `${plata('monto', 'Valor de cada mes', x.monto)}${campo('dia', 'Día del mes', `type="number" inputmode="numeric" min="1" max="31" required value="${x.dia}"`)}<p class="mute">El cambio aplica desde la próxima vez. Al eliminarlo deja de repetirse, y lo ya anotado se conserva.</p>`, 'Guardar', d => {
    if (!d.monto) return sinMonto;
    cambiar(() => Object.assign(S.fijos.find(y => y.id === x.id), { monto: d.monto, dia: +d.dia }), 'Cambio guardado');
  }, () => cambiar(() => S.fijos = S.fijos.filter(y => y.id !== x.id), 'Ya no se repite'));
}
function formDeben(p) {
  abrir(p ? 'Editar préstamo' : '¿Quién te debe?', `${texto('nombre', 'Nombre', p?.nombre, 'required')}${plata('monto', 'Cuánto le prestaste', p?.monto)}<div class="two">${dia('fecha', 'Desde', p?.fecha || hoy())}${dia('acuerdo', 'Quedó de pagar', p?.acuerdo, '')}</div>${campo('tel', 'WhatsApp (opcional)', `type="tel" inputmode="tel" autocomplete="off" value="${esc(p?.tel)}"`)}${texto('nota', 'Nota (opcional)', p?.nota)}`, 'Guardar', d => {
    if (!d.monto) return sinMonto;
    const x = { nombre: d.nombre.trim(), monto: d.monto, fecha: d.fecha, acuerdo: d.acuerdo, tel: d.tel.trim(), nota: d.nota.trim() };
    if (!x.nombre) return 'Escribe el nombre.';
    cambiar(() => p ? Object.assign(S.deben.find(y => y.id === p.id), x) : S.deben.push({ id: id(), ...x, abonos: [] }), 'Guardado');
  }, p && (() => cambiar(() => S.deben = S.deben.filter(y => y.id !== p.id), 'Eliminado')));
}
function formAbono(p) {
  const s = saldo(p);
  abrir(`Abono de ${esc(p.nombre)}`, `${plata('monto', 'Cuánto te pagó', s, `Te debe ${pesos(s)}. Cambia el valor si fue solo una parte.`)}${dia('fecha', 'Fecha', hoy())}<p class="mute">No cuenta como ingreso: es plata tuya que vuelve.</p>`, 'Guardar abono', d => {
    if (!d.monto) return sinMonto;
    if (d.monto > s) return `Es más de lo que te debe (${pesos(s)}).`;
    cambiar(() => S.deben.find(y => y.id === p.id).abonos.push({ id: id(), monto: d.monto, fecha: d.fecha }), d.monto === s ? `${p.nombre} quedó a paz y salvo` : 'Abono anotado');
  });
}
function formDeuda(x) {
  const t = x?.tipo || 'credito';
  const f = abrir(x ? 'Editar deuda' : 'Tarjeta o crédito', `<div class="seg"><label><input type="radio" name="tipo" value="credito" ${t === 'credito' ? 'checked' : ''}><span>Crédito</span></label><label><input type="radio" name="tipo" value="tarjeta" ${t === 'tarjeta' ? 'checked' : ''}><span>Tarjeta</span></label></div>
    ${texto('nombre', 'Nombre', x?.nombre, 'required placeholder="Ej.: crédito de la moto"')}${plata('cuota', 'Valor del próximo pago', x?.cuota)}
    ${dia('prox', 'Fecha del próximo pago', x?.prox)}
    ${campo('faltan', 'Cuotas que faltan', `type="number" inputmode="numeric" min="0" max="600" step="1" value="${x?.faltan ?? ''}"`, 'Cuenta también la próxima. En una tarjeta puedes dejarlo vacío.')}
    <label class="chk" data-solo="tarjeta"><input type="checkbox" name="anoto" ${x?.contar ? '' : 'checked'}><span>Anoto en SBS las compras de esta tarjeta, así que no vuelvas a restar el pago</span></label>`, 'Guardar', d => {
    if (!d.nombre.trim()) return 'Escribe el nombre.';
    if (!d.cuota) return sinMonto;
    if (d.tipo === 'credito' && d.faltan === '') return 'Escribe cuántas cuotas faltan.';
    const n = { tipo: d.tipo, nombre: d.nombre.trim(), cuota: d.cuota, prox: d.prox, faltan: d.faltan === '' ? null : +d.faltan, contar: d.tipo === 'tarjeta' && !d.anoto };
    n.dia = x && x.prox === d.prox ? x.dia : +d.prox.slice(8);
    cambiar(() => x ? Object.assign(S.deudas.find(y => y.id === x.id), n) : S.deudas.push({ id: id(), ...n, pagos: [] }), 'Guardado');
  }, x && (() => cambiar(() => S.deudas = S.deudas.filter(y => y.id !== x.id), 'Eliminado')));
  const ver = () => f.querySelector('[data-solo]').hidden = f.elements.tipo.value !== 'tarjeta';
  f.addEventListener('change', ver); ver();
}
function devolver(d) { const p = d.pagos.pop(); if (d.faltan != null) d.faltan++; d.prox = p.prox; d.cuota = p.cuota; }
function formPagar(x) {
  const sig = diaEn(masMes(mesDe(x.prox), 1), x.dia), t = x.tipo === 'tarjeta';
  abrir(`Pagar ${esc(x.nombre)}`, `${plata('monto', 'Cuánto pagaste', x.cuota)}${dia('fecha', 'Fecha del pago', hoy())}${t ? plata('sigue', `Próximo pago, ${larga(sig)}`, x.cuota, 'Si aún no llega el extracto, déjalo así y lo cambias después.') : ''}
    <p class="mute">${x.faltan === 1 ? 'Es la última cuota.' : `${x.faltan != null ? `Después de este pago ${cuotas(x.faltan - 1)}. ` : ''}El siguiente queda para el ${larga(sig)}.`} ${cuenta(x) ? 'Se anota también como gasto.' : 'No se anota como gasto, porque ya contaste las compras.'}</p>`, 'Ya pagué', d => {
    if (!d.monto) return sinMonto;
    cambiar(() => {
      const q = S.deudas.find(y => y.id === x.id), p = { fecha: d.fecha, monto: d.monto, prox: q.prox, cuota: q.cuota };
      if (cuenta(q)) { p.mov = id(); S.mov.push({ id: p.mov, t: 'g', monto: d.monto, cat: 'Créditos', desc: `Pago ${q.nombre}`, fecha: d.fecha, con: '' }); }
      q.pagos.push(p); q.prox = sig; if (q.faltan != null) q.faltan--; if (t && d.sigue) q.cuota = d.sigue;
    }, x.faltan === 1 ? `Terminaste de pagar ${x.nombre}` : 'Pago anotado');
  });
}
function cobro(p, s) {
  let n = (p.tel || '').replace(/\D/g, ''); if (n.length === 10 && n[0] === '3') n = '57' + n;
  return `https://wa.me/${n}?text=${encodeURIComponent(`Hola ${p.nombre}, ¿cómo estás? Te escribo para recordarte lo que tenemos pendiente: ${pesos(s)}${p.acuerdo ? `, que habíamos acordado para el ${larga(p.acuerdo)}` : ''}. ¿Cuándo me puedes ayudar con eso? Gracias.`)}`;
}

/* ---------- Recordatorios: eventos para el calendario del celular ---------- */
function eventosDeuda(d) {
  const r = []; let f = d.prox;
  for (let i = 0; i < Math.min(d.faltan ?? 12, 12); i++) {
    r.push({ uid: `${d.id}-${f}`, fecha: f, t: `Pagar ${d.nombre}${d.tipo === 'credito' ? `: ${pesos(d.cuota)}` : i ? '' : `: ${pesos(d.cuota)}`}${d.faltan != null ? ` (${cuotas(d.faltan - i)})` : ''}` });
    f = diaEn(masMes(mesDe(f), 1), d.dia);
  }
  return r;
}
function ics(evs) {
  const lim = s => s.replace(/[\\;,]/g, '\\$&').replace(/\n/g, '\\n'), sello = new Date().toISOString().replace(/[-:]|\.\d+/g, '');
  const l = ['BEGIN:VCALENDAR', 'VERSION:2.0', 'PRODID:-//SBS//ES', 'CALSCALE:GREGORIAN', 'METHOD:PUBLISH'];
  for (const e of evs) {
    const d = e.fecha.replace(/-/g, '');
    l.push('BEGIN:VEVENT', `UID:${e.uid}@sbs`, `DTSTAMP:${sello}`, `DTSTART:${d}T090000`, `DTEND:${d}T093000`, `SUMMARY:${lim(e.t)}`);
    for (const x of ['-P1D', 'PT0S']) l.push('BEGIN:VALARM', 'ACTION:DISPLAY', `TRIGGER:${x}`, `DESCRIPTION:${lim(e.t)}`, 'END:VALARM');
    l.push('END:VEVENT');
  }
  l.push('END:VCALENDAR');
  return l.map(s => [...s].reduce((a, c, i) => a + (i && i % 36 === 0 ? '\r\n ' : '') + c, '')).join('\r\n') + '\r\n';
}
function formRecordar(evs, regla) {
  const e = evs[0], d = e.fecha.replace(/-/g, '');
  const g = `https://calendar.google.com/calendar/render?action=TEMPLATE&text=${encodeURIComponent(regla ? e.t.replace(/ \(te falta.*\)$/, '') : e.t)}&dates=${d}T090000/${d}T093000${regla ? '&recur=' + encodeURIComponent(regla) : ''}`;
  const f = abrir('Recordarme en el calendario', `<p><b>${esc(e.t)}</b><br><span class="mute">${larga(e.fecha)} a las 9 a. m., con aviso un día antes${evs.length > 1 ? `. Van ${evs.length} pagos` : ''}.</span></p><div class="pick"><button type="button" data-ics>Calendario del celular<small>Descarga los avisos; ábrelos y toca "Agregar todos"</small></button><a class="btn" target="_blank" rel="noopener noreferrer" href="${esc(g)}">Abrir en Google Calendar</a></div><p class="mute">Tu calendario verá el nombre y el valor. Si después cambias la fecha o la cuota aquí, vuelve a agregarlo.</p>`);
  f.querySelector('[data-ics]').onclick = () => entregar(new File([ics(evs)], 'sbs-recordatorio.ics', { type: 'text/calendar' }), false);
}

/* ---------- Copias ---------- */
const AJENO = '<label class="chk"><input type="checkbox" name="visita"><span>Este equipo no es mío: no guardar nada aquí</span></label>';
async function entregar(file, compartir) {
  if (DEMO) { aviso('En la vista de muestra no se descargan archivos.'); return false; }
  if (compartir && matchMedia('(pointer:coarse)').matches && navigator.canShare?.({ files: [file] })) {
    try { await navigator.share({ files: [file] }); return true; } catch (e) { if (e.name === 'AbortError') return false; }
  }
  const a = document.createElement('a'); a.href = URL.createObjectURL(file); a.download = file.name;
  document.body.append(a); a.click(); a.remove(); setTimeout(() => URL.revokeObjectURL(a.href), 60000);
  return true;
}
async function hacerCopia() {
  if (DEMO) return entregar();
  const b = await cifrar({ ...S, cfg: { ...S.cfg, copia: hoy() } }, ses);
  if (!await entregar(new File([JSON.stringify(b)], `SBS-copia-${hoy()}.json`, { type: 'application/json' }), true)) return;
  cambiar(() => S.cfg.copia = hoy()); sinCopiar = false; aviso('Copia lista. Revisa que quedó guardada en Drive o iCloud.');
}
function formAbrirCopia(primera) {
  if (DEMO) return aviso('En la vista de muestra no se abren copias.');
  abrir('Abrir una copia', `<label class="f" for="archivo">Archivo de la copia<input id="archivo" name="archivo" type="file" required></label>${campo('clave', 'Contraseña de esa copia', 'type="password" autocomplete="current-password" required')}
    ${primera ? AJENO : `<p class="red">Reemplaza todo lo que tienes ahora${NUBE ? ', en todos tus dispositivos' : ''}.</p>`}`, 'Abrir copia', async d => {
    if (d.archivo.size > 2e7) return 'Ese archivo no es una copia de SBS.';
    let r, b; try { b = JSON.parse(await d.archivo.text()); } catch { return 'Ese archivo no es una copia de SBS.'; }
    try { r = await abrirBoveda(b, d.clave); } catch (e) { return e.message === 'formato' ? 'Ese archivo no es una copia de SBS.' : 'La contraseña no abre esta copia, o el archivo está dañado.'; }
    if (!primera) { cambiar(() => { for (const l of LISTAS) S[l] = r.datos[l]; }, 'Copia abierta'); return; }
    visita = !!d.visita;
    entrar(r); await guardar(); sinCopiar = false; aviso('Copia abierta');
  });
}

/* ---------- Entrada y bloqueo ---------- */
const instalada = () => matchMedia('(display-mode:standalone)').matches || navigator.standalone;
function entrar(r) { S = r.datos; ses = r.ses; S.cfg = { bloqueo: 5, copia: null, ...S.cfg }; vista = 'inicio'; mesVisto = mesDe(hoy()); ultimo = Date.now(); pintar(); scrollTo(0, 0); if (!visita) navigator.storage?.persist?.().catch(() => {}); }
function pantallaClave() {
  if (NUBE || DEMO) return pantallaCuenta(false);
  sheet.close(); sheet.innerHTML = ''; toastEl.textContent = '';
  const nueva = !leer(), movil = matchMedia('(pointer:coarse)').matches;
  app.innerHTML = `<div class="lock"><form novalidate><div class="logo">SBS</div>
    ${nueva ? `<h1>Crea tu contraseña</h1><p>Con ella se cifra todo lo que anotes. Nadie puede recuperarla: guárdala en tu gestor de contraseñas.</p>${movil && !instalada() ? '<p class="tip">Instálala antes de empezar: en el menú de compartir (iPhone) o de tres puntos (Android), toca "Agregar a inicio" y ábrela desde el ícono.</p>' : ''}` : ''}
    <input type="text" name="u" value="SBS" autocomplete="username" hidden>
    <label class="f" for="c1">Contraseña<input id="c1" name="c1" type="password" autocomplete="${nueva ? 'new-password' : 'current-password'}" ${nueva ? 'placeholder="Mínimo 10 caracteres"' : ''}></label>
    ${nueva ? '<label class="f" for="c2">Repítela<input id="c2" name="c2" type="password" autocomplete="new-password"></label>' : ''}
    <p class="err" role="alert"></p><button class="pri">${nueva ? 'Empezar' : 'Abrir'}</button>
    ${nueva ? '<button type="button" class="lnk" data-a="abrir-copia">Ya tengo una copia de seguridad</button>' : ''}</form></div>`;
  const f = app.querySelector('form'), err = f.querySelector('.err'), b = f.querySelector('.pri');
  f.onsubmit = async e => {
    e.preventDefault(); err.textContent = '';
    const c = f.elements.c1.value;
    if (nueva) { const m = malaClave(c, f.elements.c2.value); if (m) { err.textContent = m; return; } }
    b.disabled = true; b.textContent = 'Abriendo…';
    try {
      if (nueva) { entrar({ datos: vacio(), ses: await nuevaSesion(c) }); await guardar(); } else { await cola; entrar(await abrirBoveda(leer(), c)); }
    } catch { err.textContent = nueva ? 'Este navegador no permite cifrar los datos. Prueba con Chrome o Safari actualizado.' : 'La contraseña no es correcta.'; b.disabled = false; b.textContent = nueva ? 'Empezar' : 'Abrir'; f.elements.c1.select(); }
  };
  if (!movil) f.elements.c1.focus();
}
const malaClave = (a, b) => a.length < 10 ? 'Usa al menos 10 caracteres. Una frase corta funciona bien.' : /^(\d+|(.)\2+)$/.test(a) ? 'Usa también letras: solo números se adivina fácil.' : a !== b ? 'Las dos contraseñas no coinciden.' : '';
async function entrarCuenta(c, clave, ajeno) {
  const s = await nuevaSesion(clave, c); visita = false;
  const loc = ajeno ? null : leer(), mia = loc?.correo === c;
  if (mia) {
    let datos; try { datos = await descifrar(loc, s); } catch { /* La contraseña pudo cambiar en otro dispositivo. */ }
    if (datos) { correo = c; pend = !!loc.pend; entrar({ datos, ses: s }); sincronizar(); return; }
  }
  const t = await ingresar(c, s), r = await bajar(t);
  let datos = vacio();
  if (r) try { datos = await abrirRemota(r, s); } catch { throw new Fallo('ILEGIBLE'); }
  if (loc?.pend) {
    if (!mia) throw new Fallo('OTRA');
    localStorage.setItem(VIEJA, JSON.stringify(loc));
  }
  visita = ajeno; correo = c; token = t; visto = r?.hora; pend = !r; estado = r ? 'listo' : '';
  entrar({ datos, ses: s }); await escribir(); if (!r) await sincronizar();
}
async function crearCuenta(c, clave) {
  const s = await nuevaSesion(clave, c), t = ficha(await cuentaApi('signUp', { email: c, password: s.acceso }));
  visita = false; correo = c; token = t; pend = true;
  entrar({ datos: vacio(), ses: s }); await escribir(); await sincronizar();
}
function pantallaCuenta(crear) {
  sheet.close(); sheet.innerHTML = ''; toastEl.textContent = '';
  const movil = matchMedia('(pointer:coarse)').matches, c0 = DEMO ? 'tu@correo.com' : leer()?.correo || '';
  app.innerHTML = `<div class="lock"><form novalidate><div class="logo">SBS</div><h1>${crear ? 'Crea tu cuenta' : 'Entra a tu cuenta'}</h1>
    ${crear ? '<p>Nadie puede recuperar tu contraseña ni leer tus datos sin ella. Guárdala en tu gestor de contraseñas.</p>' : ''}
    ${DEMO ? '<p class="tip">Es una muestra: toca Entrar, no hace falta escribir nada.</p>' : ''}
    <label class="f" for="correo">Correo<input id="correo" name="correo" type="email" inputmode="email" autocomplete="username" autocapitalize="none" spellcheck="false" ${DEMO ? 'readonly' : ''} value="${esc(c0)}"></label>
    ${DEMO ? '' : `<label class="f" for="c1">Contraseña<input id="c1" name="c1" type="password" autocomplete="${crear ? 'new-password' : 'current-password'}" ${crear ? 'placeholder="Mínimo 10 caracteres"' : ''}></label>`}
    ${crear ? '<label class="f" for="c2">Repítela<input id="c2" name="c2" type="password" autocomplete="new-password"></label>' : DEMO ? '' : AJENO}
    <p class="err" role="alert"></p><button class="pri">${crear ? 'Crear cuenta' : 'Entrar'}</button>
    ${NUBE?.registro ? `<button type="button" class="lnk" data-a="${crear ? 'a-entrar' : 'a-crear'}">${crear ? 'Ya tengo cuenta' : 'Crear mi cuenta'}</button>` : ''}</form></div>`;
  const f = app.querySelector('form'), err = f.querySelector('.err'), b = f.querySelector('.pri'), e1 = f.elements;
  f.onsubmit = async e => {
    e.preventDefault(); err.textContent = '';
    if (DEMO) return entrar({ datos: { ...vacio(), ...DEMO({ hoy, masDias, mesDe, masMes, diaEn }) }, ses: null });
    const c = e1.correo.value.trim().toLowerCase(), k = e1.c1.value, txt = b.textContent;
    const m = !/^\S+@\S+\.\S+$/.test(c) ? 'Escribe tu correo completo.' : crear ? malaClave(k, e1.c2.value) : k ? '' : 'Escribe tu contraseña.';
    if (m) { err.textContent = m; return; }
    b.disabled = true; b.textContent = 'Un momento…';
    try { await (crear ? crearCuenta(c, k) : entrarCuenta(c, k, e1.visita.checked)); } catch (x) {
      err.textContent = MALA.includes(x.codigo) ? 'El correo o la contraseña no son correctos.' : x.codigo === 'ILEGIBLE' ? 'Entraste, pero esta contraseña no abre tus datos.' : x.codigo === 'OTRA' ? 'Este dispositivo tiene cambios sin subir de otra cuenta. Entra primero con ella.' : ERRORES[x.codigo] || 'No se pudo entrar. Inténtalo de nuevo.';
      b.disabled = false; b.textContent = txt;
    }
  };
  if (!movil && !DEMO) (c0 ? e1.c1 : e1.correo).focus();
}
function formRecuperar() {
  abrir('Recuperar cambios', `${campo('clave', 'Tu contraseña anterior', 'type="password" autocomplete="off" required')}<p class="mute">Se unen con lo que ya tienes. Si no los necesitas, elimínalos.</p>`, 'Recuperar', async d => {
    let r; try { r = await abrirBoveda(JSON.parse(localStorage.getItem(VIEJA)), d.clave); } catch { return 'Esa contraseña no los abre.'; }
    S = unir(S, r.datos); localStorage.removeItem(VIEJA); pintar(); guardar(); aviso('Cambios recuperados');
  }, () => { localStorage.removeItem(VIEJA); pintar(); });
}
function bloquear() { if (!S || DEMO) return; S = null; ses = null; token = null; visto = undefined; estado = ''; clearTimeout(tSinc); if (NUBE && visita) { visita = false; enMemoria = null; } pantallaClave(); }
function formClave() {
  if (DEMO) return aviso('En la vista de muestra no hay contraseña.');
  abrir('Cambiar contraseña', `${campo('actual', 'Contraseña actual', 'type="password" autocomplete="current-password" required')}${campo('n1', 'Nueva contraseña', 'type="password" autocomplete="new-password" required', 'Mínimo 10 caracteres')}${campo('n2', 'Repite la nueva', 'type="password" autocomplete="new-password" required')}<p class="mute">Las copias que ya hiciste siguen abriendo con la anterior. Haz una nueva al terminar.</p>`, 'Cambiar', async d => {
    const m = malaClave(d.n1, d.n2); if (m) return m;
    await cola; try { await abrirBoveda(leer(), d.actual); } catch { return 'La contraseña actual no es correcta.'; }
    if (NUBE) {
      await sincronizar(); if (!S) return;
      if (estado !== 'listo') return 'Necesitas conexión para cambiarla. Inténtalo de nuevo en un momento.';
      const vieja = ses, n = await nuevaSesion(d.n1, correo);
      // Sube primero los datos con las dos contraseñas: si algo se corta, cualquiera de las dos los abre.
      cambiando = true;
      const nuevo = await cifrar(S, n), previo = await cifrar(S, vieja);
      try { visto = await subir(token, nuevo, visto, previo); token = ficha(await cuentaApi('update', { idToken: token.id, password: n.acceso })); } catch {
        cambiando = false; token = null; pend = true; rev++; await sincronizar(); return 'No se pudo cambiar. Sigue valiendo la contraseña actual.';
      }
      ses = n; cambiando = false;
    } else ses = await nuevaSesion(d.n1);
    await guardar(); aviso('Contraseña cambiada. Haz una copia nueva.');
  });
}

let ultimo = Date.now();
for (const t of ['pointerdown', 'keydown', 'scroll']) addEventListener(t, () => { if (!vencido()) ultimo = Date.now(); }, { passive: true, capture: true });
const vencido = () => S && !DEMO && Date.now() - ultimo > S.cfg.bloqueo * 60000;
setInterval(() => { if (vencido()) bloquear(); }, 5000);
document.addEventListener('visibilitychange', () => {
  // Tapa las cifras en la vista de apps abiertas.
  document.body.classList.toggle('veil', document.hidden && !DEMO);
  if (document.hidden && pend) sincronizar();
  if (!document.hidden) { if (vencido()) bloquear(); else { if (S && !sheet.open) pintar(); sincronizar(); } }
});
// Si otra pestaña guarda, esta se bloquea para no pisar los cambios.
addEventListener('storage', e => { if (e.key === LLAVE && !visita && NUBE) { if (S && e.newValue) sincronizar(); } else if (e.key === LLAVE && !visita) { if (S) { S = null; ses = null; } pantallaClave(); aviso('SBS cambió en otra pestaña. Vuelve a entrar.'); } });
addEventListener('online', () => sincronizar());
setInterval(() => { if (!document.hidden) sincronizar(); }, 45000);
addEventListener('beforeunload', e => { if (visita && (NUBE ? pend : sinCopiar)) e.preventDefault(); });

/* ---------- Acciones ---------- */
const de = (l, i) => S[l].find(x => x.id === i);
const A = {
  ir: d => { vista = d.v; pintar(); scrollTo(0, 0); }, ojo: () => { oculto = !oculto; pintar(); }, bloquear, mes: d => { mesVisto = masMes(mesVisto, +d.n); pintar(); },
  mas: () => {
    if (vista === 'deben') return formDeben(); if (vista === 'deudas') return formDeuda(); formMov();
  },
  'nuevo-mov': () => formMov(), 'editar-mov': d => formMov(de('mov', d.id)), 'editar-fijo': d => formFijo(de('fijos', d.id)),
  'nuevo-deben': () => formDeben(), 'editar-deben': d => formDeben(de('deben', d.id)), abono: d => formAbono(de('deben', d.id)),
  'nueva-deuda': () => formDeuda(), 'editar-deuda': d => formDeuda(de('deudas', d.id)), pagar: d => formPagar(de('deudas', d.id)),
  recordar: d => { const x = de('deudas', d.id), l = []; for (let k = Math.min(28, x.dia); k <= x.dia; k++) l.push(k); formRecordar(eventosDeuda(x), `RRULE:FREQ=MONTHLY;${x.dia > 28 ? `BYMONTHDAY=${l};BYSETPOS=-1;` : ''}COUNT=${x.faltan ?? 12}`); },
  'recordar-deben': d => { const p = de('deben', d.id); formRecordar([{ uid: p.id, fecha: p.acuerdo, t: `Cobrar a ${p.nombre}: ${pesos(saldo(p))}` }]); },
  copia: hacerCopia, restaurar: () => formAbrirCopia(false), 'abrir-copia': () => formAbrirCopia(true), clave: formClave,
  sinc: () => sincronizar().then(() => S && aviso(TEXTO[estado])), 'a-crear': () => pantallaCuenta(true), 'a-entrar': () => pantallaCuenta(false), recuperar: formRecuperar,
  salir: async () => { if (NUBE) await sincronizar(); if (!S) return; const s = () => { enMemoria = null; visita = false; S = ses = null; sinCopiar = false; pend = false; token = null; visto = undefined; estado = ''; pantallaClave(); }; (NUBE ? pend : sinCopiar) ? abrir('Salir sin guardar', '<p>Hay cambios que no se han subido ni están en una copia. Si sales ahora se pierden.</p>', 'Salir de todos modos', () => { s(); }) : s(); },
  'borrar-todo': () => DEMO ? aviso('En la vista de muestra no hay nada que borrar.') : abrir('Borrar todo', `<p>Se borra todo de este dispositivo y no se puede deshacer. Haz una copia antes si la necesitas.</p>${texto('ok', 'Escribe BORRAR para confirmar', '', 'required')}`, 'Borrar todo', async d => { if (d.ok.trim().toUpperCase() !== 'BORRAR') return 'Escribe BORRAR para confirmar.'; S = ses = null; await cola; localStorage.removeItem(LLAVE); localStorage.removeItem(VIEJA); token = null; visto = undefined; pend = false; estado = ''; pantallaClave(); })
};
document.addEventListener('click', e => { const b = e.target.closest('[data-a]'); if (b) A[b.dataset.a]?.(b.dataset); });
document.addEventListener('change', e => { if (e.target.id === 'bloqueo') cambiar(() => S.cfg.bloqueo = +e.target.value); });

pantallaClave();
if (!DEMO) {
  if ('serviceWorker' in navigator) navigator.serviceWorker.register('sw.js').catch(() => {});
}
}
