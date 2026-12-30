'use strict';
/* SBS: finanzas personales. Los datos se cifran aquí con la contraseña, antes de guardarse o subirse. */
{
const $ = s => document.querySelector(s);
const app = $('#app'), sheet = $('#sheet'), toastEl = $('#toast');
const DEMO = window.SBS_DEMO || null;
// Igual a la VERSION de sw.js: si no coinciden, la versión nueva no se instala.
const VERSION = 'sbs-18';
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
// Los campos internos (ids, fechas, números) nunca llevan estos signos. Se quitan por si una copia alterada los trae
// para meter código en la página. Los textos que escribes no se tocan: esos se escapan al mostrarlos.
const INTERNOS = new Set('id t tipo grupo con mov fijo fecha prox acuerdo hecho fin ini dia cada faltan monto cuota meta saldo cupo usado usadoT plan pagado m c v copia bloqueo contar fija sinPlan seguro'.split(' '));
const limpio = (k, v) => typeof v === 'string' && INTERNOS.has(k) ? v.replace(/[<>"'&`]/g, '') : v;
async function descifrar(b, s) {
  const pt = new Uint8Array(await crypto.subtle.decrypt({ name: 'AES-GCM', iv: deB64(b.iv) }, s.key, deB64(b.ct)));
  const d = JSON.parse(new TextDecoder().decode(await flujo(pt, new DecompressionStream('gzip'))), limpio);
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
let S = null, ses = null, vista = 'inicio', mesVisto = mesDe(hoy()), mesPagos = null, oculto = false;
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
const ERRORES = { PERMISSION_DENIED: 'Faltan las reglas de la base de datos en Firebase.', RED: 'No hay conexión. La primera vez en un dispositivo necesitas internet.', TOO_MANY_ATTEMPTS_TRY_LATER: 'Demasiados intentos. Espera unos minutos.', EMAIL_EXISTS: 'Ya hay una cuenta con ese correo. Entra con tu contraseña.', INVALID_EMAIL: 'Revisa el correo.', ADMIN_ONLY_OPERATION: 'Las cuentas nuevas están cerradas.', CONFIGURATION_NOT_FOUND: 'Falta activar Authentication en Firebase.', OPERATION_NOT_ALLOWED: 'Falta activar el ingreso con correo en Firebase.' };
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
// Los gastos fijos van en deudas con tipo 'gasto', y se cuentan cuando se marcan como pagados.
// Los que antes se repetían solos se pasan una vez, con un id que es igual en todos los dispositivos.
function pasarGastos() {
  const v = S.fijos.filter(f => f.t === 'g'); if (!v.length) return 0;
  for (const f of v) {
    const k = 'g-' + f.id, prox = sigFijo(f);
    if (prox && !S.borrados[k] && !S.deudas.some(d => d.id === k)) S.deudas.push({ id: k, tipo: 'gasto', nombre: f.desc || f.cat, cat: f.cat, cuota: f.monto, prox, dia: f.dia, cada: null, faltan: null, contar: true, con: f.con || '', pagos: [], m: 1 });
    S.borrados[f.id] = Date.now();
  }
  S.fijos = S.fijos.filter(f => f.t !== 'g');
  return v.length;
}
const esGasto = d => d.tipo === 'gasto';
const gastosFijos = () => S.deudas.filter(esGasto);
// Lo que pesa al mes: los que van por días se llevan a 30.
const alMes = d => !activa(d) ? 0 : d.cada ? d.cuota * 30 / d.cada : d.cuota;
const siguiente = (d, f = d.prox) => d.cada ? masDias(f, d.cada) : diaEn(masMes(mesDe(f), 1), d.dia);
// Plan por días ya pagado: desde qué fecha cuenta, su último día y cuántos quedan contando hoy.
function planDe(d) {
  const u = d.pagos.at(-1); if (!d.cada || !u || d.sinPlan) return null;
  const ini = u.ini || masDias(d.prox, -d.cada);
  return { ini, ultimo: masDias(d.prox, -1), quedan: Math.max(0, dias(d.prox)), faltaIni: Math.max(0, dias(ini)) };
}
const nDias = n => n === 1 ? '1 día' : `${n} días`;
const rango = (ini, n) => `${nDias(n)}: del ${larga(ini)} al ${larga(masDias(ini, n - 1))}. Renuevas el ${larga(masDias(ini, n))}.`;
const pagosQue = n => n === 1 ? 'falta 1 pago' : `faltan ${n} pagos`;
function ponerAlDia() {
  const h = hoy(); let n = 0;
  for (const f of S.fijos) {
    for (let m = masMes(f.hecho, 1); m <= mesDe(h) && !(f.fin && m > f.fin); m = masMes(m, 1)) {
      const d = diaEn(m, f.dia); if (d > h) break;
      const k = `${f.id}-${m}`;
      // Mismo id en todos los dispositivos, para que no se duplique.
      if (!S.borrados[k] && !S.mov.some(x => x.id === k)) S.mov.push({ id: k, t: f.t, monto: f.monto, cat: f.cat, desc: f.desc, fecha: d, con: f.con || '', fijo: f.id, c: fecha(d).getTime(), m: 1 });
      f.hecho = m; n++;
    }
  }
  return n;
}
// Próxima fecha de un movimiento fijo, o null si ya terminó. fin es el último mes, si tiene.
const sigFijo = f => { const m = masMes(f.hecho, 1); return f.fin && m > f.fin ? null : diaEn(m, f.dia); };
const nMeses = (a, b) => (+b.slice(0, 4) - +a.slice(0, 4)) * 12 + +b.slice(5) - +a.slice(5);
// Un ingreso con dos fechas al mes son dos registros con el mismo grupo.
function ingresosFijos() {
  const g = new Map(); for (const f of S.fijos) if (f.t === 'i') { const k = f.grupo || f.id; g.set(k, [...(g.get(k) || []), f]); }
  return [...g].map(([k, l]) => { l.sort((a, b) => a.dia - b.dia); const prox = l.map(sigFijo).filter(Boolean).sort()[0] || null;
    return { id: k, l, nombre: l[0].cat, desc: l[0].desc, monto: l[0].monto, mes: suma(l.filter(sigFijo), f => f.monto), prox, fin: l.every(f => f.fin) ? l.map(f => f.fin).sort().at(-1) : null, quedan: Math.max(0, ...l.map(f => f.fin ? nMeses(f.hecho, f.fin) : 0)) }; })
    .sort((a, b) => (a.prox || '9') < (b.prox || '9') ? -1 : 1);
}
const fija = d => d.fija !== false;
const totalCredito = d => d.tipo !== 'credito' || !d.faltan ? 0 : fija(d) ? d.cuota * d.faltan : d.saldo || 0;
// Gastado de la tarjeta: lo que se escribió, más las compras y menos los pagos anotados después.
const usado = d => d.usado == null ? null : Math.max(0, d.usado + suma(S.mov.filter(m => m.con === d.id && m.t === 'g' && (m.c || 0) > d.usadoT), m => m.monto) - suma(d.pagos.filter(p => (p.c || 0) > d.usadoT), p => p.monto));
const activa = d => d.faltan == null || d.faltan > 0;
const cuenta = d => d.tipo === 'credito' || d.contar;
// Pagos que vencen hasta el final del mes, con los atrasados.
function porPagar(mes) {
  const r = [], fin = mes + '-31';
  for (const d of S.deudas) if (activa(d) && d.cuota) {
    let f = d.prox, k = d.faltan ?? Infinity;
    while (f <= fin && k > 0) { r.push({ d, fecha: f, monto: d.cuota, suma: cuenta(d) }); f = siguiente(d, d.cada && f < hoy() ? hoy() : f); k--; if (d.tipo === 'tarjeta') break; }
  }
  return r;
}
// Pagos de un mes: lo que falta y lo ya pagado. Lo atrasado cuenta en el mes en curso, y un pago adelantado, en el mes en que vencía.
const mesPago = p => [mesDe(p.prox || p.fecha), mesDe(p.fecha)].sort()[1];
function pagosDelMes(mes) {
  const ya = mesDe(hoy()), falta = porPagar(mes).filter(x => { const m = mesDe(x.fecha); return m === mes || mes === ya && m < mes; }).sort((a, b) => a.fecha < b.fecha ? -1 : 1);
  const hechos = S.deudas.flatMap(d => d.pagos.filter(p => p.monto && mesPago(p) === mes).map(p => ({ d, fecha: p.fecha, monto: p.monto }))).sort((a, b) => a.fecha < b.fecha ? -1 : 1);
  const f = suma(falta, x => x.monto), p = suma(hechos, x => x.monto);
  return { falta: mes < ya ? [] : falta, hechos, porPagar: mes < ya ? 0 : f, pagado: p, total: (mes < ya ? 0 : f) + p };
}
// Al abrir muestra el mes en curso. Si ya no queda nada y el mes se está acabando, muestra el que sigue.
function mesInicial() {
  const m = mesDe(hoy()), sig = masMes(m, 1), a = pagosDelMes(m);
  return !a.porPagar && dias(sig + '-01') <= 7 && pagosDelMes(sig).total ? sig : m;
}
function resumen(mes = mesDe(hoy())) {
  const ms = S.mov.filter(m => mesDe(m.fecha) === mes);
  const ing = suma(ms.filter(m => m.t === 'i'), m => m.monto), gas = suma(ms.filter(m => m.t === 'g'), m => m.monto);
  const pend = suma(porPagar(mes).filter(x => x.suma), x => x.monto);
  const llega = suma(S.fijos.filter(f => f.t === 'i' && f.hecho < mes && sigFijo(f)), f => f.monto);
  const aho = suma(S.deben.filter(esAhorro), p => suma(p.movs.filter(x => mesDe(x.fecha) === mes), x => x.monto));
  return { ing, gas, pend, llega, aho, libre: ing - gas - pend - aho };
}
// Trabajos por cobrar: van en la misma lista que los préstamos, con su tipo, para que ninguna versión anterior los pierda al sincronizar.
const esTrabajo = p => p.tipo === 'trabajo';
// Los marranos también van ahí. movs: positivo si entra plata, negativo si sale; ini es lo que ya había.
const esAhorro = p => p.tipo === 'ahorro';
const ahorrado = p => p.ini + suma(p.movs, x => x.monto);
const marranos = () => S.deben.filter(esAhorro).sort((a, b) => a.nombre.localeCompare(b.nombre, 'es'));
const saldo = p => Math.max(0, p.monto - suma(p.abonos, a => a.monto));

/* ---------- Pantallas ---------- */
const I = {
  inicio: '<path d="M4 11l8-7 8 7v9h-5v-6H9v6H4z"/>', mov: '<path d="M7 20V5M3 9l4-4 4 4M17 4v15M13 15l4 4 4-4"/>',
  deben: '<circle cx="9" cy="8" r="4"/><path d="M2 21c0-4 3-6 7-6s7 2 7 6M17 4c4 1 4 7 0 8M19 15c2 1 3 3 3 6"/>', deudas: '<rect x="2.5" y="5" width="19" height="14" rx="3"/><path d="M2.5 10h19M6 15h4"/>',
  ingresos: '<path d="M12 3v11M7.5 9.5L12 14l4.5-4.5M4 15v3a3 3 0 003 3h10a3 3 0 003-3v-3"/>',
  gastos: '<path d="M4 10a8 8 0 0114-3.500l2 2M20 4v4.500h-4.500M20 14a8 8 0 01-14 3.500l-2-2M4 20v-4.500h4.500"/>',
  ahorros: '<path d="M3.500 12.500c0-3.800 3.500-6.500 8-6.500 1.500 0 2.900.3 4.100.8L18.500 5v3.400c.9.8 1.500 1.700 1.800 2.600h1.200v4h-1.700c-.6 1-1.400 1.700-2.300 2.300V20h-3v-1.500a14 14 0 01-5 0V20h-3v-2.900c-1.900-1.100-3-2.700-3-4.600z"/><path d="M10 9.300c1.300-.3 2.700-.3 4 0"/>',
  pendientes: '<circle cx="12" cy="12" r="9"/><path d="M12 7v5l3.5 2"/>',
  mas: '<path d="M12 5v14M5 12h14"/>', ojo: '<path d="M2 12c4-8 16-8 20 0-4 8-16 8-20 0z"/><circle cx="12" cy="12" r="3"/>', noojo: '<path d="M2 12c4-8 16-8 20 0-4 8-16 8-20 0zM4 4l16 16"/>',
  opciones: '<path d="M4 7h10M18 7h2M4 17h2M10 17h10"/><circle cx="16" cy="7" r="2"/><circle cx="8" cy="17" r="2"/>', candado: '<rect x="5" y="11" width="14" height="9" rx="2"/><path d="M8 11V8a4 4 0 018 0v3"/>'
};
const LOGO = '<svg class="marca" viewBox="0 0 663.0 570.5" role="img" aria-label="SBS"><path fill-rule="evenodd" d="M63.4 570.1C61.3 570.0 58.9 569.6 58.0 569.4C57.1 569.2 55.5 568.7 54.4 568.5C53.3 568.2 51.9 567.7 51.3 567.5C50.7 567.2 50.1 567.0 49.9 567.0C49.7 567.0 49.0 566.8 48.3 566.5C47.7 566.2 46.7 565.7 46.1 565.5C44.5 564.7 40.4 562.7 39.4 562.1C38.8 561.8 38.1 561.4 37.8 561.2C37.4 561.0 36.3 560.3 35.3 559.6C34.3 558.9 33.2 558.2 32.9 558.0C28.0 554.8 18.4 545.7 15.7 541.8C15.3 541.1 14.5 540.1 14.0 539.5C12.9 538.1 12.0 536.8 12.0 536.6C12.0 536.5 11.8 536.2 11.5 535.8C9.8 533.3 6.7 527.3 5.8 524.8C5.6 524.3 5.3 523.4 5.1 522.9C4.9 522.3 4.6 521.5 4.4 521.1C4.2 520.7 4.0 520.1 4.0 519.9C4.0 519.6 3.8 518.7 3.5 517.8C1.7 511.6 1.8 513.7 1.8 447.1C1.7 381.2 1.6 386.5 3.3 386.1C3.8 386.0 4.5 385.8 4.9 385.6C5.6 385.3 6.4 385.0 8.5 384.2C9.0 384.1 9.9 383.7 10.4 383.5C11.0 383.2 11.7 383.0 11.8 383.0C12.0 383.0 12.6 382.8 13.1 382.5C13.7 382.2 14.3 382.0 14.5 382.0C14.7 382.0 15.3 381.8 15.9 381.5C16.4 381.2 17.0 381.0 17.2 381.0C17.3 381.0 18.0 380.8 18.6 380.5C19.1 380.3 20.0 379.9 20.5 379.8C22.7 379.0 23.4 378.7 24.2 378.4C24.6 378.2 25.1 378.0 25.2 378.0C25.4 378.0 25.9 377.8 26.3 377.6C27.1 377.3 27.8 377.0 30.0 376.2C30.5 376.1 31.4 375.7 31.9 375.5C32.5 375.2 33.2 375.0 33.4 375.0C33.6 375.0 34.2 374.8 34.7 374.5C35.2 374.2 35.8 374.0 36.0 374.0C36.1 374.0 36.7 373.8 37.1 373.6C37.8 373.3 38.4 373.1 40.8 372.2C41.2 372.1 42.1 371.7 42.8 371.5C43.4 371.3 44.3 370.9 44.8 370.8C45.2 370.6 46.1 370.3 46.6 370.1C47.2 369.9 47.8 369.6 48.1 369.5C48.4 369.4 49.0 369.1 49.4 369.0C49.8 368.9 50.9 368.5 51.8 368.2C52.6 367.8 53.8 367.4 54.2 367.2C54.7 367.1 55.6 366.7 56.2 366.5C56.8 366.2 57.4 366.0 57.6 366.0C57.7 366.0 58.3 365.8 58.9 365.5C59.4 365.2 60.0 365.0 60.2 365.0C60.4 365.0 60.9 364.8 61.3 364.6C62.1 364.3 62.8 364.0 65.0 363.2C65.5 363.1 66.4 362.7 66.9 362.5C67.5 362.2 68.2 362.0 68.5 362.0C68.7 362.0 69.1 361.8 69.4 361.6C69.7 361.5 70.4 361.2 71.0 361.0C71.6 360.8 72.3 360.5 72.6 360.4C72.9 360.2 73.3 360.0 73.5 360.0C73.8 360.0 74.5 359.8 75.1 359.5C75.6 359.3 76.5 358.9 76.9 358.8C79.0 358.1 79.4 357.9 80.4 357.5C81.0 357.2 81.6 357.0 81.8 357.0C82.0 357.0 82.4 356.8 82.8 356.6C83.2 356.4 83.9 356.2 84.3 356.0C84.8 355.9 85.9 355.5 86.8 355.2C90.7 353.7 91.9 353.2 92.6 353.0C93.0 352.9 93.6 352.6 93.9 352.5C94.3 352.3 94.9 352.1 97.2 351.2C97.7 351.1 98.6 350.7 99.1 350.5C100.9 349.7 101.7 349.7 102.0 350.2C102.2 350.6 102.3 372.6 102.2 425.5C102.2 466.7 102.2 500.5 102.2 500.7C102.2 500.9 108.3 501.0 131.8 501.0C158.2 501.0 161.4 501.0 161.9 501.4L162.5 501.8L162.5 535.6C162.5 569.2 162.5 569.5 162.0 570.0C161.5 570.5 161.2 570.5 114.3 570.5C79.1 570.4 66.2 570.4 63.4 570.1ZM467.9 570.4C467.6 570.0 468.2 569.4 470.1 568.5C471.2 568.0 472.3 567.4 472.5 567.3C472.7 567.1 473.8 566.5 475.0 565.8C479.1 563.6 484.0 559.2 488.0 554.5C489.5 552.7 492.0 549.3 492.0 549.2C492.0 549.1 492.5 548.3 493.1 547.5C495.1 544.3 497.7 538.8 498.9 534.9C499.1 534.2 499.4 533.5 499.5 533.4C499.6 533.2 499.8 532.7 499.9 532.1C500.0 531.6 500.3 530.4 500.5 529.5C501.5 526.0 502.6 519.5 503.0 514.9C503.1 513.4 503.3 511.0 503.5 509.6C503.6 508.1 503.8 505.8 503.8 504.3C503.8 502.9 503.9 501.5 503.9 501.3C504.0 501.1 509.3 501.0 533.0 501.0C550.2 501.0 562.0 500.9 562.1 500.8C562.4 500.3 562.3 310.4 562.0 310.1C561.6 309.7 479.5 309.6 478.7 310.0C478.3 310.3 478.2 311.0 478.2 351.6C478.2 406.2 477.8 485.7 477.5 497.8C477.2 509.8 476.9 512.6 475.5 517.1C475.2 518.0 475.0 518.9 475.0 519.1C475.0 519.3 474.8 519.9 474.6 520.3C474.4 520.8 474.1 521.6 473.9 522.2C472.9 524.9 472.7 525.5 471.7 527.5C470.2 530.5 469.1 532.3 468.0 534.1C467.4 534.9 467.0 535.6 467.0 535.6C467.0 535.8 465.8 537.4 464.0 539.8C461.7 542.9 458.3 546.5 453.2 551.3C453.0 551.5 452.0 552.3 451.1 553.0C450.1 553.7 448.9 554.7 448.4 555.1C447.2 556.1 441.8 559.7 441.1 560.0C440.9 560.2 440.1 560.6 439.4 561.0C436.5 562.7 430.3 565.6 428.8 566.0C428.1 566.2 427.5 566.4 427.4 566.5C426.7 566.9 420.2 568.8 416.5 569.5C412.5 570.3 409.8 570.3 395.0 569.9C359.7 568.9 329.3 568.8 245.2 569.7C194.6 570.3 188.5 570.3 188.3 569.8C188.2 569.6 188.2 519.9 188.2 459.4L188.4 349.4L238.2 349.3C274.9 349.3 288.2 349.3 288.4 349.5C288.7 349.8 288.8 362.2 288.8 425.9C288.8 484.7 288.8 502.0 289.0 502.2C289.5 502.6 376.3 502.6 376.7 502.2C377.2 501.7 377.1 310.4 376.7 310.0C376.4 309.8 334.8 309.7 219.5 309.7C52.4 309.6 60.9 309.7 56.6 308.5C52.3 307.2 50.8 306.7 48.1 305.5C47.6 305.3 46.8 304.9 46.5 304.8C46.2 304.6 45.4 304.2 44.9 303.9C44.3 303.6 43.3 303.0 42.5 302.6C34.3 298.1 22.7 287.4 16.3 278.2C14.9 276.4 12.3 272.4 11.9 271.6C11.7 271.2 11.2 270.4 10.9 269.9C10.0 268.4 7.1 262.6 6.5 261.0C6.2 260.2 5.8 259.3 5.6 258.9C5.1 257.7 4.2 255.2 4.0 254.1C3.9 253.6 3.6 252.7 3.4 252.2C3.2 251.7 3.0 251.0 3.0 250.7C3.0 250.4 2.8 249.3 2.5 248.2C2.3 247.0 1.9 244.4 1.7 242.4C1.6 240.3 1.4 238.6 1.3 238.5C1.3 238.4 1.1 234.7 1.0 230.2C0.9 225.8 0.6 219.9 0.5 217.2C0.2 210.7 0.2 178.2 0.5 169.0C0.6 164.9 0.9 156.7 1.0 150.8C1.1 144.8 1.4 138.0 1.5 135.8C1.6 133.5 1.9 126.7 2.0 120.8C2.1 114.8 2.4 108.0 2.5 105.8C2.8 101.4 3.2 84.0 3.4 66.0C3.6 51.4 3.9 47.4 5.5 42.8C5.8 42.1 6.0 41.3 6.0 41.0C6.0 40.8 6.2 40.2 6.5 39.6C6.8 39.1 7.0 38.5 7.0 38.3C7.0 38.1 7.2 37.6 7.5 37.0C7.7 36.5 8.5 35.1 9.1 33.8C10.8 30.3 11.2 29.6 12.9 27.1C16.8 21.2 22.8 14.9 28.0 11.3C30.3 9.7 32.5 8.2 33.1 8.0C33.4 7.8 34.1 7.5 34.6 7.1C35.2 6.8 35.9 6.4 36.2 6.2C38.2 5.4 39.2 4.9 39.8 4.6C41.1 4.0 46.6 2.2 49.2 1.6C51.1 1.2 55.0 0.6 58.5 0.3C63.2 -0.2 161.6 -0.1 162.1 0.4C162.6 0.9 162.7 67.1 162.2 67.7C162.0 67.9 156.6 68.0 132.2 68.0C114.4 68.0 102.5 68.1 102.4 68.2C102.1 68.8 102.2 240.1 102.6 240.3C102.7 240.4 164.4 240.5 239.5 240.5C363.2 240.5 376.3 240.5 376.6 240.1C377.1 239.6 377.2 68.8 376.7 68.3C376.3 67.9 289.5 67.9 289.0 68.3C288.8 68.5 288.8 83.8 288.8 135.3C288.8 195.6 288.7 202.0 288.4 202.4C288.0 202.7 283.1 202.8 238.2 202.8C209.0 202.8 188.5 202.7 188.4 202.5C188.1 202.0 188.2 0.4 188.6 0.2C188.7 0.1 190.7 0.1 193.0 0.1C233.8 1.4 388.2 1.7 401.5 0.5C406.1 0.1 410.8 0.1 413.5 0.6C414.8 0.8 416.5 1.1 417.2 1.2C418.0 1.4 419.1 1.6 419.8 1.8C420.4 1.9 421.7 2.3 422.6 2.5C423.6 2.8 424.7 3.1 425.1 3.3C425.5 3.4 426.3 3.7 426.9 3.9C427.4 4.1 428.2 4.4 428.7 4.6C429.1 4.8 429.6 5.0 429.7 5.0C429.9 5.0 430.4 5.2 431.0 5.5C431.5 5.7 433.2 6.6 434.8 7.4C436.4 8.2 438.1 9.0 438.6 9.3C439.0 9.6 439.7 10.0 440.0 10.2C441.1 10.7 443.4 12.3 446.2 14.3C450.4 17.2 457.1 23.5 460.5 27.6C462.6 30.1 466.0 34.6 466.0 34.8C466.0 34.9 466.5 35.7 467.0 36.6C467.6 37.4 468.3 38.4 468.5 38.8C469.2 39.9 473.0 47.7 473.0 48.1C473.0 48.2 473.2 48.8 473.5 49.3C474.1 50.7 474.7 52.7 475.0 53.9C475.1 54.4 475.4 55.3 475.6 55.8C475.8 56.3 476.0 57.0 476.0 57.3C476.0 57.6 476.2 58.6 476.4 59.4C478.5 67.3 479.2 110.6 478.5 187.5C478.1 231.2 478.1 239.8 478.7 240.2C479.0 240.4 490.1 240.5 534.0 240.5C566.4 240.5 589.6 240.6 590.6 240.8C591.6 240.9 593.0 241.0 593.8 241.0C594.6 241.0 596.4 241.2 597.7 241.5C602.7 242.6 604.9 243.1 606.4 243.5C609.3 244.4 612.4 245.5 613.8 246.0C614.5 246.3 615.6 246.7 616.1 246.9C617.5 247.4 624.9 251.1 626.2 252.0C627.3 252.7 627.7 252.9 629.2 253.8C630.1 254.2 631.5 255.2 633.2 256.5C634.0 257.1 634.9 257.7 635.2 257.9C635.6 258.2 635.9 258.4 636.0 258.5C636.1 258.6 637.4 259.7 639.0 261.0C643.6 264.9 649.0 270.6 651.8 274.7C652.4 275.6 653.3 276.9 653.8 277.6C656.2 281.0 659.4 287.7 660.5 291.8C660.8 292.8 661.3 294.4 661.5 295.2C661.8 296.1 662.0 297.3 662.0 297.8C662.0 298.3 662.2 299.6 662.4 300.7C663.0 304.1 663.0 507.3 662.4 511.2C662.0 513.9 661.5 516.1 660.6 518.8C660.4 519.4 660.1 520.2 660.0 520.7C659.9 521.1 659.6 521.7 659.4 522.0C659.2 522.3 659.0 522.8 659.0 523.0C659.0 523.3 658.2 525.1 657.7 526.0C657.6 526.2 657.0 527.3 656.5 528.4C655.2 530.9 655.1 531.1 652.8 534.6C647.0 543.5 638.4 552.2 629.3 558.6C627.9 559.6 626.3 560.7 625.6 561.0C625.4 561.1 624.6 561.6 624.0 562.0C620.7 564.1 613.1 567.5 609.4 568.5C608.3 568.8 606.8 569.2 606.0 569.4C602.4 570.4 599.9 570.5 532.5 570.5C497.1 570.5 468.0 570.4 467.9 570.4ZM562.4 202.1C562.3 201.9 562.2 171.7 562.3 135.1C562.3 98.4 562.2 68.4 562.1 68.2C562.0 68.1 550.6 68.0 533.4 68.0C510.5 68.0 504.8 67.9 504.5 67.7C504.4 67.5 504.2 65.9 504.1 64.1C504.0 62.3 503.7 60.0 503.5 58.8C503.2 57.7 503.0 56.5 503.0 56.1C503.0 54.8 501.9 50.2 500.5 45.9C500.2 45.1 500.0 44.2 500.0 43.9C500.0 43.7 499.8 43.0 499.5 42.4C499.3 41.9 498.7 40.6 498.4 39.8C498.0 38.9 497.6 37.8 497.4 37.4C497.2 37.0 496.7 35.9 496.4 35.0C496.0 34.1 495.5 33.2 495.3 33.0C495.2 32.8 495.0 32.5 495.0 32.4C495.0 31.9 491.0 25.3 489.3 23.0C488.2 21.6 487.2 20.1 487.0 19.7C486.6 19.1 480.1 11.9 479.0 10.8C478.6 10.4 477.3 9.2 476.0 8.1C474.7 7.0 473.2 5.6 472.6 5.1C471.2 3.9 469.4 2.4 467.9 1.5C465.7 0.0 461.0 0.1 533.6 0.1C576.7 0.0 600.9 0.1 602.2 0.2C607.0 0.8 609.2 1.3 613.4 2.7C615.1 3.2 615.6 3.4 617.8 4.5C618.3 4.8 618.8 5.0 619.0 5.0C619.2 5.0 620.4 5.7 623.0 7.2C623.5 7.5 624.1 7.8 624.4 8.0C624.9 8.2 625.7 8.8 628.6 10.8C629.2 11.2 629.9 11.7 630.2 11.9C630.6 12.2 631.0 12.5 631.2 12.7C631.4 12.9 632.6 13.9 634.0 15.0C639.5 19.5 646.4 27.3 651.4 34.7C652.9 36.8 657.0 43.8 657.0 44.2C657.0 44.3 657.4 45.3 658.0 46.4C659.5 49.6 660.0 50.7 660.0 51.1C660.0 51.3 660.2 51.9 660.5 52.4C660.8 52.9 661.0 53.6 661.0 53.9C661.0 54.3 661.2 54.9 661.4 55.4C661.8 56.3 662.4 59.7 662.7 62.6C663.1 66.1 662.7 164.5 662.2 164.8C661.7 165.1 659.7 165.9 658.8 166.2C658.3 166.4 657.4 166.7 656.9 166.9C656.3 167.1 655.5 167.4 655.1 167.6C654.7 167.8 654.0 168.1 653.5 168.2C651.2 169.1 650.6 169.3 650.1 169.5C649.9 169.6 649.1 169.9 648.5 170.1C645.7 171.1 645.3 171.3 644.9 171.5C644.6 171.6 643.9 171.9 643.3 172.1C642.7 172.3 641.8 172.7 641.2 172.9C640.6 173.1 639.9 173.4 639.6 173.5C639.4 173.6 638.7 173.9 638.1 174.1C637.6 174.3 636.7 174.6 636.2 174.8C635.8 174.9 634.9 175.3 634.3 175.5C633.8 175.8 633.2 176.0 633.0 176.0C632.8 176.0 632.2 176.2 631.7 176.5C631.2 176.8 630.6 177.0 630.4 177.0C630.2 177.0 629.5 177.2 628.9 177.5C627.7 178.0 625.8 178.8 624.5 179.2C624.0 179.4 623.2 179.7 622.6 179.9C622.1 180.1 621.4 180.4 621.1 180.5C620.9 180.6 620.1 180.9 619.6 181.1C619.0 181.3 618.0 181.7 617.4 181.9C616.9 182.1 616.1 182.4 615.9 182.5C615.6 182.6 614.9 182.9 614.2 183.1C611.6 184.1 611.1 184.3 610.4 184.6C610.0 184.8 609.3 185.1 608.9 185.2C606.9 185.9 606.3 186.1 605.6 186.4C604.9 186.7 604.5 186.9 602.0 187.8C601.5 187.9 600.6 188.3 599.9 188.6C597.7 189.4 596.4 189.9 595.5 190.2C595.0 190.4 594.1 190.8 593.4 191.0C592.1 191.5 590.7 192.1 588.5 192.9C587.9 193.1 587.1 193.4 586.9 193.5C586.6 193.6 585.9 193.9 585.2 194.1C582.6 195.1 582.1 195.3 581.4 195.6C581.0 195.8 580.3 196.1 579.9 196.2C577.9 196.9 577.3 197.1 576.6 197.4C576.2 197.6 575.4 197.9 574.8 198.1C574.1 198.4 573.2 198.7 572.6 198.9C572.1 199.1 571.4 199.4 571.1 199.5C570.9 199.6 570.2 199.9 569.6 200.1C569.1 200.3 567.8 200.7 566.9 201.1C563.0 202.6 562.6 202.7 562.4 202.1Z"/></svg>';
const svg = k => `<svg viewBox="0 0 24 24" aria-hidden="true">${I[k]}</svg>`;
const cab = t => `<header><h1>${t}</h1><button class="ico" data-a="ojo" aria-label="${oculto ? 'Mostrar' : 'Ocultar'} valores">${svg(oculto ? 'noojo' : 'ojo')}</button>${DEMO ? '' : `<button class="ico" data-a="bloquear" aria-label="Bloquear">${svg('candado')}</button>`}<button class="ico" data-a="ir" data-v="opciones" aria-label="Ajustes">${svg('opciones')}</button></header>`;
const cajaDia = f => `<span class="day"><b>${+f.slice(8)}</b>${MESES[+f.slice(5, 7) - 1].slice(0, 3)}</span>`;

const V = {
  inicio() {
    const r = resumen(), mes = mesDe(hoy()), pa = pagosDelMes(mes), base = Math.max(r.ing, r.gas + r.pend + Math.max(0, r.aho)) || 1;
    const w = n => Math.max(0, n / base * 100);
    mesPagos ||= mesInicial();
    const pm = pagosDelMes(mesPagos), nm = nomMes(mesPagos).split(' ')[0], lista = pm.falta.map((x, i, a) => ({ ...x, otra: a.findIndex(y => y.d === x.d) !== i }));
    // Lo que vence en los próximos 31 días y no cabe en el mes que se ve.
    const luego = mesPagos < mes ? [] : porPagar(masMes(mes, 1)).filter((x, i, a) => dias(x.fecha) <= 31 && mesDe(x.fecha) > mesPagos && !lista.some(y => y.d === x.d) && a.findIndex(y => y.d === x.d) === i).sort((a, b) => a.fecha < b.fecha ? -1 : 1);
    const tarj = mesPagos === mes ? suma(pm.falta.filter(x => !x.suma), x => x.monto) : 0;
    const filaPago = x => `<li class="row ${dias(x.fecha) < 0 ? 'late' : ''}">${cajaDia(x.fecha)}<span class="tx"><b>${esc(x.d.nombre)}</b><span class="mute">${cuando(x.fecha)}${x.d.faltan != null && !x.otra ? ', ' + (esGasto(x.d) ? pagosQue : cuotas)(x.d.faltan) : ''}</span></span><span class="amt num">${$$(x.monto)}</span>${x.otra ? '' : `<button class="${dias(x.fecha) <= 3 ? 'pri' : 'sec'}" data-a="pagar" data-id="${x.d.id}">Pagar</button>`}</li>`;
    const porFecha = (a, b) => (a.acuerdo || '9') < (b.acuerdo || '9') ? -1 : 1, trab = S.deben.filter(p => esTrabajo(p) && saldo(p)).sort(porFecha);
    const deben = S.deben.filter(p => !p.tipo && saldo(p)).sort((a, b) => (a.acuerdo || '9') < (b.acuerdo || '9') ? -1 : 1);
    const cats = agrupar(S.mov.filter(m => m.t === 'g' && mesDe(m.fecha) === mes)).slice(0, 5);
    const copiar = !DEMO && S.mov.length + S.deben.length + S.deudas.length > 3 && (!S.cfg.copia || dias(S.cfg.copia) < -14);
    return `<div class="hero">${cab(nomMes(mes)[0].toUpperCase() + nomMes(mes).slice(1))}<div class="in">
      <p class="lab">Te falta pagar este mes</p><p class="big num">${$$(pa.porPagar)}</p>${pa.total && !pa.porPagar ? '<p class="hecho">Ya pagaste todo lo de este mes.</p>' : ''}
      <p class="saldo"><span>${r.libre < 0 ? 'Has gastado más de lo que te ha entrado' : 'Te queda libre este mes'}</span><b class="libre num">${$$(Math.abs(r.libre))}</b></p>
      <div class="bar" aria-hidden="true"><i class="b1" data-w="${w(r.gas)}"></i><i class="b2" data-w="${w(r.pend)}"></i><i class="b4" data-w="${w(r.aho)}"></i><i class="b3" data-w="${w(r.libre)}"></i></div>
      <div class="legend"><span>Ingresos<b class="num">${$$(r.ing)}</b></span><span><i class="b1"></i>Gastado<b class="num">${$$(r.gas)}</b></span>${r.aho ? `<span>${r.aho > 0 ? '<i class="b4"></i>Ahorrado' : 'Sacado de ahorros'}<b class="num">${$$(Math.abs(r.aho))}</b></span>` : ''}</div>
      ${r.llega ? `<p class="note">Aún te deben llegar ${$$(r.llega)} de ingresos fijos este mes. ${r.libre + r.llega >= 0 ? `Con eso te quedarían libres ${$$(r.libre + r.llega)}.` : 'Se suman cuando llegue la fecha.'}</p>` : ''}</div></div>
    <main class="home">${NUBE && /sinred|error/.test(estado) ? `<p class="aviso">${TEXTO[estado]}</p>` : ''}${NUBE && !visita && localStorage.getItem(VIEJA) ? '<div class="warn"><span>Este dispositivo tenía cambios sin subir, hechos con tu contraseña anterior.</span><button class="sec" data-a="recuperar">Recuperar</button></div>' : ''}${copiar ? `<div class="warn"><span>${S.cfg.copia ? 'Tu última copia es de hace más de dos semanas.' : 'Todavía no tienes una copia de seguridad.'}</span><button class="sec" data-a="copia">Hacer copia</button></div>` : ''}
      <section><div class="h"><h2>Pagos del mes</h2><button class="lnk" data-a="ir" data-v="gastos">Gastos fijos</button></div>${S.deudas.length ? `<article class="card pagos"><div class="month"><button data-a="mes-pagos" data-n="-1" aria-label="Mes anterior">‹</button><b>${nomMes(mesPagos)}</b><button data-a="mes-pagos" data-n="1" aria-label="Mes siguiente">›</button></div>
        ${pm.total ? `<div><p class="mute">${pm.porPagar ? `Te falta pagar en ${nm}` : `Ya pagaste todo lo de ${nm}`}</p>${pm.porPagar ? `<p class="total num deuda">${$$(pm.porPagar)}</p>` : ''}</div><div class="prog"><i data-w="${pm.pagado / pm.total * 100}"></i></div>
        <dl><div><dt>Total de ${nm}</dt><dd class="num">${$$(pm.total)}</dd></div><div><dt>Ya pagaste</dt><dd class="num">${$$(pm.pagado)}</dd></div></dl>${tarj ? `<p class="mute">Incluye ${$$(tarj)} de tarjetas. No se restan de lo que te queda libre, porque esas compras ya están en tus gastos.</p>` : ''}` : `<p class="mute">No hay pagos en ${nm}.</p>`}</article>` : ''}
        ${lista.length ? `<ul>${lista.map(filaPago).join('')}</ul>` : ''}${pm.hechos.length ? `<details><summary>Ver lo que ya pagaste (${pm.hechos.length})</summary><ul>${pm.hechos.map(x => `<li class="row">${cajaDia(x.fecha)}<span class="tx"><b>${esc(x.d.nombre)}</b><span class="mute">Pagado</span></span><span class="amt num">${$$(x.monto)}</span></li>`).join('')}</ul></details>` : ''}
        ${luego.length ? `<h3>Después de ${nm}</h3><ul>${luego.map(filaPago).join('')}</ul>` : ''}${S.deudas.length ? '' : vacioBox('Aún no tienes pagos anotados.', 'nuevo-gasto', 'Agregar gasto fijo')}</section>
      <section><div class="h"><h2>Te deben${deben.length ? ' ' + $$(suma(deben, saldo)) : ''}</h2>${deben.length ? '<button class="lnk" data-a="ir" data-v="deben">Ver todo</button>' : ''}</div>${deben.length ? `<ul>${deben.slice(0, 4).map(p => `<li class="row"><button class="go" data-a="ir" data-v="deben"><span class="tx"><b>${esc(p.nombre)}</b><span class="mute ${p.acuerdo && dias(p.acuerdo) < 0 ? 'red' : ''}">${p.acuerdo ? cuando(p.acuerdo) : 'Sin fecha acordada'}</span></span><span class="amt num">${$$(saldo(p))}</span></button></li>`).join('')}</ul>` : vacioBox('Nadie te debe por ahora.', 'nuevo-deben', 'Anotar un préstamo')}</section>
      ${trab.length ? `<section><div class="h"><h2>Pendientes ${$$(suma(trab, saldo))}</h2><button class="lnk" data-a="ir" data-v="pendientes">Ver todo</button></div><ul>${trab.slice(0, 4).map(p => `<li class="row"><button class="go" data-a="ir" data-v="pendientes"><span class="tx"><b>${esc(p.nombre)}</b><span class="mute ${p.acuerdo && dias(p.acuerdo) < 0 ? 'red' : ''}">${p.nota ? esc(p.nota) + (p.acuerdo ? ', ' : '') : ''}${p.acuerdo ? cuando(p.acuerdo).toLowerCase() : p.nota ? '' : 'Sin fecha'}</span></span><span class="amt num">${$$(saldo(p))}</span></button></li>`).join('')}</ul></section>` : ''}
      ${marranos().length ? `<section><div class="h"><h2>Ahorros ${$$(suma(marranos(), ahorrado))}</h2><button class="lnk" data-a="ir" data-v="ahorros">Ver todo</button></div><ul>${marranos().sort((a, b) => ahorrado(b) - ahorrado(a)).slice(0, 3).map(p => `<li class="row"><button class="go" data-a="ir" data-v="ahorros"><span class="tx"><b>${esc(p.nombre)}</b>${p.meta ? `<span class="mute">${Math.floor(Math.min(1, ahorrado(p) / p.meta) * 100)} % de la meta</span>` : ''}</span><span class="amt num">${$$(ahorrado(p))}</span></button></li>`).join('')}</ul></section>` : ''}
      ${cats.length ? `<section><div class="h"><h2>En qué se ha ido</h2><button class="lnk" data-a="ir" data-v="mov">Ver movimientos</button></div>${barras(cats, 'gastos')}</section>` : ''}</main>`;
  },
  mov() {
    const ms = S.mov.filter(m => mesDe(m.fecha) === mesVisto).sort((a, b) => a.fecha < b.fecha ? 1 : a.fecha > b.fecha ? -1 : 0);
    const g = ms.filter(m => m.t === 'g'), i = ms.filter(m => m.t === 'i');
    const grupos = []; for (const m of ms) { if (grupos.at(-1)?.[0].fecha === m.fecha) grupos.at(-1).push(m); else grupos.push([m]); }
    const tarj = Object.fromEntries(S.deudas.map(d => [d.id, d.nombre]));
    return cab('Movimientos') + `<main class="movs"><div><div class="month"><button data-a="mes" data-n="-1" aria-label="Mes anterior">‹</button><b>${nomMes(mesVisto)}</b><button data-a="mes" data-n="1" aria-label="Mes siguiente">›</button></div>
      <div class="sum"><span class="mute">Ingresos<b class="num ent">${$$(suma(i, m => m.monto))}</b></span><span class="mute">Gastos<b class="num">${$$(suma(g, m => m.monto))}</b></span></div><br>
      ${grupos.length ? grupos.map(gr => `<p class="mute">${larga(gr[0].fecha)}</p><ul>${gr.map(m => `<li class="row"><button class="go" data-a="editar-mov" data-id="${m.id}"><span class="tx"><b>${esc(m.desc || m.cat)}</b><span class="mute">${esc(m.desc ? m.cat : m.t === 'g' ? 'Gasto' : 'Ingreso')}${m.con && tarj[m.con] ? ', con ' + esc(tarj[m.con]) : ''}${m.fijo ? ', fijo' : ''}</span></span><span class="amt num ${m.t === 'i' ? 'ent' : ''}">${m.t === 'i' ? '+' : '-'}${$$(m.monto)}</span></button></li>`).join('')}</ul><br>`).join('') : vacioBox('No hay nada anotado en este mes.', 'nuevo-mov', 'Anotar gasto o ingreso')}</div>
      <div class="side">${i.length ? `<section><div class="h"><h2>Cuánto ganas por cada cosa</h2></div>${barras(agrupar(i))}</section>` : ''}${g.length ? `<section><div class="h"><h2>Gastos por categoría</h2></div>${barras(agrupar(g), 'gastos')}</section>` : ''}
      </div></main>`;
  },
  deben() {
    const l = S.deben.filter(p => !p.tipo).sort((a, b) => !saldo(a) - !saldo(b) || ((a.acuerdo || '9') < (b.acuerdo || '9') ? -1 : 1)), t = suma(l, saldo);
    return cab('Me deben') + `<main>${l.length ? `<div><p class="mute">En total</p><p class="total num">${$$(t)}</p></div>` : ''}<div class="cards">${l.map(p => {
      const s = saldo(p), ab = p.monto - s, tarde = s && p.acuerdo && dias(p.acuerdo) < 0;
      return `<article class="card"><div class="top"><b>${esc(p.nombre)}</b><button class="lnk" data-a="editar-deben" data-id="${p.id}">Editar</button></div>
      <div><p class="val num">${s ? $$(s) : 'Pagado'}</p><p class="mute">${ab ? `Ha abonado ${$$(ab)} de ${$$(p.monto)}` : `Desde el ${larga(p.fecha)}`}</p></div>
      ${ab ? `<div class="prog"><i data-w="${ab / p.monto * 100}"></i></div>` : ''}
      ${p.nota ? `<p>${esc(p.nota)}</p>` : ''}${s ? `<p class="${tarde ? 'red' : 'mute'}">${p.acuerdo ? `${cuando(p.acuerdo)} (${larga(p.acuerdo)})` : 'Sin fecha acordada'}</p>
      <div class="acts"><button class="pri" data-a="abono" data-id="${p.id}">Anotar abono</button><a class="btn" target="_blank" rel="noopener noreferrer" href="${esc(cobro(p, s))}">Cobrar por WhatsApp</a>${p.acuerdo ? `<button class="sec" data-a="recordar-deben" data-id="${p.id}">Recordarme</button>` : ''}</div>` : ''}</article>`;
    }).join('')}</div>${l.length ? '<div><button class="sec" data-a="nuevo-deben">Agregar persona</button></div>' : vacioBox('Anota a quién le prestaste, cuánto y para cuándo quedó. Prestar no cuenta como gasto.', 'nuevo-deben', 'Anotar un préstamo')}</main>`;
  },
  gastos() {
    const l = gastosFijos().sort((a, b) => activa(b) - activa(a) || (a.prox < b.prox ? -1 : 1)), tarj = Object.fromEntries(S.deudas.map(d => [d.id, d.nombre]));
    return cab('Gastos fijos') + `<main>${l.length ? `<div><p class="mute">Pagas al mes${l.some(d => activa(d) && d.cada) ? ', más o menos' : ''}</p><p class="total num deuda">${$$(suma(l, alMes))}</p></div>` : ''}<div class="cards">${l.map(d => {
      const u = d.pagos.at(-1), ac = activa(d), p = planDe(d), veces = d.faltan == null ? '' : ac ? pagosQue(d.faltan) : d.cada ? 'no se renueva' : '';
      const cabeza = `<div class="top"><span><b>${esc(d.nombre)}</b><br><span class="mute">${esc(d.cat)}${d.con && tarj[d.con] ? ', con ' + esc(tarj[d.con]) : ''}</span></span><button class="lnk" data-a="editar-gasto" data-id="${d.id}">Editar</button></div>
      <div><p class="val num">${$$(d.cuota)}</p><p class="mute">${d.cada ? `Dura ${nDias(d.cada)}` : `Cada mes, el día ${d.dia}`}${veces ? ', ' + veces : ''}</p></div>`;
      const botones = (t, fuerte) => `<div class="acts"><button class="${fuerte ? 'pri' : 'sec'}" data-a="pagar" data-id="${d.id}">${t}</button>${ac ? `<button class="sec" data-a="recordar" data-id="${d.id}">Recordarme</button>` : ''}</div>`;
      // Mismo número en días y en pagos: casi siempre es una confusión. Se pregunta, no se cambia solo.
      const duda = ac && d.cada > 1 && d.faltan === d.cada && !d.seguro ? `<div class="empty">Aquí dice que te faltan ${d.faltan} pagos de ${nDias(d.cada)} cada uno. ¿Querías decir que dura ${nDias(d.cada)}?<div class="acts"><button class="pri" data-a="son-dias" data-id="${d.id}">Sí, son días</button><button class="sec" data-a="son-pagos" data-id="${d.id}">No, son pagos</button></div></div>` : '';
      if (!d.cada) return `<article class="card">${cabeza}${ac ? `<dl><div><dt>Próximo pago</dt><dd class="${dias(d.prox) < 0 ? 'red' : ''}">${larga(d.prox)}<small>${cuando(d.prox)}</small></dd></div><div><dt>Último pago</dt><dd>${u ? larga(u.fecha) : 'Ninguno aún'}</dd></div></dl>${botones('Ya pagué', true)}` : '<p>Terminado</p>'}</article>`;
      if (!p) return `<article class="card">${cabeza}${duda}<dl><div><dt>Empieza</dt><dd class="${dias(d.prox) < 0 ? 'red' : ''}">${larga(d.prox)}<small>${cuando(d.prox)}</small></dd></div><div><dt>Estado</dt><dd>Sin pagar</dd></div></dl>${botones('Ya pagué', true)}</article>`;
      return `<article class="card">${cabeza}${duda}<div><p class="${p.quedan ? 'dias' : 'dias red'}">${p.faltaIni ? `Empieza en ${nDias(p.faltaIni)}` : p.quedan ? `${p.quedan === 1 ? 'Te queda' : 'Te quedan'} ${nDias(p.quedan)}` : 'Se acabó'}</p><div class="prog"><i data-w="${p.faltaIni ? 100 : p.quedan / d.cada * 100}"></i></div></div>
      <dl><div><dt>${p.faltaIni ? 'Empieza' : 'Empezó'}</dt><dd>${larga(p.ini)}</dd></div><div><dt>Último día</dt><dd class="${p.quedan ? '' : 'red'}">${larga(p.ultimo)}</dd></div></dl>${botones('Renovar', p.quedan <= 3)}</article>`;
    }).join('')}</div>${l.length ? '<div class="pie"><button class="sec" data-a="nuevo-gasto">Agregar gasto fijo</button><p class="mute">Se anota en Movimientos cuando tocas Ya pagué. No lo anotes otra vez.</p></div>' : vacioBox('Agrega lo que pagas siempre: celular, gym, comida de tu mascota, suscripciones. Puede ser cada mes o cada ciertos días.', 'nuevo-gasto', 'Agregar gasto fijo')}</main>`;
  },
  ahorros() {
    const l = marranos();
    return cab('Ahorros') + `<main>${l.length ? `<div><p class="mute">Tienes ahorrado</p><p class="total num">${$$(suma(l, ahorrado))}</p></div>` : ''}<div class="cards">${l.map(p => {
      const s = ahorrado(p), u = [...p.movs].reverse().sort((a, b) => a.fecha < b.fecha ? 1 : a.fecha > b.fecha ? -1 : 0);
      return `<article class="card"><div class="top"><b>${esc(p.nombre)}</b><button class="lnk" data-a="editar-marrano" data-id="${p.id}">Editar</button></div>
      <div><p class="val num">${$$(s)}</p>${p.meta ? `<p class="mute">de una meta de ${$$(p.meta)}</p>` : ''}</div>
      ${p.meta ? `<div><div class="prog"><i data-w="${Math.min(100, s / p.meta * 100)}"></i></div><p class="mute">${s >= p.meta ? 'Llegaste a la meta' : `Te faltan ${$$(p.meta - s)}`}</p></div>` : ''}
      <div class="acts"><button class="pri" data-a="meter" data-id="${p.id}">Meter</button>${s ? `<button class="sec" data-a="sacar" data-id="${p.id}">Sacar</button>` : ''}</div>
      ${u.length ? `<details><summary>Ver movimientos</summary><ul>${u.slice(0, 30).map(x => `<li class="row"><button class="go" data-a="ver-ahorro" data-id="${p.id}" data-n="${x.id}"><span class="tx"><b>${esc(x.nota || (x.monto > 0 ? 'Metiste' : 'Sacaste'))}</b><span class="mute">${larga(x.fecha)}</span></span><span class="amt num">${x.monto > 0 ? '+' : ''}${$$(x.monto)}</span></button></li>`).join('')}</ul></details>` : ''}</article>`;
    }).join('')}</div>${l.length ? '<div class="pie"><button class="sec" data-a="nuevo-marrano">Agregar marrano</button><p class="mute">Lo que metes baja lo que te queda libre en el mes, y lo que sacas lo sube. No cuenta como gasto ni como ingreso.</p></div>' : vacioBox('Separa tu plata en marranos: uno para viajes, otro para emergencias, los que quieras.', 'nuevo-marrano', 'Crear mi primer marrano')}</main>`;
  },
  pendientes() {
    const l = S.deben.filter(esTrabajo).sort((a, b) => !saldo(a) - !saldo(b) || ((a.acuerdo || '9') < (b.acuerdo || '9') ? -1 : 1));
    return cab('Pendientes') + `<main>${l.length ? `<div><p class="mute">Te falta por cobrar</p><p class="total num">${$$(suma(l, saldo))}</p></div>` : ''}<div class="cards">${l.map(p => {
      const s = saldo(p), ab = p.monto - s, n = p.abonos.length, faltan = p.plan ? Math.max(0, p.plan - n) : 0;
      return `<article class="card"><div class="top"><span><b>${esc(p.nombre)}</b>${p.nota ? `<br><span class="mute">${esc(p.nota)}</span>` : ''}</span><button class="lnk" data-a="editar-trabajo" data-id="${p.id}">Editar</button></div>
      <div><p class="mute">${s ? 'Falta que te pague' : 'Ya te pagó todo'}</p><p class="val num">${$$(s || p.monto)}</p></div>
      <div><div class="prog"><i data-w="${ab / p.monto * 100}"></i></div><p class="mute">Te ha pagado ${$$(ab)} de ${$$(p.monto)}</p></div>
      ${s ? `<dl><div><dt>Pagos acordados</dt><dd>${p.plan ? `${n} de ${p.plan}<small>${faltan ? `${faltan === 1 ? 'Falta 1' : `Faltan ${faltan}, de unos ${$$(s / faltan)}`}` : 'Ya van todos, pero falta plata'}</small>` : 'Sin definir'}</dd></div><div><dt>Próximo pago</dt><dd class="${p.acuerdo && dias(p.acuerdo) < 0 ? 'red' : ''}">${p.acuerdo ? `${larga(p.acuerdo)}<small>${cuando(p.acuerdo)}</small>` : 'Sin fecha'}</dd></div></dl>` : ''}
      ${n ? `<ul>${p.abonos.map((a, i) => `<li class="row"><button class="go" data-a="ver-abono" data-id="${p.id}" data-n="${a.id}"><span class="tx"><b>Pago ${i + 1}</b><span class="mute">${larga(a.fecha)}</span></span><span class="amt num">${$$(a.monto)}</span></button></li>`).join('')}</ul>` : ''}
      ${s ? `<div class="acts"><button class="pri" data-a="pago-trabajo" data-id="${p.id}">Me pagaron</button><a class="btn" target="_blank" rel="noopener noreferrer" href="${esc(cobro(p, s))}">Cobrar por WhatsApp</a>${p.acuerdo ? `<button class="sec" data-a="recordar-deben" data-id="${p.id}">Recordarme</button>` : ''}</div>` : ''}</article>`;
    }).join('')}</div>${l.length ? '<div class="pie"><button class="sec" data-a="nuevo-trabajo">Agregar pendiente</button><p class="mute">Cada pago cuenta como ingreso el día que lo recibes. Lo que falta no se suma todavía.</p></div>' : vacioBox('Anota los trabajos que te pagan por partes: cuánto acordaron, cuánto te han dado y cuánto falta.', 'nuevo-trabajo', 'Agregar pendiente')}</main>`;
  },
  ingresos() {
    const l = ingresosFijos(), t = suma(l, g => g.mes);
    return cab('Ingresos fijos') + `<main>${l.length ? `<div><p class="mute">Recibes cada mes</p><p class="total num recibe">${$$(t)}</p></div>` : ''}<div class="cards">${l.map(g => `<article class="card"><div class="top"><span><b>${esc(g.nombre)}</b>${g.desc ? `<br><span class="mute">${esc(g.desc)}</span>` : ''}</span><button class="lnk" data-a="editar-ingreso" data-id="${g.id}">Editar</button></div>
      <div><p class="val num">${g.prox ? $$(g.monto) : 'Terminado'}</p><p class="mute">${g.l.length > 1 ? `Dos veces al mes, el ${g.l[0].dia} y el ${g.l[1].dia}` : `Cada mes, el día ${g.l[0].dia}`}</p></div>
      ${g.prox ? `<dl><div><dt>Próximo pago</dt><dd>${larga(g.prox)}</dd></div><div><dt>Duración</dt><dd>${g.fin ? `${g.quedan === 1 ? 'Queda 1 mes' : `Quedan ${g.quedan} meses`}, hasta ${nomMes(g.fin)}` : 'Tiempo indefinido'}</dd></div></dl>` : ''}</article>`).join('')}</div>
      ${l.length ? '<div class="pie"><button class="sec" data-a="nuevo-ingreso">Agregar ingreso fijo</button><p class="mute">Cada pago se anota solo en Movimientos cuando llega su fecha. No lo anotes otra vez.</p></div>' : vacioBox('Agrega tu salario o tus contratos: cuánto recibes, qué días y por cuánto tiempo. SBS los anota solos en cada fecha.', 'nuevo-ingreso', 'Agregar ingreso fijo')}</main>`;
  },
  deudas() {
    const ord = (a, b) => activa(b) - activa(a) || (a.prox < b.prox ? -1 : 1), cr = S.deudas.filter(d => d.tipo === 'credito').sort(ord), ta = S.deudas.filter(d => d.tipo === 'tarjeta').sort(ord);
    const tc = suma(cr, totalCredito), tt = suma(ta, d => usado(d) || 0), falta = ta.some(d => usado(d) == null);
    const cabeza = d => `<div class="top"><b>${esc(d.nombre)}</b><button class="lnk" data-a="editar-deuda" data-id="${d.id}">Editar</button></div>`;
    const botones = d => `<div class="acts"><button class="pri" data-a="pagar" data-id="${d.id}">Ya pagué</button><button class="sec" data-a="recordar" data-id="${d.id}">Recordarme</button></div>`;
    const vence = d => `<dd class="${dias(d.prox) < 0 ? 'red' : ''}">${larga(d.prox)}<small>${cuando(d.prox)}</small></dd>`;
    const credito = d => {
      if (!activa(d)) return `<article class="card">${cabeza(d)}<p class="val">Terminado</p></article>`;
      const n = d.pagos.length, tot = d.faltan + n;
      return `<article class="card">${cabeza(d)}<div><p class="mute">Debes en total</p><p class="val num">${$$(totalCredito(d))}</p><p class="mute">${fija(d) ? `${d.faltan} ${d.faltan === 1 ? 'cuota' : 'cuotas'} de ${$$(d.cuota)}` : 'Saldo que anotaste, la cuota varía'}</p></div>
      <div><div class="prog"><i data-w="${n / tot * 100}"></i></div><p class="mute">${cuotas(d.faltan)[0].toUpperCase() + cuotas(d.faltan).slice(1)}, terminas en ${nomMes(masMes(mesDe(d.prox), d.faltan - 1))}</p></div>
      <dl><div><dt>${fija(d) ? 'Cuota fija' : 'Próxima cuota'}</dt><dd class="num">${$$(d.cuota)}</dd></div><div><dt>Próximo pago</dt>${vence(d)}</div></dl>${botones(d)}</article>`;
    };
    const tarjeta = d => {
      const u = usado(d), libre = d.cupo ? d.cupo - (u || 0) : 0;
      return `<article class="card">${cabeza(d)}${u == null ? `<div class="empty">Falta el cupo y lo que llevas gastado.<button class="sec" data-a="editar-deuda" data-id="${d.id}">Completar</button></div>` : `<div><p class="mute">Has gastado</p><p class="val num">${$$(u)}</p>${d.cupo ? `<p class="mute">de un cupo de ${$$(d.cupo)}</p>` : ''}</div>
      ${d.cupo ? `<div><div class="prog ${u / d.cupo > .8 ? 'alto' : ''}"><i data-w="${Math.min(100, u / d.cupo * 100)}"></i></div><p class="${libre < 0 ? 'red' : 'mute'}">${libre < 0 ? `Te pasaste del cupo por ${$$(-libre)}` : `Te quedan ${$$(libre)} disponibles`}</p></div>` : ''}`}
      <dl><div><dt>Hay que pagar</dt><dd class="num pg">${$$(d.cuota)}${d.faltan ? `<small>${cuotas(d.faltan)}</small>` : ''}</dd></div>${d.cuota ? `<div><dt>Fecha de pago</dt>${vence(d)}</div>` : ''}</dl>${activa(d) && d.cuota ? botones(d) : ''}</article>`;
    };
    const sec = (t, total, l, f, a, b, vac) => `<section><div class="h"><h2>${t}</h2>${l.length ? `<b class="num">${$$(total)}</b>` : ''}</div>${l.length ? `<div class="cards">${l.map(f).join('')}</div><div class="pie"><button class="sec" data-a="${a}">${b}</button></div>` : vacioBox(vac, a, b)}</section>`;
    return cab('Mis deudas') + `<main>${cr.length + ta.length ? `<div><p class="mute">Debes en total</p><p class="total num deuda">${$$(tc + tt)}</p>${falta ? '<p class="mute">Sin contar las tarjetas a las que les falta lo gastado.</p>' : ''}</div>` : ''}
      ${sec('Créditos', tc, cr, credito, 'nuevo-credito', 'Agregar crédito', 'Agrega un crédito con su cuota y las que faltan, y verás cuánto debes en total.')}
      ${sec('Tarjetas de crédito', tt, ta, tarjeta, 'nueva-tarjeta', 'Agregar tarjeta', 'Agrega tu tarjeta con el cupo, lo que has gastado y lo que hay que pagar.')}</main>`;
  },
  opciones() {
    return cab('Ajustes') + `<main class="opts"><div class="list">
      <div><h2>Copia de seguridad</h2><p>Un archivo cifrado con tu contraseña. Guárdalo en Drive o iCloud: sin ella nadie puede leerlo.</p><p class="mute">${S.cfg.copia ? `Última copia: ${larga(S.cfg.copia)}` : 'Aún no has hecho ninguna.'}</p><div class="acts"><button class="pri" data-a="copia">Hacer copia</button><button class="sec" data-a="restaurar">Abrir una copia</button></div></div>
      ${NUBE ? `<div><h2>Tu cuenta</h2><p>${esc(correo)}</p><p class="mute">${TEXTO[estado]}</p><p>Entra con el mismo correo y contraseña en cualquier celular o computador.</p><button class="sec" data-a="sinc">Sincronizar ahora</button></div>` : `<div><h2>Usar en otro dispositivo</h2><p>Haz una copia aquí, ábrela allá con la misma contraseña y sigue. Los dos no se actualizan solos: trabaja siempre desde la copia más reciente.</p></div>`}
      <div><h2>Bloqueo automático</h2><label class="f" for="bloqueo">Pedir la contraseña después de<select id="bloqueo">${[1, 5, 15, 30].map(n => `<option value="${n}" ${S.cfg.bloqueo === n ? 'selected' : ''}>${n} ${n === 1 ? 'minuto' : 'minutos'} sin usarla</option>`).join('')}</select></label></div>
      <div><h2>Contraseña</h2><p>Nadie puede recuperarla por ti. Si la olvidas, no se pueden abrir los datos ni las copias.</p><button class="sec" data-a="clave">Cambiar contraseña</button></div>
      ${visita ? '<div><h2>Modo visita</h2><p>Nada se está guardando en este equipo. ' + (NUBE ? 'Los cambios van directo a tu cuenta.' : 'Haz una copia antes de salir si cambiaste algo.') + '</p><button class="sec" data-a="salir">Salir y borrar de aquí</button></div>' : '<div><h2>Borrar de este dispositivo</h2><p>Quita los datos de SBS de este navegador. ' + (NUBE ? 'Tu cuenta y tus copias no se tocan.' : 'Tus copias no se tocan.') + '</p><button class="sec dan" data-a="borrar-todo">Borrar todo</button></div>'}${DEMO ? '' : `<div><h2>Versión</h2><p>Tienes la ${VERSION.slice(4)}. Las nuevas llegan solas cuando abres la app con internet.</p><button class="sec" data-a="ver-version">Buscar actualización</button></div>`}</div></main>`;
  }
};
const vacioBox = (t, a, b) => `<div class="empty">${t}<button class="sec" data-a="${a}">${b}</button></div>`;
const agrupar = l => { const o = new Map(); for (const m of l) { const k = m.cat || 'Otros'; o.set(k, (o.get(k) || 0) + m.monto); } return [...o].sort((a, b) => b[1] - a[1]); };
const barras = (l, k) => `<ul class="cats ${k || ''}">${l.map(([k, n]) => `<li><span>${esc(k)}</span><b class="num">${$$(n)}</b><span class="track"><i data-w="${n / l[0][1] * 100}"></i></span></li>`).join('')}</ul>`;
const anchos = r => r.querySelectorAll('[data-w]').forEach(e => e.style.width = e.dataset.w + '%');

let vistaMenu = null;
// Difumina el borde por donde todavía hay secciones.
const bordes = t => { t.classList.toggle('izq', t.scrollLeft > 4); t.classList.toggle('der', t.scrollLeft < t.scrollWidth - t.clientWidth - 4); };
addEventListener('resize', () => { const t = app.querySelector('.tira'); if (t) bordes(t); });
function pintar() {
  if (!S) return;
  if (pasarGastos() + ponerAlDia()) guardar();
  // El menú se arma una sola vez y se conserva: si se rehiciera, un cambio que llega de otro dispositivo cortaría el deslizamiento.
  if (!app.querySelector('nav')) {
    const b = (v, t, c = '') => `<button data-a="ir" data-v="${v}" class="${c}"><span class="ic">${svg(v)}</span>${t}</button>`;
    app.innerHTML = `<div class="shell"></div>
  <nav aria-label="Principal"><span class="brand">${LOGO}</span><div class="tira">${b('inicio', 'Inicio')}${b('mov', 'Movimientos')}${b('gastos', 'Gastos fijos')}${b('ahorros', 'Ahorros')}${b('deudas', 'Deudas')}${b('ingresos', 'Ingresos')}${b('pendientes', 'Pendientes')}${b('deben', 'Me deben')}${b('opciones', 'Ajustes', 'movil')}</div></nav><button class="add" data-a="mas" aria-label="Anotar">${svg('mas')}<span>Anotar</span></button>`;
    const t = app.querySelector('.tira'); t.addEventListener('scroll', () => bordes(t), { passive: true }); vistaMenu = null;
  }
  app.querySelector('.shell').innerHTML = `${DEMO ? '<p class="demo">Vista de muestra con datos inventados. No escribas aquí tus datos reales.</p>' : visita ? '<p class="demo">Modo visita: nada se guarda en este equipo.</p>' : ''}${hayNueva && !visita ? '<div class="warn nueva"><span>Hay una versión nueva de SBS. Al actualizar te pide la contraseña otra vez.</span><button class="sec" data-a="actualizar">Actualizar</button></div>' : ''}${V[vista]()}`;
  app.querySelector('.add').hidden = vista === 'opciones';
  if (vistaMenu !== vista) {
    const t = app.querySelector('.tira'); let x;
    for (const e of t.children) if (e.dataset.v === vista) { x = e; e.setAttribute('aria-current', 'page'); } else e.removeAttribute('aria-current');
    // Deja la sección elegida en el centro de la barra.
    t.scrollTo({ left: x.offsetLeft - (t.clientWidth - x.offsetWidth) / 2, behavior: vistaMenu && !matchMedia('(prefers-reduced-motion:reduce)').matches ? 'smooth' : 'instant' });
    vistaMenu = vista; bordes(t);
  }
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
    ${m ? '' : '<label class="chk"><input type="checkbox" name="rep"><span>Se repite todos los meses</span></label>'}`, 'Guardar', d => {
    if (!d.monto) return sinMonto;
    if (d.t === 'i' && !d.fuente.trim()) return 'Escribe de dónde viene el ingreso.';
    const x = { t: d.t, monto: d.monto, cat: d.t === 'i' ? d.fuente.trim() : d.cat, desc: d.desc.trim(), fecha: d.fecha, con: d.t === 'g' ? d.con || '' : '' };
    cambiar(() => {
      if (m) { const y = S.mov.find(y => y.id === m.id); if (y.con !== x.con) x.c = Date.now();
        for (const q of S.deben) for (const a of q.abonos) if (a.mov === m.id) { a.monto = x.monto; a.fecha = x.fecha; }
        return Object.assign(y, x); }
      const n = { id: id(), ...x, c: Date.now() };
      if (d.rep && x.t === 'g') {
        const g = { id: id(), tipo: 'gasto', nombre: x.desc || x.cat, cat: x.cat, cuota: x.monto, prox: d.fecha, dia: +d.fecha.slice(8), cada: null, faltan: null, contar: true, con: x.con, pagos: [{ fecha: d.fecha, monto: x.monto, prox: d.fecha, cuota: x.monto, mov: n.id, c: n.c }] };
        do g.prox = siguiente(g); while (g.prox < hoy());
        S.deudas.push(g);
      } else if (d.rep) { const { fecha: _, ...r } = x; n.fijo = id(); S.fijos.push({ id: n.fijo, ...r, dia: +d.fecha.slice(8), hecho: mesDe(d.fecha) }); }
      S.mov.push(n);
    }, m ? 'Cambio guardado' : d.t === 'g' ? 'Gasto anotado' : 'Ingreso anotado');
  }, m && (() => cambiar(() => {
    S.mov = S.mov.filter(y => y.id !== m.id);
    // Si era el último pago de una deuda, la cuota vuelve a quedar pendiente.
    const q = S.deudas.find(y => y.pagos.at(-1)?.mov === m.id); if (q) devolver(q);
    for (const w of S.deben) for (const a of [...w.abonos]) if (a.mov === m.id) quitarPago(w, a);
  }, 'Movimiento eliminado')));
  const ver = () => { const v = f.elements.t.value; f.querySelectorAll('[data-solo]').forEach(e => e.hidden = e.dataset.solo !== v); };
  f.addEventListener('change', ver); ver();
}
function formGasto(x) {
  const cats = [...new Set([...GASTOS, ...S.mov.filter(y => y.t === 'g').map(y => y.cat), ...(x ? [x.cat] : [])])], tarj = S.deudas.filter(d => d.tipo === 'tarjeta');
  const num = (k, t, v, max, n) => campo(k, t, `type="number" inputmode="numeric" min="1" max="${max}" step="1" value="${v ?? ''}"`, n), plan = x && planDe(x), fin = !x || x.faltan == null ? '' : !x.faltan || x.faltan === 1 && !x.pagos.length ? 'una' : 'si';
  const f = abrir(x ? 'Editar gasto fijo' : 'Gasto fijo', `${texto('nombre', '¿Qué pagas?', x?.nombre, 'required placeholder="Ej.: gym, celular, comida de la mascota"')}${plata('monto', 'Cuánto pagas cada vez', x?.cuota)}
    <div class="seg"><label><input type="radio" name="modo" value="mes" ${x?.cada ? '' : 'checked'}><span>Cada mes</span></label><label><input type="radio" name="modo" value="dias" ${x?.cada ? 'checked' : ''}><span>Por días</span></label></div>
    <div data-modo="dias"><div class="grupo">${num('cada', 'Cuántos días dura', x?.cada || 30, 730)}${dia('ini', plan ? 'Empezó a contar el' : 'Empieza a contar el', plan ? plan.ini : x?.cada ? x.prox : hoy())}
      ${plan ? '' : `<label class="chk"><input type="checkbox" name="ya"><span>Ya lo pagué</span></label><div data-ya><div class="grupo">${dia('pagado', 'Cuándo lo pagaste', hoy())}<label class="chk"><input type="checkbox" name="anota" checked><span>Anotarlo como gasto. Quítalo si ya está en Movimientos</span></label></div></div>`}</div></div>
    <div data-modo="mes">${dia('prox', 'Próximo pago', x?.prox || hoy())}</div>
    <label class="f" for="dura">¿Hasta cuándo lo pagas?<select id="dura" name="dura"><option value="no">Lo sigo pagando</option><option value="una" ${fin === 'una' ? 'selected' : ''}>Solo esta vez</option><option value="si" ${fin === 'si' ? 'selected' : ''}>Un número fijo de pagos</option></select></label>
    <div data-fin>${num('faltan', 'Cuántos pagos te faltan', x?.faltan || '', 600, 'Son pagos, no días. No cuentes los que ya hiciste.')}</div>
    <label class="f" for="cat">Categoría<select id="cat" name="cat">${cats.map(c => `<option ${c === (x?.cat || 'Suscripciones') ? 'selected' : ''}>${esc(c)}</option>`).join('')}</select></label>
    ${tarj.length ? `<label class="f" for="con">Lo pagas con<select id="con" name="con"><option value="">Efectivo, débito o transferencia</option>${tarj.map(d => `<option value="${d.id}" ${x?.con === d.id ? 'selected' : ''}>${esc(d.nombre)}</option>`).join('')}</select></label>` : ''}<p class="tot" id="tot"></p>`, 'Guardar', d => {
    if (!d.nombre.trim()) return 'Escribe qué pagas.';
    if (!d.monto) return sinMonto;
    const cada = d.modo === 'dias' ? +d.cada : null;
    if (d.modo === 'dias' && !cada) return 'Escribe cuántos días dura.';
    if (d.dura === 'si' && !+d.faltan) return 'Escribe cuántos pagos faltan.';
    const paga = cada && !plan && d.ya, prox = !cada ? d.prox : plan || paga ? masDias(d.ini, cada) : d.ini, hecho = paga || (cada ? plan : x?.pagos.length);
    const n = { nombre: d.nombre.trim(), cat: d.cat, cuota: d.monto, cada, prox, dia: x && !x.cada && x.prox === prox ? x.dia : +prox.slice(8), faltan: d.dura === 'no' ? null : d.dura === 'una' ? (hecho ? 0 : 1) : +d.faltan, con: d.con ?? x?.con ?? '', sinPlan: !!cada && !plan && !paga };
    if (x && n.faltan !== x.faltan) n.seguro = d.dura === 'si';
    cambiar(() => {
      const q = x ? de('deudas', x.id) : { id: id(), tipo: 'gasto', contar: true, pagos: [] };
      if (plan && cada) q.pagos.at(-1).ini = d.ini;
      if (paga) {
        const p = { fecha: d.pagado, monto: d.monto, prox: d.ini, cuota: d.monto, ini: d.ini, c: Date.now() };
        if (d.anota) { p.mov = id(); S.mov.push({ id: p.mov, t: 'g', monto: d.monto, cat: n.cat, desc: n.nombre, con: n.con, fecha: d.pagado, c: p.c }); }
        q.pagos.push(p);
      }
      Object.assign(q, n); if (!x) S.deudas.push(q);
    }, 'Gasto fijo guardado');
  }, x && (() => cambiar(() => S.deudas = S.deudas.filter(y => y.id !== x.id), 'Eliminado. Lo ya pagado se conserva')));
  const e = f.elements, ver = () => {
    const porDias = e.modo.value === 'dias', c = +e.cada.value;
    f.querySelectorAll('[data-modo]').forEach(q => q.hidden = (q.dataset.modo === 'dias') !== porDias); f.querySelector('[data-fin]').hidden = e.dura.value !== 'si';
    if (e.ya) f.querySelector('[data-ya]').hidden = !e.ya.checked;
    const k = e.dura.value === 'si' ? +e.faltan.value : 0;
    f.querySelector('#tot').textContent = !porDias || !c || !e.ini.value ? '' : k > 1 ? `Son ${k} pagos de ${nDias(c)}: ${nDias(k * c)} en total.` : e.dura.value === 'una' ? `${nDias(c)}: del ${larga(e.ini.value)} al ${larga(masDias(e.ini.value, c - 1))}.` : rango(e.ini.value, c);
  };
  f.addEventListener('input', ver); ver();
}
function formDeben(p) {
  abrir(p ? 'Editar préstamo' : '¿Quién te debe?', `${texto('nombre', 'Nombre', p?.nombre, 'required')}${plata('monto', 'Cuánto le prestaste', p?.monto)}<div class="two">${dia('fecha', 'Desde', p?.fecha || hoy())}${dia('acuerdo', 'Quedó de pagar', p?.acuerdo, '')}</div>${campo('tel', 'WhatsApp (opcional)', `type="tel" inputmode="tel" autocomplete="off" value="${esc(p?.tel)}"`)}${texto('nota', 'Nota (opcional)', p?.nota)}`, 'Guardar', d => {
    if (!d.monto) return sinMonto;
    const x = { nombre: d.nombre.trim(), monto: d.monto, fecha: d.fecha, acuerdo: d.acuerdo, tel: d.tel.trim(), nota: d.nota.trim() };
    if (!x.nombre) return 'Escribe el nombre.';
    cambiar(() => p ? Object.assign(S.deben.find(y => y.id === p.id), x) : S.deben.push({ id: id(), ...x, abonos: [] }), 'Guardado');
  }, p && (() => cambiar(() => S.deben = S.deben.filter(y => y.id !== p.id), 'Eliminado')));
}
const avisoIngreso = '<label class="chk"><input type="checkbox" name="ing" checked><span>Anotarlo como ingreso. Quítalo si ya lo anotaste en Movimientos</span></label>';
// Registra un pago del trabajo y, si corresponde, su ingreso. Los dos quedan enlazados para no contarlo dos veces.
function anotarPago(p, monto, f, ingreso) {
  const a = { id: id(), monto, fecha: f, acuerdo: p.acuerdo };
  if (ingreso) { a.mov = id(); S.mov.push({ id: a.mov, t: 'i', monto, cat: 'Trabajos', desc: p.nota ? `${p.nota}, ${p.nombre}` : p.nombre, fecha: f, con: '', c: Date.now() }); }
  p.abonos.push(a);
}
function quitarPago(p, a) { if (p.abonos.at(-1).id === a.id) p.acuerdo = a.acuerdo || p.acuerdo; p.abonos = p.abonos.filter(y => y.id !== a.id); if (a.mov) S.mov = S.mov.filter(y => y.id !== a.mov); }
function formTrabajo(p) {
  const ya = p ? p.monto - saldo(p) : 0;
  const f = abrir(p ? 'Editar pendiente' : 'Pago pendiente', `${texto('nombre', '¿Quién te debe pagar?', p?.nombre, 'required')}${texto('nota', '¿Por qué trabajo?', p?.nota, 'placeholder="Ej.: página web"')}${plata('monto', 'Valor total acordado', p?.monto)}
    ${p ? '' : plata('pagado', 'Cuánto te ha pagado ya', 0, 'Déjalo vacío si todavía nada.') + `<div data-ya><div class="grupo">${dia('cuando', 'Cuándo te lo pagó', hoy())}${avisoIngreso}</div></div>`}
    <div class="two">${campo('plan', 'En cuántos pagos', `type="number" inputmode="numeric" min="1" max="200" step="1" value="${p?.plan ?? ''}"`)}${dia('acuerdo', 'Próximo pago', p?.acuerdo, '')}</div>
    ${campo('tel', 'WhatsApp (opcional)', `type="tel" inputmode="tel" autocomplete="off" value="${esc(p?.tel)}"`)}<p class="tot" id="tot"></p>`, 'Guardar', d => {
    if (!d.nombre.trim()) return 'Escribe quién te debe pagar.';
    if (!d.monto) return 'Escribe el valor total acordado.';
    if ((d.pagado || 0) > d.monto) return 'Lo que ya te pagó no puede ser más que el total.';
    if (p && d.monto < ya) return `Ya te pagó ${pesos(ya)}: el total no puede ser menor.`;
    const x = { nombre: d.nombre.trim(), nota: d.nota.trim(), monto: d.monto, plan: +d.plan || null, acuerdo: d.acuerdo, tel: d.tel.trim() };
    cambiar(() => {
      if (p) return Object.assign(S.deben.find(y => y.id === p.id), x);
      const n = { id: id(), tipo: 'trabajo', ...x, fecha: hoy(), abonos: [] };
      if (d.pagado) anotarPago(n, d.pagado, d.cuando, d.ing);
      S.deben.push(n);
    }, 'Guardado');
  }, p && (() => cambiar(() => S.deben = S.deben.filter(y => y.id !== p.id), 'Eliminado. Los ingresos ya anotados se conservan')));
  const e = f.elements, ver = () => {
    const g = p ? ya : aNum(e.pagado.value), s = aNum(e.monto.value) - g;
    if (!p) f.querySelector('[data-ya]').hidden = !g;
    f.querySelector('#tot').textContent = aNum(e.monto.value) && s >= 0 ? `Falta por pagar ${pesos(s)}` : '';
  };
  f.addEventListener('input', ver); ver();
}
function formPagoTrabajo(p) {
  const s = saldo(p), n = p.plan ? p.plan - p.abonos.length : 0;
  abrir(`Pago de ${esc(p.nombre)}`, `${plata('monto', 'Cuánto te pagó', n > 1 ? Math.round(s / n) : s, `Falta ${pesos(s)} en total.`)}${dia('fecha', 'Fecha', hoy())}${dia('acuerdo', 'Fecha del siguiente pago (si falta)', '', '')}${avisoIngreso}`, 'Guardar pago', d => {
    if (!d.monto) return sinMonto;
    if (d.monto > s) return `Es más de lo que falta (${pesos(s)}).`;
    cambiar(() => { const q = S.deben.find(y => y.id === p.id); anotarPago(q, d.monto, d.fecha, d.ing); q.acuerdo = d.monto < s ? d.acuerdo : ''; }, d.monto === s ? `${p.nombre} ya te pagó todo` : 'Pago anotado');
  });
}
function verAbono(p, a) {
  if (a.mov && S.mov.some(m => m.id === a.mov)) return formMov(S.mov.find(m => m.id === a.mov));
  abrir('Pago recibido', `<p><b class="num">${pesos(a.monto)}</b><br><span class="mute">${larga(a.fecha)}. No está enlazado a un ingreso en Movimientos.</span></p>`, '', null, () => cambiar(() => { const q = S.deben.find(y => y.id === p.id); quitarPago(q, a); }, 'Pago eliminado'));
}
function formMarrano(p) {
  abrir(p ? 'Editar marrano' : 'Nuevo marrano', `${texto('nombre', '¿Para qué es?', p?.nombre, 'required placeholder="Ej.: viaje, emergencias"')}${plata('ini', p ? 'Lo que ya tenías al crearlo' : 'Cuánto tienes ya ahorrado', p?.ini, 'Lo guardado de antes. No cambia lo que te queda libre.')}${plata('meta', 'Meta (opcional)', p?.meta)}${p && ahorrado(p) ? '<p class="mute">Si lo eliminas, lo que metiste este mes vuelve a tu plata libre. Para pasar la plata a otro marrano, usa Sacar.</p>' : ''}`, 'Guardar', d => {
    const nombre = d.nombre.trim(); if (!nombre) return 'Escribe para qué es.';
    if (p && ahorrado(p) - p.ini + d.ini < 0) return 'Ya sacaste más que eso de este marrano.';
    // fecha, monto y abonos quedan para que una versión anterior de la app no falle al leerlo.
    cambiar(() => p ? Object.assign(de('deben', p.id), { nombre, meta: d.meta, ini: d.ini }) : S.deben.push({ id: id(), tipo: 'ahorro', nombre, meta: d.meta, ini: d.ini, movs: [], fecha: hoy(), monto: 0, abonos: [] }), 'Guardado');
  }, p && (() => cambiar(() => S.deben = S.deben.filter(y => y.id !== p.id), 'Marrano eliminado')));
}
function formMeter(p) {
  abrir(`Meter en ${esc(p.nombre)}`, `${plata('monto', 'Cuánto', 0)}${dia('fecha', 'Fecha', hoy())}${texto('nota', 'Nota (opcional)', '')}`, 'Meter', d => {
    if (!d.monto) return sinMonto;
    cambiar(() => de('deben', p.id).movs.push({ id: id(), monto: d.monto, fecha: d.fecha, nota: d.nota.trim() }), `Ahorraste ${pesos(d.monto)}`);
  });
}
function formSacar(p) {
  const s = ahorrado(p), otros = marranos().filter(y => y.id !== p.id);
  abrir(`Sacar de ${esc(p.nombre)}`, `${plata('monto', 'Cuánto', 0, `Tienes ${pesos(s)}.`)}${otros.length ? `<label class="f" for="a">¿A dónde va?<select id="a" name="a"><option value="">A mi plata libre</option>${otros.map(y => `<option value="${y.id}">Al marrano ${esc(y.nombre)}</option>`).join('')}</select></label>` : ''}${dia('fecha', 'Fecha', hoy())}${texto('nota', 'Nota (opcional)', '')}<p class="mute">Si es para gastarla, anota también el gasto en Movimientos.</p>`, 'Sacar', d => {
    if (!d.monto) return sinMonto;
    if (d.monto > s) return `Es más de lo que tienes ahí (${pesos(s)}).`;
    cambiar(() => {
      const o = d.a && de('deben', d.a), nota = d.nota.trim();
      de('deben', p.id).movs.push({ id: id(), monto: -d.monto, fecha: d.fecha, nota: nota || (o ? `Pasaste a ${o.nombre}` : '') });
      if (o) o.movs.push({ id: id(), monto: d.monto, fecha: d.fecha, nota: nota || `Vino de ${p.nombre}` });
    }, d.a ? 'Plata pasada' : `Sacaste ${pesos(d.monto)}`);
  });
}
function verAhorro(p, x) {
  abrir(esc(p.nombre), `<p><b class="num">${x.monto > 0 ? '+' : ''}${pesos(x.monto)}</b><br><span class="mute">${larga(x.fecha)}${x.nota ? `. ${esc(x.nota)}` : ''}</span></p>${ahorrado(p) - x.monto < 0 ? '<p class="mute">No se puede eliminar: ya sacaste parte de esta plata.</p>' : ''}`, '', null, ahorrado(p) - x.monto < 0 ? null : () => cambiar(() => { const q = de('deben', p.id); q.movs = q.movs.filter(y => y.id !== x.id); }, 'Movimiento eliminado'));
}
function formAbono(p) {
  const s = saldo(p);
  abrir(`Abono de ${esc(p.nombre)}`, `${plata('monto', 'Cuánto te pagó', s, `Te debe ${pesos(s)}. Cambia el valor si fue solo una parte.`)}${dia('fecha', 'Fecha', hoy())}<p class="mute">No cuenta como ingreso: es plata tuya que vuelve.</p>`, 'Guardar abono', d => {
    if (!d.monto) return sinMonto;
    if (d.monto > s) return `Es más de lo que te debe (${pesos(s)}).`;
    cambiar(() => S.deben.find(y => y.id === p.id).abonos.push({ id: id(), monto: d.monto, fecha: d.fecha }), d.monto === s ? `${p.nombre} quedó a paz y salvo` : 'Abono anotado');
  });
}
function formIngreso(g) {
  const dos = g?.l.length > 1, dura = !!g?.fin;
  const num = (k, t, v, max) => campo(k, t, `type="number" inputmode="numeric" min="1" max="${max}" step="1" value="${v ?? ''}"`);
  const f = abrir(g ? 'Editar ingreso fijo' : 'Ingreso fijo', `${texto('nombre', '¿De dónde viene?', g?.nombre, 'required placeholder="Ej.: salario, contrato con un cliente"')}
    <div class="seg"><label><input type="radio" name="veces" value="1" ${dos ? '' : 'checked'}><span>1 vez al mes</span></label><label><input type="radio" name="veces" value="2" ${dos ? 'checked' : ''}><span>2 veces al mes</span></label></div>
    ${plata('monto', 'Cuánto recibes en cada pago', g?.monto)}
    <div class="two">${num('dia1', 'Día de pago', g?.l[0].dia, 31)}<div data-dos>${num('dia2', 'Segundo día', g?.l[1]?.dia, 31)}</div></div>
    <div class="seg"><label><input type="radio" name="dura" value="no" ${dura ? '' : 'checked'}><span>Indefinido</span></label><label><input type="radio" name="dura" value="si" ${dura ? 'checked' : ''}><span>Por un tiempo</span></label></div>
    <div data-meses>${num('meses', g ? 'Meses que faltan' : 'Cuántos meses', g?.fin ? g.quedan : '', 600)}</div>
    ${g ? '<p class="mute">El cambio aplica desde el próximo pago. Lo ya anotado se conserva.</p>' : dia('desde', 'Contar desde', hoy()) + '<p class="mute">Si pones una fecha pasada, se anotan también los pagos que ya recibiste desde entonces. No lo hagas si ya los anotaste.</p>'}<p class="tot" id="tot"></p>`, 'Guardar', d => {
    const nombre = d.nombre.trim(), ds = [+d.dia1, ...(d.veces === '2' ? [+d.dia2] : [])], n = d.dura === 'si' ? +d.meses : 0;
    if (!nombre) return 'Escribe de dónde viene el ingreso.';
    if (!d.monto) return sinMonto;
    if (ds.some(x => !x)) return ds.length > 1 ? 'Escribe los dos días de pago.' : 'Escribe el día de pago.';
    if (ds[0] === ds[1]) return 'Los dos días de pago deben ser distintos.';
    if (d.dura === 'si' && !n) return 'Escribe cuántos meses.';
    if (!g && ingresosFijos().some(y => y.prox && y.nombre.toLowerCase() === nombre.toLowerCase())) return `Ya tienes "${nombre}" en ingresos fijos. Edítalo, o usa otro nombre si es distinto.`;
    cambiar(() => {
      const grupo = g?.id || id(), viejos = S.fijos.filter(y => y.t === 'i' && (y.grupo || y.id) === grupo);
      const libres = viejos.filter(y => !ds.includes(y.dia)), quedan = [];
      for (const x of ds) {
        let y = viejos.find(z => z.dia === x) || libres.shift();
        if (!y) {
          const desde = d.desde || hoy(), m = mesDe(desde);
          y = { id: id(), t: 'i', con: '', hecho: masMes(m, diaEn(m, x) >= desde ? -1 : 0) }; S.fijos.push(y);
          if (g?.fin && n === g.quedan) y.fin = g.fin;
        }
        // La duración solo se recalcula si la cambiaste.
        if (!n) delete y.fin; else if (!g || !g.fin || n !== g.quedan) y.fin = masMes(y.hecho, n);
        Object.assign(y, { grupo, cat: nombre, desc: g?.desc || '', monto: d.monto, dia: x }); quedan.push(y.id);
      }
      S.fijos = S.fijos.filter(y => !viejos.includes(y) || quedan.includes(y.id));
    }, 'Ingreso fijo guardado');
  }, g && (() => cambiar(() => S.fijos = S.fijos.filter(y => !g.l.some(z => z.id === y.id)), 'Ya no se repite')));
  const e = f.elements, ver = () => {
    const v = +e.veces.value, n = e.dura.value === 'si' ? +e.meses.value : 0, t = aNum(e.monto.value) * v;
    f.querySelector('[data-dos]').hidden = v < 2; f.querySelector('[data-meses]').hidden = e.dura.value !== 'si';
    f.querySelector('#tot').textContent = t ? `Recibes ${pesos(t)} al mes${n ? `, ${pesos(t * n)} en ${n} ${n === 1 ? 'mes' : 'meses'}` : ''}` : '';
  };
  f.addEventListener('input', ver); ver();
}
function formDeuda(x, nuevo) {
  const t = x?.tipo || nuevo || 'credito', u0 = x ? usado(x) : null;
  const f = abrir(x ? (t === 'tarjeta' ? 'Editar tarjeta' : 'Editar crédito') : nuevo ? (t === 'tarjeta' ? 'Tarjeta de crédito' : 'Crédito') : 'Agregar deuda', `<div class="seg" ${x || nuevo ? 'hidden' : ''}><label><input type="radio" name="tipo" value="credito" ${t === 'credito' ? 'checked' : ''}><span>Crédito</span></label><label><input type="radio" name="tipo" value="tarjeta" ${t === 'tarjeta' ? 'checked' : ''}><span>Tarjeta</span></label></div>
    ${texto('nombre', 'Nombre', x?.nombre, 'required')}
    <div class="grupo" data-solo="credito">${plata('cuota', 'Valor de la cuota', x?.cuota)}
      <label class="chk"><input type="checkbox" name="fija" ${x && !fija(x) ? '' : 'checked'}><span>Es cuota fija: pago lo mismo todos los meses</span></label>
      ${campo('faltan', 'Cuotas que faltan', `type="number" inputmode="numeric" min="0" max="600" step="1" value="${x?.faltan ?? ''}"`, 'Cuenta también la próxima.')}
      <div data-varia>${plata('saldo', 'Cuánto debes en total hoy', x?.saldo, 'Como la cuota cambia, míralo en tu extracto.')}</div></div>
    <div class="grupo" data-solo="tarjeta">${plata('cupo', 'Cupo total', x?.cupo)}
      ${plata('usado', 'Cuánto has gastado del cupo', u0, 'Después suma solo las compras que anotes con esta tarjeta y resta los pagos.')}
      ${plata('pagar', 'Cuánto hay que pagar', x?.cuota, 'El próximo pago, según tu extracto.')}</div>
    ${dia('prox', 'Fecha del próximo pago', x?.prox)}
    <label class="chk" data-solo="tarjeta"><input type="checkbox" name="anoto" ${x?.contar ? '' : 'checked'}><span>Anoto en SBS las compras de esta tarjeta, así que no vuelvas a restar el pago</span></label><p class="tot" id="tot"></p>`, 'Guardar', d => {
    const cr = d.tipo === 'credito';
    if (!d.nombre.trim()) return 'Escribe el nombre.';
    if (cr && !d.cuota) return 'Escribe el valor de la cuota.';
    if (cr && d.faltan === '') return 'Escribe cuántas cuotas faltan.';
    if (cr && !d.fija && !d.saldo) return 'Escribe cuánto debes en total.';
    if (!cr && !d.cupo) return 'Escribe el cupo total.';
    const n = { tipo: d.tipo, nombre: d.nombre.trim(), prox: d.prox, dia: x && x.prox === d.prox ? x.dia : +d.prox.slice(8) };
    if (cr) Object.assign(n, { cuota: d.cuota, faltan: +d.faltan, contar: false, fija: !!d.fija, saldo: d.fija ? null : d.saldo });
    else {
      Object.assign(n, { cuota: d.pagar, faltan: x?.faltan ?? null, contar: !d.anoto, cupo: d.cupo });
      if (u0 == null || d.usado !== u0) Object.assign(n, { usado: d.usado, usadoT: Date.now() });
    }
    cambiar(() => x ? Object.assign(S.deudas.find(y => y.id === x.id), n) : S.deudas.push({ id: id(), ...n, pagos: [] }), 'Guardado');
  }, x && (() => cambiar(() => S.deudas = S.deudas.filter(y => y.id !== x.id), 'Eliminado')));
  const e = f.elements, ver = () => {
    const k = e.tipo.value, v = q => aNum(e[q].value), c = v('cuota'), n = +e.faltan.value, libre = v('cupo') - v('usado');
    f.querySelectorAll('[data-solo]').forEach(q => q.hidden = q.dataset.solo !== k); f.querySelector('[data-varia]').hidden = e.fija.checked;
    f.querySelector('#tot').textContent = k === 'credito' ? (e.fija.checked && c && n ? `Debes en total ${pesos(c * n)} (${n} × ${pesos(c)})` : '') : v('cupo') ? (libre < 0 ? `Te pasas del cupo por ${pesos(-libre)}` : `Te quedan ${pesos(libre)} disponibles`) : '';
  };
  f.addEventListener('input', ver); ver();
}
function devolver(d) { const p = d.pagos.pop(); if (p.faltan !== undefined) d.faltan = p.faltan; else if (d.faltan != null) d.faltan++; if (p.sinPlan) d.sinPlan = true; d.prox = p.prox; d.cuota = p.cuota; if (p.saldo != null) d.saldo = p.saldo; }
function formPagar(x) {
  const g = esGasto(x), sig = siguiente(x), pl = planDe(x), ini0 = x.cada ? (x.prox >= hoy() ? x.prox : hoy()) : '', t = x.tipo === 'tarjeta', v = !t && !g && !fija(x), cambia = (t || v) && x.faltan !== 1;
  const f = abrir(`${pl ? 'Renovar' : 'Pagar'} ${esc(x.nombre)}`, `${plata('monto', 'Cuánto pagaste', x.cuota)}${dia('fecha', 'Fecha del pago', hoy())}${cambia ? plata('sigue', `Próximo pago, ${larga(sig)}`, x.cuota, 'Si aún no llega el extracto, déjalo así y lo cambias después.') : ''}${v && cambia ? plata('saldo', 'Cuánto queda debiendo en total', Math.max(0, (x.saldo || 0) - x.cuota), 'Confírmalo en tu extracto: los intereses pueden cambiarlo.') : ''}
    ${x.cada ? dia('ini', 'Empieza a contar el', ini0) + '<p class="tot" id="tot"></p>' : ''}
    <p class="mute">${g ? (x.faltan === 1 ? 'Es el último pago.' : x.cada ? '' : `El siguiente queda para el ${larga(sig)}.`) : x.faltan === 1 ? 'Es la última cuota.' : `${x.faltan != null ? `Después de este pago ${cuotas(x.faltan - 1)}. ` : ''}El siguiente queda para el ${larga(sig)}.`} ${cuenta(x) ? 'Se anota también como gasto.' : 'No se anota como gasto, porque ya contaste las compras.'}</p>`, 'Ya pagué', d => {
    if (!d.monto) return sinMonto;
    cambiar(() => {
      const q = S.deudas.find(y => y.id === x.id), p = { fecha: d.fecha, monto: d.monto, prox: q.prox, cuota: q.cuota, c: Date.now() };
      if (v) { p.saldo = q.saldo || 0; q.saldo = cambia ? d.saldo : 0; }
      if (cuenta(q)) { p.mov = id(); S.mov.push({ id: p.mov, t: 'g', monto: d.monto, ...(g ? { cat: q.cat, desc: q.nombre, con: S.deudas.some(y => y.id === q.con) ? q.con : '' } : { cat: 'Créditos', desc: `Pago ${q.nombre}`, con: '' }), fecha: d.fecha, c: Date.now() }); }
      q.pagos.push(p); q.prox = sig; p.faltan = q.faltan; if (x.cada) { p.sinPlan = !!q.sinPlan; p.ini = d.ini; q.prox = masDias(d.ini, x.cada); q.dia = +q.prox.slice(8); q.sinPlan = false; } if (q.faltan) q.faltan--; if (cambia && (t || d.sigue)) q.cuota = d.sigue;
    }, x.faltan === 1 && !x.cada ? `Terminaste de pagar ${x.nombre}` : 'Pago anotado');
  });
  if (x.cada) { const ver = () => { const v = f.elements.ini.value; f.querySelector('#tot').textContent = v ? rango(v, x.cada).replace(x.faltan == null || x.faltan > 1 ? '' : / Renuevas.*/, '') : ''; }; f.addEventListener('input', ver); ver(); }
}
function cobro(p, s) {
  let n = (p.tel || '').replace(/\D/g, ''); if (n.length === 10 && n[0] === '3') n = '57' + n;
  return `https://wa.me/${n}?text=${encodeURIComponent(`Hola ${p.nombre}, ¿cómo estás? Te escribo para recordarte ${esTrabajo(p) ? `el pago pendiente${p.nota ? ` por ${p.nota}` : ''}` : 'lo que tenemos pendiente'}: ${pesos(s)}${p.acuerdo ? `, que habíamos acordado para el ${larga(p.acuerdo)}` : ''}. ¿Cuándo me puedes ayudar con eso? Gracias.`)}`;
}

/* ---------- Recordatorios: eventos para el calendario del celular ---------- */
function eventosDeuda(d) {
  const r = []; let f = d.prox;
  for (let i = 0; i < Math.min(d.faltan ?? 12, 12); i++) {
    r.push({ uid: `${d.id}-${f}`, fecha: f, t: `Pagar ${d.nombre}${esGasto(d) || d.tipo === 'credito' && fija(d) ? `: ${pesos(d.cuota)}` : i ? '' : `: ${pesos(d.cuota)}`}${d.faltan != null && !esGasto(d) ? ` (${cuotas(d.faltan - i)})` : ''}` });
    f = siguiente(d, f);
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
function entrar(r) { S = r.datos; ses = r.ses; S.cfg = { bloqueo: 5, copia: null, ...S.cfg }; vista = 'inicio'; mesVisto = mesDe(hoy()); mesPagos = null; ultimo = Date.now(); pintar(); scrollTo(0, 0); if (!visita) navigator.storage?.persist?.().catch(() => {}); }
// Dentro de otra página no se pide la contraseña: podría ser una copia que intenta robarla.
const ajena = !DEMO && self !== top;
function pantallaClave() {
  if (ajena) { app.innerHTML = '<div class="lock"><form><p>Por seguridad, SBS solo abre en su propia página.</p><a class="btn" target="_blank" rel="noopener" href="./">Abrir SBS</a></form></div>'; return; }
  if (NUBE || DEMO) return pantallaCuenta(false);
  sheet.close(); sheet.innerHTML = ''; toastEl.textContent = '';
  const nueva = !leer(), movil = matchMedia('(pointer:coarse)').matches;
  app.innerHTML = `<div class="lock"><form novalidate><div class="logo">${LOGO}</div>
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
  const ver = '<button type="button" class="ver" data-a="ver-clave" aria-label="Mostrar contraseña">' + svg('ojo') + '</button>';
  app.innerHTML = `<div class="lock cuenta"><form novalidate><div class="logo">${LOGO}</div><h1>${crear ? 'Crea tu cuenta' : 'Entra a tu cuenta'}</h1>
    ${crear ? '<p>Nadie puede recuperar tu contraseña ni leer tus datos sin ella. Guárdala bien.</p>' : DEMO ? '<p>Es una muestra. Toca Entrar.</p>' : ''}
    <label class="f" for="correo">Correo<input id="correo" name="correo" type="email" inputmode="email" autocomplete="username" autocapitalize="none" spellcheck="false" ${DEMO ? 'readonly' : ''} value="${esc(c0)}"></label>
    <div class="pw"><label class="f" for="c1">Contraseña<input id="c1" name="c1" type="password" ${DEMO ? 'readonly value="muestra123" autocomplete="off"' : `autocomplete="${crear ? 'new-password' : 'current-password'}"`} ${crear ? 'placeholder="Mínimo 10 caracteres"' : ''}></label>${DEMO ? '' : ver}</div>
    ${crear ? '<label class="f" for="c2">Repítela<input id="c2" name="c2" type="password" autocomplete="new-password"></label>' : '<label class="chk"><input type="checkbox" name="visita"><span>No guardar nada en este equipo</span></label>'}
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
function bloquear() { if (!S || DEMO) return; S = null; ses = null; token = null; visto = undefined; estado = ''; clearTimeout(tSinc); if (NUBE && visita) { visita = false; enMemoria = null; } pantallaClave(); ponerNueva(); }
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

/* ---------- Versiones nuevas ---------- */
// La versión nueva se instala aparte y se usa al recargar. Recargar pide la contraseña, así que solo se hace solo
// en la pantalla de entrada y sin nada escrito. Con la app abierta se avisa, y se aplica al bloquearse.
let hayNueva = false, registro = null, revisada = 0;
function buscarNueva() {
  if (!registro || Date.now() - revisada < 60000) return;
  revisada = Date.now(); registro.update().catch(() => { revisada = 0; });
}
function ponerNueva() {
  if (!hayNueva || S || visita || sheet.open || app.querySelector('.pri:disabled') || [...app.querySelectorAll('#c1,#c2')].some(i => i.value)) return false;
  hayNueva = false; cola.then(() => location.reload()); return true;
}
async function verVersion() {
  if (!registro) return aviso('Aquí no se puede revisar. Cierra la app y ábrela de nuevo.');
  aviso('Buscando…');
  try { await registro.update(); } catch { return aviso('No se pudo revisar. Mira tu conexión.'); }
  if (hayNueva || registro.installing || registro.waiting) aviso('Hay una versión nueva. Se está preparando.'); else aviso('Ya tienes la última versión.');
}

let ultimo = Date.now();
for (const t of ['pointerdown', 'keydown', 'scroll']) addEventListener(t, () => { if (!vencido()) ultimo = Date.now(); }, { passive: true, capture: true });
const vencido = () => S && !DEMO && Date.now() - ultimo > S.cfg.bloqueo * 60000;
setInterval(() => { if (vencido()) bloquear(); }, 5000);
document.addEventListener('visibilitychange', () => {
  // Tapa las cifras en la vista de apps abiertas.
  document.body.classList.toggle('veil', document.hidden && !DEMO);
  if (document.hidden && pend) sincronizar();
  if (!document.hidden) { buscarNueva(); if (ponerNueva()) return; if (vencido()) bloquear(); else { if (S && !sheet.open) pintar(); sincronizar(); } }
});
// Si otra pestaña guarda, esta se bloquea para no pisar los cambios.
addEventListener('storage', e => { if (e.key === LLAVE && !visita && NUBE) { if (S && e.newValue) sincronizar(); } else if (e.key === LLAVE && !visita) { if (S) { S = null; ses = null; } pantallaClave(); aviso('SBS cambió en otra pestaña. Vuelve a entrar.'); } });
addEventListener('online', () => sincronizar());
setInterval(() => { if (!document.hidden) sincronizar(); }, 45000);
addEventListener('beforeunload', e => { if (visita && (NUBE ? pend : sinCopiar)) e.preventDefault(); });

/* ---------- Acciones ---------- */
const de = (l, i) => S[l].find(x => x.id === i);
const A = {
  'nuevo-marrano': () => formMarrano(), 'editar-marrano': d => formMarrano(de('deben', d.id)), meter: d => formMeter(de('deben', d.id)), sacar: d => formSacar(de('deben', d.id)),
  'ver-ahorro': d => { const p = de('deben', d.id); verAhorro(p, p.movs.find(x => x.id === d.n)); },
  ir: d => { if (sheet.open) sheet.close(); vista = d.v; pintar(); scrollTo(0, 0); }, ojo: () => { oculto = !oculto; pintar(); }, bloquear, mes: d => { mesVisto = masMes(mesVisto, +d.n); pintar(); },
  actualizar: () => bloquear(), 'ver-version': verVersion,
  'mes-pagos': d => { mesPagos = masMes(mesPagos, +d.n); pintar(); },
  mas: () => {
    if (vista === 'deben') return formDeben(); if (vista === 'deudas') return formDeuda(); if (vista === 'ingresos') return formIngreso(); if (vista === 'pendientes') return formTrabajo(); if (vista === 'gastos') return formGasto();
    if (vista === 'ahorros') return marranos().length === 1 ? formMeter(marranos()[0]) : formMarrano(); formMov();
  },
  'nuevo-mov': () => formMov(), 'editar-mov': d => formMov(de('mov', d.id)), 'nuevo-gasto': () => formGasto(), 'son-dias': d => cambiar(() => de('deudas', d.id).faltan = null, 'Corregido'), 'son-pagos': d => cambiar(() => de('deudas', d.id).seguro = true), 'editar-gasto': d => formGasto(de('deudas', d.id)),
  'nuevo-deben': () => formDeben(), 'editar-deben': d => formDeben(de('deben', d.id)), abono: d => formAbono(de('deben', d.id)),
  'nueva-deuda': () => formDeuda(), 'nuevo-credito': () => formDeuda(null, 'credito'), 'nueva-tarjeta': () => formDeuda(null, 'tarjeta'),
  'nuevo-trabajo': () => formTrabajo(), 'editar-trabajo': d => formTrabajo(de('deben', d.id)), 'pago-trabajo': d => formPagoTrabajo(de('deben', d.id)), 'ver-abono': d => { const p = de('deben', d.id); verAbono(p, p.abonos.find(a => a.id === d.n)); },
  'nuevo-ingreso': () => formIngreso(), 'editar-ingreso': d => formIngreso(ingresosFijos().find(g => g.id === d.id)), 'editar-deuda': d => formDeuda(de('deudas', d.id)), pagar: d => formPagar(de('deudas', d.id)),
  recordar: d => { const x = de('deudas', d.id), l = []; for (let k = Math.min(28, x.dia); k <= x.dia; k++) l.push(k); formRecordar(eventosDeuda(x), x.cada ? `RRULE:FREQ=DAILY;INTERVAL=${x.cada};COUNT=${x.faltan ?? 12}` : `RRULE:FREQ=MONTHLY;${x.dia > 28 ? `BYMONTHDAY=${l};BYSETPOS=-1;` : ''}COUNT=${x.faltan ?? 12}`); },
  'recordar-deben': d => { const p = de('deben', d.id); formRecordar([{ uid: p.id, fecha: p.acuerdo, t: `Cobrar a ${p.nombre}: ${pesos(saldo(p))}` }]); },
  copia: hacerCopia, restaurar: () => formAbrirCopia(false), 'abrir-copia': () => formAbrirCopia(true), clave: formClave,
  sinc: () => sincronizar().then(() => S && aviso(TEXTO[estado])), 'ver-clave': () => { const v = $('#c1').type === 'password'; for (const i of app.querySelectorAll('#c1,#c2')) i.type = v ? 'text' : 'password'; const b = app.querySelector('.ver'); b.innerHTML = svg(v ? 'noojo' : 'ojo'); b.setAttribute('aria-label', v ? 'Ocultar contraseña' : 'Mostrar contraseña'); },
  'a-crear': () => pantallaCuenta(true), 'a-entrar': () => pantallaCuenta(false), recuperar: formRecuperar,
  salir: async () => { if (NUBE) await sincronizar(); if (!S) return; const s = () => { enMemoria = null; visita = false; S = ses = null; sinCopiar = false; pend = false; token = null; visto = undefined; estado = ''; pantallaClave(); }; (NUBE ? pend : sinCopiar) ? abrir('Salir sin guardar', '<p>Hay cambios que no se han subido ni están en una copia. Si sales ahora se pierden.</p>', 'Salir de todos modos', () => { s(); }) : s(); },
  'borrar-todo': () => DEMO ? aviso('En la vista de muestra no hay nada que borrar.') : abrir('Borrar todo', `<p>Se borra todo de este dispositivo y no se puede deshacer. Haz una copia antes si la necesitas.</p>${texto('ok', 'Escribe BORRAR para confirmar', '', 'required')}`, 'Borrar todo', async d => { if (d.ok.trim().toUpperCase() !== 'BORRAR') return 'Escribe BORRAR para confirmar.'; S = ses = null; await cola; localStorage.removeItem(LLAVE); localStorage.removeItem(VIEJA); token = null; visto = undefined; pend = false; estado = ''; pantallaClave(); })
};
document.addEventListener('click', e => { const b = e.target.closest('[data-a]'); if (b) A[b.dataset.a]?.(b.dataset); });
document.addEventListener('change', e => { if (e.target.id === 'bloqueo') cambiar(() => S.cfg.bloqueo = +e.target.value); });

pantallaClave();
if (!DEMO) {
  if ('serviceWorker' in navigator) {
    const sw = navigator.serviceWorker, habia = !!sw.controller;
    sw.addEventListener('controllerchange', () => { if (!habia && !hayNueva && !sw.yaTenia) { sw.yaTenia = true; return; } hayNueva = true; if (!ponerNueva() && S && !sheet.open) pintar(); });
    sw.register('sw.js', { updateViaCache: 'none' }).then(g => { registro = g; if (habia) buscarNueva(); }).catch(() => {});
    setInterval(() => { if (!document.hidden) buscarNueva(); }, 30 * 60000);
  }
}
}
