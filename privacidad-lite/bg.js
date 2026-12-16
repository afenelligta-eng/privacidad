'use strict';
/* =====================================================================
 * Privacidad Lite — service worker (MV3). Sin content scripts.
 * Secciones:  1 CONFIG · 2 utilidades · 3 estado · 4 reglas DNR
 *             5 ajustes del navegador · 6 interfaz · 7 acciones · 8 eventos
 * Principio: el estado por defecto SIEMPRE es protección máxima. Las pausas
 * viven en storage.session (en memoria) y se descartan al reiniciar Brave.
 * ===================================================================== */

/* ---------- 1) CONFIG ---------- */
const CONFIG = {
  // Geolocalización de las webs: 'block' (máximo) | 'ask' | null (no tocar).
  location: 'block',
  // Notificaciones push de las webs: 'block' | null (no tocar). Por defecto no se toca
  // para no romper WhatsApp Web / Telegram Web.
  notifications: null,
  // WebRTC: 'default_public_interface_only' oculta tu IP local y NO rompe llamadas.
  // 'disable_non_proxied_udp' es más estricto pero rompe Meet/Discord/Zoom sin proxy. null = no tocar.
  webrtc: 'default_public_interface_only',
  // Apaga Topics / FLEDGE / medición de anuncios (Privacy Sandbox) si el navegador lo permite.
  privacySandboxOff: true
};

const RULESET = 't';
const MENU_ID = 'g';
const TXT = {
  on: 'Privacidad Lite: protección máxima activa (clic = pausar este sitio)',
  site: 'Privacidad Lite: PAUSADA en este sitio (clic = reanudar)',
  all: 'Privacidad Lite: PAUSADA en todos los sitios (clic = reanudar)',
  menuPause: 'Pausar protección en TODOS los sitios',
  menuResume: 'Reanudar protección máxima en todos los sitios'
};
const COLOR_OFF = '#d93f3f';

/* ---------- 2) utilidades ---------- */
const DNR = chrome.declarativeNetRequest;

// Ejecuta algo sin dejar que un error (API inexistente o distinta en Brave) escape.
const safe = async (fn) => { try { return await fn(); } catch (e) { return undefined; } };

const icon = (name) => ({
  16: `icons/${name}-16.png`, 32: `icons/${name}-32.png`,
  48: `icons/${name}-48.png`, 128: `icons/${name}-128.png`
});

// Cola: serializa las operaciones para que clics rápidos no se pisen.
let queue = Promise.resolve();
const enqueue = (fn) => (queue = queue.then(fn, fn).catch(() => {}));

const hostOf = (url) => {
  try {
    const u = new URL(url);
    return /^https?:$/.test(u.protocol) ? u.hostname.replace(/^www\./, '') : null;
  } catch (e) { return null; }
};

const matches = (host, paused) => host === paused || host.endsWith('.' + paused);

/* ---------- 3) estado (en memoria, se borra al reiniciar el navegador) ---------- */
// g: pausa global · p: { hostname: idDeRegla }
const getState = async () => {
  try { return await chrome.storage.session.get({ g: false, p: {} }); }
  catch (e) { return { g: false, p: {} }; }
};
const setState = (patch) => safe(() => chrome.storage.session.set(patch));

const isPaused = (st, url) => {
  const h = hostOf(url);
  return !!h && Object.keys(st.p).some((p) => matches(h, p));
};

/* ---------- 4) reglas DNR ---------- */
// ID determinista por hostname (FNV-1a) con sondeo lineal: sin colisiones.
const hashId = (s) => {
  let h = 2166136261;
  for (let i = 0; i < s.length; i++) { h ^= s.charCodeAt(i); h = Math.imul(h, 16777619); }
  return (h >>> 0) % 1000000 + 1000;
};

const allowRule = (id, host) => ({
  id,
  priority: 10, // mayor que las reglas estáticas de bloqueo (prioridad 1)
  action: { type: 'allowAllRequests' },
  condition: { requestDomains: [host], resourceTypes: ['main_frame'] }
});

const pauseHost = async (host, st) => {
  if (st.p[host]) return;
  const used = new Set((await DNR.getDynamicRules()).map((r) => r.id));
  Object.values(st.p).forEach((id) => used.add(id));
  let id = hashId(host);
  while (used.has(id)) id++;
  await DNR.updateDynamicRules({ addRules: [allowRule(id, host)] });
  st.p[host] = id;
};

const resumeHost = async (host, st) => {
  const id = st.p[host];
  if (id) await safe(() => DNR.updateDynamicRules({ removeRuleIds: [id] }));
  delete st.p[host];
};

const clearAllDynamic = async () => {
  const ids = (await DNR.getDynamicRules()).map((r) => r.id);
  if (ids.length) await DNR.updateDynamicRules({ removeRuleIds: ids });
};

const setRuleset = async (enabled) => {
  const on = (await DNR.getEnabledRulesets()).includes(RULESET);
  if (enabled && !on) await DNR.updateEnabledRulesets({ enableRulesetIds: [RULESET] });
  if (!enabled && on) await DNR.updateEnabledRulesets({ disableRulesetIds: [RULESET] });
};

/* ---------- 5) ajustes nativos del navegador (silenciosos si la API no existe) ---------- */
const setPref = (getSetting, value) =>
  safe(() => { const s = getSetting(); return s && s.set({ value }); });

const applyBrowserSettings = async () => {
  const P = chrome.privacy;
  const tasks = [
    setPref(() => P.websites.hyperlinkAuditingEnabled, false)
  ];
  if (CONFIG.webrtc) tasks.push(setPref(() => P.network.webRTCIPHandlingPolicy, CONFIG.webrtc));
  if (CONFIG.privacySandboxOff) {
    tasks.push(
      setPref(() => P.websites.topicsEnabled, false),
      setPref(() => P.websites.fledgeEnabled, false),
      setPref(() => P.websites.adMeasurementEnabled, false)
    );
  }
  if (CONFIG.location) {
    tasks.push(safe(() => chrome.contentSettings.location.set({ primaryPattern: '<all_urls>', setting: CONFIG.location })));
  }
  if (CONFIG.notifications) {
    tasks.push(safe(() => chrome.contentSettings.notifications.set({ primaryPattern: '<all_urls>', setting: CONFIG.notifications })));
  }
  await Promise.all(tasks);
};

/* ---------- 6) interfaz: icono, badge, título, menú ---------- */
const paintTab = (tabId, state) => safe(async () => {
  if (state === 'on') {
    await chrome.action.setIcon({ tabId, path: icon('lock') });
    await chrome.action.setBadgeText({ tabId, text: '' });
    await chrome.action.setTitle({ tabId, title: TXT.on });
  } else {
    await chrome.action.setIcon({ tabId, path: icon('unlock') });
    await chrome.action.setBadgeText({ tabId, text: 'OFF' });
    await chrome.action.setBadgeBackgroundColor({ tabId, color: COLOR_OFF });
    await chrome.action.setTitle({ tabId, title: state === 'all' ? TXT.all : TXT.site });
  }
});

const paintGlobal = (st) => safe(async () => {
  await chrome.action.setIcon({ path: icon(st.g ? 'unlock' : 'lock') });
  await chrome.action.setBadgeText({ text: st.g ? 'OFF' : '' });
  await chrome.action.setBadgeBackgroundColor({ color: COLOR_OFF });
  await chrome.action.setTitle({ title: st.g ? TXT.all : TXT.on });
  await chrome.contextMenus.update(MENU_ID, { title: st.g ? TXT.menuResume : TXT.menuPause });
});

const stateOf = (st, url) => (st.g ? 'all' : isPaused(st, url) ? 'site' : 'on');

// Repinta todas las pestañas (solo tras un cambio de estado).
const refreshAll = async (st) => {
  await paintGlobal(st);
  const tabs = (await safe(() => chrome.tabs.query({}))) || [];
  await Promise.all(tabs.filter((t) => t.id != null).map((t) => paintTab(t.id, stateOf(st, t.url || ''))));
};

/* ---------- 7) acciones ---------- */
const pauseAll = async () => { await setRuleset(false); await setState({ g: true }); };

// Reanudar SIEMPRE vuelve al máximo: ruleset activo y sin pausas por sitio.
const resumeAll = async () => {
  await clearAllDynamic();
  await setRuleset(true);
  await setState({ g: false, p: {} });
};

const reload = (tab) => tab && tab.id != null && safe(() => chrome.tabs.reload(tab.id));

// Arranque / instalación: volver a protección máxima.
const reset = () => enqueue(async () => {
  await safe(resumeAll);
  await applyBrowserSettings();
  await refreshAll(await getState());
});

// Clic izquierdo: alterna la pausa del sitio actual (o reanuda todo si estaba pausado global).
const onActionClick = (tab) => enqueue(async () => {
  const st = await getState();
  if (st.g) {
    await resumeAll();
  } else {
    const host = hostOf(tab.url || '');
    if (!host) return; // páginas internas (brave://, tienda…): no aplica
    const current = Object.keys(st.p).find((p) => matches(host, p));
    if (current) await resumeHost(current, st); else await pauseHost(host, st);
    await setState({ p: st.p });
  }
  await refreshAll(await getState());
  await reload(tab);
});

// Clic derecho (menú): alterna la pausa global.
const onMenuClick = (info, tab) => enqueue(async () => {
  if (info.menuItemId !== MENU_ID) return;
  const st = await getState();
  if (st.g) await resumeAll(); else await pauseAll();
  await refreshAll(await getState());
  await reload(tab);
});

/* ---------- 8) eventos ---------- */
chrome.runtime.onInstalled.addListener(async () => {
  await safe(() => chrome.contextMenus.removeAll());
  await safe(() => chrome.contextMenus.create({ id: MENU_ID, title: TXT.menuPause, contexts: ['action'] }));
  reset();
});
chrome.runtime.onStartup.addListener(reset);

chrome.action.onClicked.addListener(onActionClick);
chrome.contextMenus.onClicked.addListener(onMenuClick);

// Al navegar, el icono por pestaña se reinicia: solo hay que repintar si el sitio está pausado.
const onTabUpdate = async (tabId, _change, tab) => {
  const st = await getState();
  if (!st.g && tab && tab.url && isPaused(st, tab.url)) paintTab(tabId, 'site');
};
try {
  chrome.tabs.onUpdated.addListener(onTabUpdate, { properties: ['url', 'status'] });
} catch (e) {
  chrome.tabs.onUpdated.addListener(onTabUpdate);
}
