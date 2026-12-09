// Second Cursor — MV3 background service worker.
// Records detections and enforces navigation protection. The ONNX model itself runs
// in an offscreen document (offscreen/offscreen.js) because Chrome forbids the
// dynamic import() that ONNX Runtime Web needs inside a service worker.
import { VERDICT } from './lib/engine.js';
import { getSettings, updateSettings, ensureDefaults, recordEvent, markProceeded, addAlert } from './lib/storage.js';
import { parseHttpUrl } from './lib/url-utils.js';

const OFFSCREEN_URL = 'offscreen/offscreen.html';
let creating = null;
async function ensureOffscreen() {
  const contexts = await chrome.runtime.getContexts({ contextTypes: ['OFFSCREEN_DOCUMENT'], documentUrls: [chrome.runtime.getURL(OFFSCREEN_URL)] });
  if (contexts.length) return;
  if (!creating) {
    creating = chrome.offscreen.createDocument({
      url: OFFSCREEN_URL,
      reasons: ['WORKERS'],
      justification: 'Runs the locally trained ONNX phishing-detection model with WebAssembly.',
    }).catch((e) => { if (!String(e).includes('single offscreen')) throw e; }).finally(() => { creating = null; });
  }
  await creating;
}
async function offscreen(op, payload = {}) {
  await ensureOffscreen();
  for (let attempt = 0; attempt < 3; attempt++) {
    const r = await chrome.runtime.sendMessage({ target: 'offscreen', op, ...payload }).catch((e) => ({ error: String(e) }));
    if (r && !(r.error && r.error.includes('Receiving end does not exist'))) {
      if (r.error) throw new Error(r.error);
      return r;
    }
    await new Promise((res) => setTimeout(res, 100)); // document still starting
  }
  throw new Error('Inference document not responding');
}

// Thin proxy with the same surface the rest of this file uses.
const engine = {
  async classifyMany(urls, settings = {}) {
    const s = { ...settings, sessionAllowed: settings.sessionAllowed ? [...settings.sessionAllowed] : [] };
    return (await offscreen('classifyMany', { urls, settings: s })).results;
  },
  async classify(url, settings) { return (await this.classifyMany([url], settings))[0]; },
  clearCache() { offscreen('clearCache').catch(() => {}); },
  status() { return offscreen('status'); },
};

const WARNING_PAGE = chrome.runtime.getURL('warning/warning.html');
const recentlyHandled = new Map(); // url -> timestamp; URLs already decided by the click flow
const lastNavRecord = new Map(); // tabId -> { host, ts } to avoid duplicate records on reloads

function markHandled(...urls) {
  const now = Date.now();
  for (const u of urls) if (u) recentlyHandled.set(u, now);
  for (const [k, t] of recentlyHandled) if (now - t > 20000) recentlyHandled.delete(k);
}
const wasHandled = (u) => recentlyHandled.has(u) && Date.now() - recentlyHandled.get(u) < 20000;

async function getSessionAllowed() {
  const { sessionAllowed = [] } = await chrome.storage.session.get('sessionAllowed');
  return new Set(sessionAllowed);
}
async function allowForSession(host) {
  const s = await getSessionAllowed();
  s.add(host);
  await chrome.storage.session.set({ sessionAllowed: [...s] });
}

async function classify(url) {
  const settings = await getSettings();
  const sessionAllowed = await getSessionAllowed();
  const result = await engine.classify(url, { thresholds: settings.thresholds, trustedDomains: settings.trustedDomains, sessionAllowed });
  return { result, settings };
}

function decideAction(result, settings) {
  if (result.verdict === VERDICT.PHISHING) {
    if (settings.blockHighConfidence) return 'blocked';
    return settings.warnUncertain ? 'warned' : 'allowed';
  }
  if (result.verdict === VERDICT.UNCERTAIN) return settings.warnUncertain ? 'warned' : 'allowed';
  return 'allowed';
}

const hostOf = (u) => { try { return new URL(u).hostname; } catch { return null; } };

// ------------------------------------------------------------------ alerts
// Spoken alert via chrome.tts (local system voices, offline). If TTS is unavailable
// or fails, the tab's content script falls back to speechSynthesis.
const VOICE_TEXT = {
  blocked: 'Warning. This link looks like phishing. Do not click it.',
  warned: 'Caution. This link may be unsafe.',
};
const lastSpoken = new Map(); // url -> timestamp, so repeat clicks within 5s stay quiet
function speakAlert(url, action, settings, tabId) {
  const text = VOICE_TEXT[action === 'blocked' ? 'blocked' : action === 'allowed' ? '' : 'warned'];
  if (!text || settings.voiceAlerts === false) return;
  const now = Date.now();
  if (now - (lastSpoken.get(url) || 0) < 5000) return;
  lastSpoken.set(url, now);
  for (const [k, t] of lastSpoken) if (now - t > 5000) lastSpoken.delete(k);
  const fallback = () => {
    if (tabId != null && tabId >= 0) chrome.tabs.sendMessage(tabId, { type: 'speakFallback', text }, { frameId: 0 }).catch(() => {});
  };
  if (!chrome.tts?.speak) return fallback();
  chrome.tts.speak(text, { rate: 1.0, enqueue: false, onEvent: (e) => { if (e.type === 'error') fallback(); } }, () => {
    if (chrome.runtime.lastError) fallback();
  });
}

async function onThreat(event, result, settings, tabId) {
  speakAlert(result.url, event.action, settings, tabId);
  if (tabId != null && tabId >= 0) {
    chrome.action.setBadgeBackgroundColor({ tabId, color: result.verdict === VERDICT.PHISHING ? '#dc2626' : '#f59e0b' }).catch(() => {});
    chrome.action.setBadgeText({ tabId, text: '!' }).catch(() => {});
  }
  const { trustedCircle = { contacts: [] } } = await chrome.storage.local.get('trustedCircle');
  if (result.verdict !== VERDICT.PHISHING && trustedCircle.notifyOn !== 'any') return;
  const contacts = trustedCircle.contacts || [];
  const alert = {
    id: event.id, ts: event.ts, host: result.host, url: result.url, score: result.score, verdict: result.verdict,
    action: event.action, contacts: contacts.map((c) => c.id), status: contacts.length ? 'pending' : 'local-only',
  };
  await addAlert(alert);
  if (settings.notifications) {
    const buttons = [{ title: 'Open dashboard' }];
    if (contacts.length) buttons.push({ title: `Alert ${contacts[0].name} (you confirm)` });
    chrome.notifications.create(`sc-${event.id}`, {
      type: 'basic',
      iconUrl: chrome.runtime.getURL('icons/icon128.png'),
      title: event.action === 'blocked' ? 'Phishing link blocked' : result.verdict === VERDICT.PHISHING ? 'Phishing link detected' : 'Suspicious link detected',
      message: `${result.host} — model phishing probability ${result.score >= 0.9995 ? '>99.9' : (result.score * 100).toFixed(1)}%`,
      priority: 2,
      buttons,
    });
  }
}

chrome.notifications.onButtonClicked.addListener((nid, idx) => {
  const id = nid.replace(/^sc-/, '');
  const hash = idx === 1 ? `#/trusted?alert=${encodeURIComponent(id)}` : '#/history';
  chrome.tabs.create({ url: chrome.runtime.getURL(`dashboard/index.html${hash}`) });
});
chrome.notifications.onClicked.addListener(() => chrome.tabs.create({ url: chrome.runtime.getURL('dashboard/index.html#/history') }));

// ------------------------------------------------------- DNR block rules
// Hosts classified as high-confidence phishing get a declarativeNetRequest rule so
// later visits are stopped *before* the request is sent.
const escapeRe = (s) => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
const ruleIdFor = (host) => { let h = 7; for (const c of host) h = (h * 31 + c.charCodeAt(0)) % 2000000000; return h + 1; };

async function syncBlockRules() {
  const settings = await getSettings();
  const { blockedHosts = [] } = await chrome.storage.local.get('blockedHosts');
  const sessionAllowed = await getSessionAllowed();
  const enabled = settings.protectionEnabled && settings.blockHighConfidence && settings.navigationGuard;
  const trusted = settings.trustedDomains || [];
  const wanted = enabled ? blockedHosts.filter((h) => !sessionAllowed.has(h) && !trusted.some((d) => h === d || h.endsWith('.' + d))) : [];
  const existing = await chrome.declarativeNetRequest.getDynamicRules();
  await chrome.declarativeNetRequest.updateDynamicRules({
    removeRuleIds: existing.map((r) => r.id),
    addRules: wanted.map((host) => ({
      id: ruleIdFor(host),
      priority: 1,
      action: { type: 'redirect', redirect: { extensionPath: `/warning/warning.html?dnr=${encodeURIComponent(host)}` } },
      condition: { regexFilter: `^https?://(www\\.)?${escapeRe(host)}([:/?#].*)?$`, resourceTypes: ['main_frame'] },
    })),
  });
}

async function rememberBlockedHost(host) {
  const { blockedHosts = [] } = await chrome.storage.local.get('blockedHosts');
  if (!blockedHosts.includes(host)) {
    blockedHosts.push(host);
    if (blockedHosts.length > 1000) blockedHosts.shift(); // well under the dynamic rule quota
    await chrome.storage.local.set({ blockedHosts });
  }
  await syncBlockRules();
}

// -------------------------------------------------------- navigation guard
// Covers navigations that do not come from a monitored click (typed URLs, links
// from other apps, bookmarks, server redirects). Chrome MV3 cannot synchronously
// cancel these, so the tab is sent to the warning page as soon as the verdict is
// ready; the DNR rule above then blocks repeat visits before any request.
async function guardNavigation(tabId, url, source) {
  if (!url.startsWith('http') || wasHandled(url)) return;
  const { result, settings } = await classify(url);
  if (!settings.protectionEnabled || !settings.navigationGuard) return;
  if (result.verdict === VERDICT.SAFE || result.verdict === VERDICT.SKIPPED || result.allowedByUser) return;
  if (result.verdict === VERDICT.PHISHING && settings.blockHighConfidence) {
    // Hosts with a declarativeNetRequest block rule are already stopped before the
    // request; redirecting here too would race with (and override) that rule.
    const { blockedHosts = [] } = await chrome.storage.local.get('blockedHosts');
    if (blockedHosts.includes(result.host)) return;
  }
  const last = lastNavRecord.get(tabId);
  if (last && last.host === result.host && Date.now() - last.ts < 5 * 60 * 1000 && result.verdict !== VERDICT.PHISHING) return;
  lastNavRecord.set(tabId, { host: result.host, ts: Date.now() });
  const action = result.verdict === VERDICT.PHISHING && settings.blockHighConfidence ? 'blocked' : 'flagged';
  const event = await recordEvent(result, { source, action }, settings);
  if (action === 'blocked') {
    await chrome.tabs.update(tabId, { url: `${WARNING_PAGE}?event=${encodeURIComponent(event.id)}` });
    await rememberBlockedHost(result.host);
  }
  await onThreat(event, result, settings, tabId);
}

chrome.webNavigation.onBeforeNavigate.addListener((d) => {
  if (d.frameId !== 0) return;
  guardNavigation(d.tabId, d.url, 'navigation').catch((e) => console.warn('[SecondCursor] nav guard', e));
});
chrome.webRequest.onBeforeRedirect.addListener((d) => {
  if (d.type !== 'main_frame' || d.tabId < 0) return;
  guardNavigation(d.tabId, d.redirectUrl, 'redirect').catch((e) => console.warn('[SecondCursor] redirect guard', e));
}, { urls: ['<all_urls>'], types: ['main_frame'] });
chrome.tabs.onUpdated.addListener((tabId, info) => {
  if (info.status === 'loading' && info.url && !info.url.startsWith(WARNING_PAGE)) chrome.action.setBadgeText({ tabId, text: '' }).catch(() => {});
});

// --------------------------------------------------------------- messages
async function openUrl(url, mode, sender) {
  const tab = sender.tab;
  if (mode === 'frame') return; // the content script navigates its own iframe
  if (mode === 'newTab' || mode === 'background') {
    await chrome.tabs.create({ url, active: mode === 'newTab', index: tab ? tab.index + 1 : undefined, openerTabId: tab?.id });
  } else if (mode === 'newWindow') {
    await chrome.windows.create({ url });
  } else if (tab) {
    await chrome.tabs.update(tab.id, { url });
  }
}

const handlers = {
  async classifyClick(msg, sender) {
    const settings = await getSettings();
    if (!settings.protectionEnabled) return { disabled: true };
    const { result } = await classify(msg.url);
    if (result.verdict === VERDICT.SKIPPED) return { result, action: 'allowed' };
    const action = decideAction(result, settings);
    const event = await recordEvent(result, { source: 'click', action, pageHost: hostOf(msg.pageUrl) }, settings);
    if (action === 'allowed') markHandled(result.url, result.originalUrl);
    if (result.verdict !== VERDICT.SAFE) await onThreat(event, result, settings, sender.tab?.id);
    if (action === 'blocked') await rememberBlockedHost(result.host);
    return { result, action, eventId: event.id, allowOverride: settings.allowOverrideOnBlock };
  },
  async classifyBatch(msg) {
    const settings = await getSettings();
    if (!settings.protectionEnabled) return { disabled: true, results: [] };
    const results = await engine.classifyMany(msg.urls.slice(0, 300), { thresholds: settings.thresholds, trustedDomains: settings.trustedDomains });
    return { highlight: settings.highlightLinks, results: results.map((r) => ({ url: r.originalUrl || r.url, verdict: r.verdict, score: r.score })) };
  },
  async nativeAllowed(msg, sender) {
    // A pre-classified SAFE link was clicked and allowed to navigate natively.
    const { result, settings } = await classify(msg.url);
    if (!settings.protectionEnabled || result.verdict !== VERDICT.SAFE) return {};
    markHandled(result.url, result.originalUrl);
    await recordEvent(result, { source: 'click', action: 'allowed', pageHost: hostOf(msg.pageUrl) }, settings);
    return {};
  },
  async navigate(msg, sender) {
    const u = parseHttpUrl(msg.url);
    if (!u) return { ok: false };
    if (msg.proceeded && msg.eventId) {
      await markProceeded(msg.eventId);
      await allowForSession(u.hostname.replace(/^www\./, ''));
      await syncBlockRules();
    }
    markHandled(u.href, msg.originalUrl);
    await openUrl(u.href, msg.mode, sender);
    return { ok: true };
  },
  async trustDomain(msg) {
    const s = await getSettings();
    const domain = msg.domain.toLowerCase().replace(/^www\./, '');
    if (!s.trustedDomains.includes(domain)) await updateSettings({ trustedDomains: [...s.trustedDomains, domain] });
    engine.clearCache();
    await syncBlockRules();
    return { ok: true };
  },
  async getEvent(msg) {
    const { history = [] } = await chrome.storage.local.get('history');
    return { event: history.find((e) => e.id === msg.id) || null };
  },
  async warningPageBlocked(msg) {
    // Reached through a declarativeNetRequest rule: record the blocked attempt.
    const { result, settings } = await classify(msg.url);
    const event = await recordEvent(result, { source: 'navigation', action: 'blocked' }, settings);
    await onThreat(event, result, settings, msg.tabId);
    return { event, result, allowOverride: settings.allowOverrideOnBlock };
  },
  async analyse(msg) {
    // Manual URL tester in the dashboard/popup: not recorded in history.
    const { result } = await classify(msg.url);
    return { result };
  },
  async modelStatus() {
    return engine.status();
  },
  async safeTab(msg, sender) {
    const tabId = msg.tabId ?? sender.tab?.id;
    if (tabId == null) return {};
    const tab = await chrome.tabs.get(tabId);
    if (msg.back && tab) {
      try { await chrome.tabs.goBack(tabId); return {}; } catch { /* no history */ }
    }
    await chrome.tabs.update(tabId, { url: 'chrome://newtab/' });
    return {};
  },
};

chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  if (msg?.target === 'offscreen') return false;
  const h = Object.hasOwn(handlers, msg?.type) ? handlers[msg.type] : null;
  if (!h) return false;
  h(msg, sender).then(sendResponse, (e) => {
    console.error('[SecondCursor]', msg.type, e);
    sendResponse({ error: String(e?.message || e) });
  });
  return true;
});

chrome.storage.onChanged.addListener((changes, area) => {
  if (area === 'local' && changes.settings) {
    engine.clearCache();
    syncBlockRules().catch(() => {});
  }
});

chrome.runtime.onInstalled.addListener(async (details) => {
  await ensureDefaults();
  await syncBlockRules();
  if (details.reason === 'install') chrome.tabs.create({ url: chrome.runtime.getURL('dashboard/index.html#/') });
});
chrome.runtime.onStartup.addListener(() => { ensureDefaults(); syncBlockRules(); });

// Warm the model so the first click is fast.
engine.status().catch((e) => console.error('[SecondCursor] model init failed', e));
