// Local persistence via chrome.storage.local. Nothing leaves the browser.
export const DEFAULT_SETTINGS = {
  protectionEnabled: true,
  blockHighConfidence: true,
  warnUncertain: true,
  allowOverrideOnBlock: false,
  navigationGuard: true,
  highlightLinks: true,
  notifications: true,
  voiceAlerts: true, // spoken alert (chrome.tts, offline) when a link is blocked or warned
  logSafeUrls: false, // privacy: safe links are stored as hostname only unless enabled
  thresholds: null, // null -> use model defaults from model_meta.json
  trustedDomains: [],
};

export const DEFAULT_STATS = {
  analysed: 0, safe: 0, uncertain: 0, phishing: 0, blocked: 0, warned: 0, proceeded: 0,
  bySource: { click: 0, navigation: 0, redirect: 0, popup: 0 },
  daily: {},
  firstEventAt: null,
};

const MAX_HISTORY = 1000;
const MAX_DAYS = 60;

let queue = Promise.resolve();
// Serialise read-modify-write operations inside the service worker.
function serial(fn) {
  const run = queue.then(fn, fn);
  queue = run.catch(() => {});
  return run;
}

export async function getSettings() {
  const { settings } = await chrome.storage.local.get('settings');
  return { ...DEFAULT_SETTINGS, ...(settings || {}) };
}

export function updateSettings(patch) {
  return serial(async () => {
    const s = await getSettings();
    const next = { ...s, ...patch };
    await chrome.storage.local.set({ settings: next });
    return next;
  });
}

export async function ensureDefaults() {
  const cur = await chrome.storage.local.get(['settings', 'stats', 'history', 'trustedCircle', 'alerts']);
  const patch = {};
  if (!cur.settings) patch.settings = DEFAULT_SETTINGS;
  if (!cur.stats) patch.stats = DEFAULT_STATS;
  if (!cur.history) patch.history = [];
  if (!cur.trustedCircle) patch.trustedCircle = { contacts: [], notifyOn: 'phishing' };
  if (!cur.alerts) patch.alerts = [];
  if (Object.keys(patch).length) await chrome.storage.local.set(patch);
}

const dayKey = (ts) => new Date(ts).toISOString().slice(0, 10);

/** Records one analysed link. Returns the stored event. */
export function recordEvent(result, { source, action, pageHost, tabUrlHost }, settings) {
  return serial(async () => {
    const { stats = DEFAULT_STATS, history = [] } = await chrome.storage.local.get(['stats', 'history']);
    const ts = Date.now();
    const isSafe = result.verdict === 'safe';
    const event = {
      id: `${ts.toString(36)}-${Math.random().toString(36).slice(2, 8)}`,
      ts,
      verdict: result.verdict,
      score: result.score,
      host: result.host,
      url: isSafe && !settings.logSafeUrls ? null : result.url,
      unwrappedFrom: result.unwrappedFrom || [],
      reasons: isSafe ? [] : (result.reasons || []).slice(0, 8),
      decisionSource: result.source,
      source,
      action,
      pageHost: pageHost || tabUrlHost || null,
    };
    const s = structuredClone({ ...DEFAULT_STATS, ...stats });
    s.analysed += 1;
    s[result.verdict] = (s[result.verdict] || 0) + 1;
    if (action === 'blocked') s.blocked += 1;
    if (action === 'warned') s.warned += 1;
    s.bySource[source] = (s.bySource[source] || 0) + 1;
    const dk = dayKey(ts);
    const d = s.daily[dk] || { analysed: 0, safe: 0, uncertain: 0, phishing: 0, blocked: 0 };
    d.analysed += 1;
    d[result.verdict] += 1;
    if (action === 'blocked') d.blocked += 1;
    s.daily[dk] = d;
    const days = Object.keys(s.daily).sort();
    while (days.length > MAX_DAYS) delete s.daily[days.shift()];
    if (!s.firstEventAt) s.firstEventAt = ts;
    history.unshift(event);
    if (history.length > MAX_HISTORY) history.length = MAX_HISTORY;
    await chrome.storage.local.set({ stats: s, history });
    return event;
  });
}

export function markProceeded(eventId) {
  return serial(async () => {
    const { stats = DEFAULT_STATS, history = [] } = await chrome.storage.local.get(['stats', 'history']);
    const ev = history.find((e) => e.id === eventId);
    if (!ev || ev.action === 'proceeded') return;
    ev.action = 'proceeded';
    const s = { ...DEFAULT_STATS, ...stats };
    s.proceeded = (s.proceeded || 0) + 1;
    await chrome.storage.local.set({ stats: s, history });
  });
}

export function addAlert(alert) {
  return serial(async () => {
    const { alerts = [] } = await chrome.storage.local.get('alerts');
    alerts.unshift(alert);
    if (alerts.length > 200) alerts.length = 200;
    await chrome.storage.local.set({ alerts });
  });
}
