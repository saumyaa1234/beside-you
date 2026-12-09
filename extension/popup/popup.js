const $ = (id) => document.getElementById(id);
const LABEL = { safe: 'Safe', uncertain: 'Suspicious', phishing: 'Phishing', skipped: 'Not analysed' };

async function refresh() {
  const { settings = {}, stats = {}, history = [] } = await chrome.storage.local.get(['settings', 'stats', 'history']);
  const on = settings.protectionEnabled !== false;
  $('toggle').checked = on;
  $('voiceToggle').checked = settings.voiceAlerts !== false;
  $('status').classList.toggle('off', !on);
  $('statusText').textContent = on ? 'Protection active — model runs locally' : 'Protection is turned off';
  $('sAnalysed').textContent = stats.analysed || 0;
  $('sSafe').textContent = stats.safe || 0;
  $('sUncertain').textContent = stats.uncertain || 0;
  $('sBlocked').textContent = stats.blocked || 0;
  const threats = history.filter((e) => e.verdict !== 'safe').slice(0, 6);
  if (threats.length) {
    $('recent').replaceChildren(...threats.map((e) => {
      const li = document.createElement('li');
      const h = Object.assign(document.createElement('span'), { className: 'h', textContent: e.host, title: e.url || e.host });
      const v = Object.assign(document.createElement('span'), { className: `v-${e.verdict}`, textContent: `${LABEL[e.verdict]} · ${e.action}` });
      li.append(h, v);
      return li;
    }));
  }
}

async function checkPage() {
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  if (!tab?.url || !/^https?:/.test(tab.url)) {
    $('pageHost').textContent = tab?.url ? new URL(tab.url).protocol + ' page' : '—';
    $('pageVerdict').textContent = 'Only web pages are analysed';
    $('pageVerdict').className = 'verdict v-skipped';
    return;
  }
  $('pageHost').textContent = new URL(tab.url).hostname;
  const r = await chrome.runtime.sendMessage({ type: 'analyse', url: tab.url });
  const res = r?.result;
  if (!res) { $('pageVerdict').textContent = r?.error || 'Model unavailable'; return; }
  const extra = res.source === 'model' ? ` · ${res.score >= 0.9995 ? '>99.9' : (res.score * 100).toFixed(1)}% phishing probability` : res.source === 'trusted' ? ' · trusted domain' : ' · well-known domain';
  $('pageVerdict').textContent = LABEL[res.verdict] + extra;
  $('pageVerdict').className = `verdict v-${res.verdict}`;
}

$('toggle').addEventListener('change', async (e) => {
  const { settings = {} } = await chrome.storage.local.get('settings');
  await chrome.storage.local.set({ settings: { ...settings, protectionEnabled: e.target.checked } });
});
$('voiceToggle').addEventListener('change', async (e) => {
  const { settings = {} } = await chrome.storage.local.get('settings');
  await chrome.storage.local.set({ settings: { ...settings, voiceAlerts: e.target.checked } });
});
$('openDash').onclick = () => chrome.tabs.create({ url: chrome.runtime.getURL('dashboard/index.html#/') });
$('openSettings').onclick = () => chrome.tabs.create({ url: chrome.runtime.getURL('dashboard/index.html#/settings') });
chrome.storage.onChanged.addListener(refresh);
refresh();
checkPage();
