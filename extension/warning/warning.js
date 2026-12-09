// Full-page block screen used by the navigation guard and declarativeNetRequest rules.
const $ = (id) => document.getElementById(id);
const send = (msg) => chrome.runtime.sendMessage(msg);

function render(event, result, allowOverride) {
  const url = result?.url || event?.url || '(unknown)';
  const score = result?.score ?? event?.score;
  $('url').textContent = url;
  $('verdict').textContent = (result?.verdict || event?.verdict) === 'phishing' ? 'HIGH-CONFIDENCE PHISHING' : 'UNCERTAIN';
  $('score').textContent = score == null ? '—' : score >= 0.9995 ? '>99.9%' : `${(score * 100).toFixed(1)}%`;
  $('domain').textContent = result?.registrable || event?.host || '—';
  const reasons = result?.reasons || event?.reasons || [];
  $('reasons').replaceChildren(...reasons.slice(0, 8).map((r) => Object.assign(document.createElement('li'), { textContent: r })));
  if (allowOverride && url.startsWith('http')) {
    const b = $('proceed');
    b.classList.remove('hidden');
    b.onclick = async () => {
      if (!confirm(`Open ${new URL(url).hostname} even though it was classified as phishing?`)) return;
      await send({ type: 'navigate', url, mode: 'same', proceeded: true, eventId: event?.id });
    };
  }
}

async function main() {
  const tab = await chrome.tabs.getCurrent();
  $('back').onclick = () => send({ type: 'safeTab', tabId: tab?.id, back: true });
  const params = new URLSearchParams(location.search);
  const eventId = params.get('event');
  const { settings = {} } = await chrome.storage.local.get('settings');
  if (eventId) {
    const { event } = await send({ type: 'getEvent', id: eventId });
    const { result } = event?.url ? await send({ type: 'analyse', url: event.url }) : {};
    render(event, result, settings.allowOverrideOnBlock);
  } else if (params.get('dnr')) {
    // Blocked by a declarativeNetRequest rule before the request was sent; only the host is known.
    const url = `http://${params.get('dnr')}/`;
    const r = await send({ type: 'warningPageBlocked', url, tabId: tab?.id });
    render(r.event, r.result, r.allowOverride);
  }
}
main().catch((e) => { $('url').textContent = `Could not load details: ${e.message}`; });
