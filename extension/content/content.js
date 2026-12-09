// Second Cursor content script.
// Privacy: this script reads ONLY hyperlink destinations (href / Gmail's
// data-saferedirecturl). It never reads email bodies, form fields, passwords,
// attachments or page text, and never sends anything off the device.
(() => {
  if (window.__secondCursorLoaded) return;
  window.__secondCursorLoaded = true;

  const IS_GMAIL = location.hostname === 'mail.google.com';
  const verdictCache = new Map(); // destination href -> { verdict, score }
  const pending = new Set();
  let highlight = true;
  let disabled = false;

  const alive = () => { try { return !!chrome.runtime?.id; } catch { return false; } };
  const send = (msg) => new Promise((resolve) => {
    if (!alive()) return resolve(null);
    try {
      chrome.runtime.sendMessage(msg, (r) => { void chrome.runtime.lastError; resolve(r || null); });
    } catch { resolve(null); }
  });

  // Voice-alert fallback when chrome.tts is unavailable (top frame only).
  if (window === window.top) {
    chrome.runtime.onMessage.addListener((msg) => {
      if (msg?.type !== 'speakFallback' || !('speechSynthesis' in window)) return;
      speechSynthesis.cancel();
      speechSynthesis.speak(new SpeechSynthesisUtterance(String(msg.text)));
    });
  }

  // ------------------------------------------------------- destination URL
  function destinationOf(a) {
    let href = a.href;
    if (href && typeof href === 'object' && 'baseVal' in href) href = href.baseVal; // SVG <a>
    // Gmail stores its redirect wrapper here; the engine unwraps it to the real target.
    const safe = a.getAttribute && a.getAttribute('data-saferedirecturl');
    if ((!href || !/^https?:/i.test(href)) && safe) href = safe;
    if (!href || !/^https?:/i.test(href)) return null;
    return href;
  }

  function needsCheck(href) {
    let u;
    try { u = new URL(href); } catch { return false; }
    if (u.origin !== location.origin) return true;
    // Same-origin redirect endpoints (e.g. google.com/url?q=...) still lead elsewhere.
    return /\/(url|l\.php|redirect|out)$/.test(u.pathname) || /[?&](q|url|u|target|dest)=https?/i.test(u.search);
  }

  function anchorFromEvent(e) {
    for (const el of e.composedPath ? e.composedPath() : []) {
      if (!(el instanceof Element)) continue;
      if (el.id === 'second-cursor-overlay-host') return null;
      const tag = el.tagName && el.tagName.toLowerCase();
      if ((tag === 'a' || tag === 'area') && (el.hasAttribute('href') || el.hasAttribute('data-saferedirecturl'))) return el;
    }
    return null;
  }

  function openModeOf(e, a) {
    if (e.type === 'auxclick') return 'background';
    if (e.ctrlKey || e.metaKey) return e.shiftKey ? 'newTab' : 'background';
    if (e.shiftKey) return 'newWindow';
    const t = (a.getAttribute('target') || '').toLowerCase();
    if (t && !['_self', '_top', '_parent'].includes(t)) return 'newTab';
    if (IS_GMAIL) return 'newTab'; // Gmail opens message links in a new tab
    return 'same';
  }

  function go(url, mode, extra = {}) {
    if (mode === 'same' && window !== window.top) {
      // Link inside an iframe targeting that frame: navigate the frame itself.
      send({ type: 'navigate', url, mode: 'frame', ...extra }); // records the decision only
      window.location.href = url;
      return;
    }
    send({ type: 'navigate', url, mode, ...extra });
  }

  // ---------------------------------------------------------- click guard
  async function onClick(e) {
    if (disabled) return;
    if (e.type === 'click' && e.button !== 0) return;
    if (e.type === 'auxclick' && e.button !== 1) return;
    const a = anchorFromEvent(e);
    if (!a) return;
    const href = destinationOf(a);
    if (!href || !needsCheck(href) || !alive()) return;

    const cached = verdictCache.get(href);
    if (cached && cached.verdict === 'safe') {
      send({ type: 'nativeAllowed', url: href, pageUrl: location.href });
      return; // let the browser / Gmail navigate normally
    }

    // Unknown or risky: stop the navigation before it happens, then decide.
    e.preventDefault();
    e.stopImmediatePropagation();
    const mode = openModeOf(e, a);
    const r = await send({ type: 'classifyClick', url: href, pageUrl: location.href });
    if (!r || r.error || r.disabled || !r.result) {
      // Engine unavailable: fail open (navigate) rather than break browsing, but log it.
      if (r?.error) console.warn('[Second Cursor] classification failed, allowing navigation:', r.error);
      go(href, mode);
      return;
    }
    verdictCache.set(href, { verdict: r.result.verdict, score: r.result.score });
    if (r.action === 'allowed') {
      go(r.result.url || href, mode, { originalUrl: href });
      return;
    }
    markAnchor(a, r.result.verdict);
    showOverlay(r, mode);
  }
  window.addEventListener('click', onClick, true);
  window.addEventListener('auxclick', onClick, true);

  // ------------------------------------------------------------- prefetch
  // Pre-classifies link destinations so clicks on safe links are not delayed.
  let scanTimer = null;
  function scheduleScan() {
    if (scanTimer || disabled) return;
    scanTimer = setTimeout(scan, IS_GMAIL ? 250 : 400);
  }
  async function scan() {
    scanTimer = null;
    if (!alive()) return;
    const anchors = document.querySelectorAll('a[href], area[href], a[data-saferedirecturl]');
    const byHref = new Map();
    for (const a of anchors) {
      const href = destinationOf(a);
      if (!href || !needsCheck(href)) continue;
      const c = verdictCache.get(href);
      if (c) { markAnchor(a, c.verdict); continue; }
      if (pending.has(href)) continue;
      if (!byHref.has(href)) byHref.set(href, []);
      byHref.get(href).push(a);
      if (byHref.size >= 200) break;
    }
    if (!byHref.size) return;
    const urls = [...byHref.keys()];
    urls.forEach((u) => pending.add(u));
    const r = await send({ type: 'classifyBatch', urls });
    urls.forEach((u) => pending.delete(u));
    if (!r || r.error) return;
    if (r.disabled) { disabled = true; return; }
    highlight = r.highlight;
    for (const res of r.results) {
      verdictCache.set(res.url, { verdict: res.verdict, score: res.score });
      for (const a of byHref.get(res.url) || []) markAnchor(a, res.verdict);
    }
    if (verdictCache.size > 5000) verdictCache.clear();
  }

  function markAnchor(a, verdict) {
    if (!highlight) return;
    if (verdict === 'phishing' || verdict === 'uncertain') {
      a.setAttribute('data-second-cursor', verdict);
      ensureLinkStyle();
    }
  }
  let styled = false;
  function ensureLinkStyle() {
    if (styled) return;
    styled = true;
    adoptCss(document, `a[data-second-cursor="phishing"]{outline:2px solid #ef4444 !important;outline-offset:2px;border-radius:3px;background:rgba(239,68,68,.08)!important}
      a[data-second-cursor="uncertain"]{outline:2px dashed #f59e0b !important;outline-offset:2px;border-radius:3px}`);
  }

  // Constructable stylesheets are not blocked by page CSP (unlike <style>/<link>).
  function adoptCss(target, css) {
    try {
      const sheet = new CSSStyleSheet();
      sheet.replaceSync(css);
      target.adoptedStyleSheets = [...target.adoptedStyleSheets, sheet];
    } catch {
      const el = document.createElement('style');
      el.textContent = css;
      (target === document ? (document.head || document.documentElement) : target).appendChild(el);
    }
  }

  chrome.storage.onChanged.addListener((changes, area) => {
    if (area !== 'local' || !changes.settings) return;
    const s = changes.settings.newValue || {};
    disabled = s.protectionEnabled === false;
    highlight = s.highlightLinks !== false;
    verdictCache.clear();
    if (!disabled) scheduleScan();
  });

  const observer = new MutationObserver((muts) => {
    for (const m of muts) {
      if (m.type === 'attributes' || [...m.addedNodes].some((n) => n.nodeType === 1)) { scheduleScan(); return; }
    }
  });
  function startObserving() {
    observer.observe(document.documentElement, { childList: true, subtree: true, attributes: true, attributeFilter: ['href', 'data-saferedirecturl'] });
    scheduleScan();
  }
  if (document.documentElement) startObserving();
  else document.addEventListener('DOMContentLoaded', startObserving, { once: true });

  // -------------------------------------------------------------- overlay
  // Built with DOM APIs (no innerHTML) so it works on Trusted-Types pages such as Gmail.
  const OVERLAY_CSS = `
    :host{all:initial}
    .backdrop{position:fixed;inset:0;display:flex;align-items:center;justify-content:center;padding:24px;
      background:rgba(4,8,22,.78);backdrop-filter:blur(6px);font-family:Inter,Segoe UI,system-ui,-apple-system,sans-serif;
      animation:fade .18s ease-out}
    .card{width:min(640px,100%);max-height:calc(100vh - 48px);overflow:auto;border-radius:18px;padding:28px;color:#e6ecff;
      background:linear-gradient(160deg,#0b1430 0%,#0a1026 100%);box-shadow:0 30px 80px rgba(0,0,0,.6);
      border:1px solid rgba(239,68,68,.55);animation:pop .22s cubic-bezier(.2,.9,.3,1.2)}
    .caution .card{border-color:rgba(245,158,11,.6)}
    .head{display:flex;gap:16px;align-items:center;margin-bottom:18px}
    .shield{width:56px;height:56px;border-radius:14px;display:grid;place-items:center;font-size:28px;flex:none;
      background:radial-gradient(circle at 30% 30%,#f87171,#b91c1c);box-shadow:0 0 0 6px rgba(239,68,68,.15),0 0 32px rgba(239,68,68,.55)}
    .caution .shield{background:radial-gradient(circle at 30% 30%,#fbbf24,#b45309);box-shadow:0 0 0 6px rgba(245,158,11,.15),0 0 32px rgba(245,158,11,.45)}
    .brand{font-size:11px;letter-spacing:.14em;color:#67e8f9;font-weight:700}
    h1{margin:4px 0 0;font-size:24px;line-height:1.2;color:#fff;font-weight:750}
    h2{font-size:13px;margin:20px 0 8px;color:#93a4d4;text-transform:uppercase;letter-spacing:.08em}
    .url{font-family:ui-monospace,Consolas,monospace;font-size:13px;padding:12px 14px;border-radius:10px;word-break:break-all;
      background:rgba(239,68,68,.1);border:1px solid rgba(239,68,68,.35);color:#fecaca;max-height:90px;overflow:auto}
    .caution .url{background:rgba(245,158,11,.08);border-color:rgba(245,158,11,.35);color:#fde68a}
    .note{font-size:12px;color:#67e8f9;margin-top:8px}
    .grid{display:grid;grid-template-columns:repeat(3,1fr);gap:10px;margin-top:16px}
    .metric{background:#0f1a3d;border:1px solid #1e2b5c;border-radius:10px;padding:10px 12px}
    .metric span{display:block;font-size:11px;color:#8b9bc9;margin-bottom:4px}
    .metric b{font-size:14px;color:#fff;word-break:break-word}
    .tag{color:#fca5a5!important}.caution .tag{color:#fcd34d!important}
    ul{margin:0;padding-left:18px;font-size:14px;line-height:1.55;color:#cdd6f6}
    li{margin:3px 0}
    .actions{display:flex;flex-wrap:wrap;gap:10px;margin-top:22px}
    button{font:inherit;font-size:14px;font-weight:650;border-radius:10px;padding:11px 16px;cursor:pointer;border:1px solid transparent}
    .primary{background:linear-gradient(135deg,#22d3ee,#3b82f6);color:#04101f;box-shadow:0 8px 24px rgba(34,211,238,.3)}
    .primary:hover{filter:brightness(1.08)}
    .ghost{background:transparent;color:#aab6dd;border-color:#2a3a70}
    .ghost:hover{color:#fff;border-color:#4b5fa8}
    .foot{margin-top:18px;font-size:12px;color:#6b7aa8}
    @media (max-width:560px){.grid{grid-template-columns:1fr}}
    @keyframes fade{from{opacity:0}to{opacity:1}}
    @keyframes pop{from{transform:scale(.94);opacity:0}to{transform:scale(1);opacity:1}}`;

  function h(tag, attrs = {}, ...children) {
    const el = document.createElement(tag);
    for (const [k, v] of Object.entries(attrs)) {
      if (v == null || v === false) continue;
      if (k === 'class') el.className = v; else el.setAttribute(k, v);
    }
    for (const c of children.flat()) if (c != null && c !== false) el.append(c instanceof Node ? c : String(c));
    return el;
  }

  function showOverlay(r, mode) {
    const res = r.result;
    document.getElementById('second-cursor-overlay-host')?.remove();
    const host = document.createElement('div');
    host.id = 'second-cursor-overlay-host';
    host.style.cssText = 'all:initial;position:fixed;inset:0;z-index:2147483647;';
    const root = host.attachShadow({ mode: 'open' });
    adoptCss(root, OVERLAY_CSS);
    const phishing = res.verdict === 'phishing';
    const blocked = r.action === 'blocked';
    const canProceed = !blocked || r.allowOverride;
    const pct = res.score == null ? '—' : res.score >= 0.9995 ? '>99.9%' : res.score < 0.0005 ? '<0.1%' : `${(res.score * 100).toFixed(1)}%`;
    const domain = res.registrable || res.host;

    const back = h('button', { class: 'primary', id: 'sc-back' }, '← Return to safety');
    const proceed = canProceed ? h('button', { class: 'ghost', id: 'sc-proceed' }, blocked ? 'I understand the risk — open anyway' : 'Proceed anyway') : null;
    const trust = !phishing ? h('button', { class: 'ghost', id: 'sc-trust' }, `Trust ${domain}`) : null;

    const card = h('div', { class: 'card' },
      h('div', { class: 'head' },
        h('div', { class: 'shield' }, phishing ? '⛔' : '⚠'),
        h('div', {}, h('div', { class: 'brand' }, 'SECOND CURSOR · LOCAL AI PROTECTION'),
          h('h1', { id: 'sc-title' }, blocked ? 'Dangerous link blocked' : 'This link may be unsafe'))),
      h('div', { class: 'url', title: res.url, 'data-testid': 'sc-url' }, res.url),
      res.unwrappedFrom?.length ? h('div', { class: 'note' }, `Real destination revealed from: ${res.unwrappedFrom.join(' → ')}`) : null,
      h('div', { class: 'grid' },
        h('div', { class: 'metric' }, h('span', {}, 'Classification'), h('b', { class: 'tag', 'data-testid': 'sc-verdict' }, phishing ? 'HIGH-CONFIDENCE PHISHING' : 'UNCERTAIN — POSSIBLY UNSAFE')),
        h('div', { class: 'metric' }, h('span', {}, 'Model phishing probability'), h('b', { 'data-testid': 'sc-score' }, pct)),
        h('div', { class: 'metric' }, h('span', {}, 'Domain'), h('b', {}, domain))),
      h('h2', {}, 'Why Second Cursor flagged this'),
      h('ul', {}, (res.reasons || []).slice(0, 7).map((x) => h('li', {}, x))),
      h('div', { class: 'actions' }, back, proceed, trust),
      h('div', { class: 'foot' }, 'Analysed on this device by your locally trained model. No data left your browser.'));
    root.append(h('div', { class: `backdrop ${phishing ? 'danger' : 'caution'}`, role: 'alertdialog', 'aria-modal': 'true', 'aria-labelledby': 'sc-title' }, card));
    document.documentElement.appendChild(host);

    const close = () => { host.remove(); document.removeEventListener('keydown', onKey, true); };
    const onKey = (ev) => { if (ev.key === 'Escape') { ev.stopPropagation(); close(); } };
    document.addEventListener('keydown', onKey, true);
    back.addEventListener('click', close);
    back.focus();
    proceed?.addEventListener('click', () => {
      close();
      verdictCache.delete(res.originalUrl);
      go(res.url, mode, { proceeded: true, eventId: r.eventId, originalUrl: res.originalUrl });
    });
    trust?.addEventListener('click', async () => {
      await send({ type: 'trustDomain', domain });
      verdictCache.clear();
      close();
      go(res.url, mode, { proceeded: true, eventId: r.eventId, originalUrl: res.originalUrl });
    });
  }
})();
