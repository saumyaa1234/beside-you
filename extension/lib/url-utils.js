// URL helpers: parsing, redirect-wrapper unwrapping and transparent rule checks.
// Rules complement the hostname model with path/structure signals the PhiUSIIL
// dataset cannot teach (its legitimate URLs never have paths). They are shown to
// the user separately from the model score.

export function parseHttpUrl(raw) {
  try {
    const u = new URL(raw);
    if (u.protocol !== 'http:' && u.protocol !== 'https:') return null;
    return u;
  } catch {
    return null;
  }
}

// Known click-tracking / safety wrappers that carry the real destination in a query parameter.
const WRAPPERS = [
  { test: (u) => /(^|\.)google\.[a-z.]+$/.test(u.hostname) && u.pathname === '/url', params: ['q', 'url'], name: 'Google redirect' },
  { test: (u) => u.hostname.endsWith('.safelinks.protection.outlook.com'), params: ['url'], name: 'Outlook Safe Links' },
  { test: (u) => /^(l|lm)\.facebook\.com$/.test(u.hostname) && u.pathname === '/l.php', params: ['u'], name: 'Facebook link shim' },
  { test: (u) => u.hostname === 'l.instagram.com', params: ['u'], name: 'Instagram link shim' },
  { test: (u) => u.hostname === 'www.youtube.com' && u.pathname === '/redirect', params: ['q'], name: 'YouTube redirect' },
  { test: (u) => u.hostname === 'out.reddit.com', params: ['url'], name: 'Reddit redirect' },
  { test: (u) => u.hostname === 'slack-redir.net', params: ['url'], name: 'Slack redirect' },
];

/** Follows up to 3 levels of known redirect wrappers. Returns { url: URL, chain: [names] }. */
export function unwrapRedirects(u) {
  const chain = [];
  let cur = u;
  for (let i = 0; i < 3; i++) {
    const w = WRAPPERS.find((x) => x.test(cur));
    if (!w) break;
    let next = null;
    for (const p of w.params) {
      const v = cur.searchParams.get(p);
      if (v) { next = parseHttpUrl(v); if (next) break; }
    }
    if (!next) break;
    chain.push(w.name);
    cur = next;
  }
  return { url: cur, chain };
}

const RISKY_EXT = /\.(exe|scr|msi|bat|cmd|com|pif|vbs|vbe|js|jse|hta|wsf|ps1|iso|img|apk|dmg|jar)$/i;
const CRED_WORDS = /(log-?in|sign-?in|verify|verification|account|password|passwd|credential|wallet|unlock|suspend|billing|update-?payment|secure-?login|webscr|auth)/i;

/**
 * Transparent rule checks on the full URL. Each finding has a severity:
 *  strong -> escalates a SAFE model verdict to UNCERTAIN
 *  medium / info -> shown as context only
 */
export function ruleChecks(u, featureParts) {
  const out = [];
  if (u.username || u.password) {
    out.push({ severity: 'strong', code: 'userinfo', text: "The link contains an '@' credential section, a classic trick to disguise the real destination." });
  }
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(u.hostname) || u.hostname.startsWith('[')) {
    out.push({ severity: 'strong', code: 'ip_host', text: 'The link points to a raw IP address instead of a domain name.' });
  }
  if (u.hostname.includes('xn--')) {
    out.push({ severity: 'strong', code: 'punycode', text: 'Internationalised (punycode) domain — can imitate familiar brand names with look-alike characters.' });
  }
  if (/\/ipfs\//i.test(u.pathname) || /(^|\.)ipfs\./i.test(u.hostname)) {
    out.push({ severity: 'strong', code: 'ipfs', text: 'Content served through an IPFS gateway — frequently abused to host phishing kits.' });
  }
  if (featureParts?.impersonatedBrand) {
    out.push({ severity: 'medium', code: 'brand', text: `The domain mentions "${featureParts.impersonatedBrand}" but is not that brand's own domain.` });
  }
  const pathQ = decodeSafe(u.pathname + u.search);
  if (CRED_WORDS.test(pathQ)) {
    out.push({ severity: 'medium', code: 'cred_path', text: 'The link path asks for login / account / payment actions.' });
  }
  if (RISKY_EXT.test(u.pathname)) {
    out.push({ severity: 'medium', code: 'download', text: 'The link downloads an executable or script file.' });
  }
  for (const [, v] of u.searchParams) {
    if (/^https?:\/\//i.test(v) || /^https?%3a/i.test(v)) {
      out.push({ severity: 'medium', code: 'embedded_redirect', text: 'The link carries another website address inside it (possible redirect chain).' });
      break;
    }
  }
  if (u.href.length > 200) out.push({ severity: 'info', code: 'long', text: `Very long URL (${u.href.length} characters).` });
  if (u.protocol === 'http:') out.push({ severity: 'info', code: 'http', text: 'Connection is not encrypted (HTTP).' });
  if (u.port && !['80', '443'].includes(u.port)) out.push({ severity: 'info', code: 'port', text: `Uses a non-standard port (${u.port}).` });
  return out;
}

function decodeSafe(s) {
  try { return decodeURIComponent(s); } catch { return s; }
}

/** True if host equals domain or is a subdomain of it. */
export function hostMatches(host, domain) {
  host = host.replace(/^www\./, '');
  domain = domain.replace(/^www\./, '').toLowerCase();
  return host === domain || host.endsWith('.' + domain);
}
