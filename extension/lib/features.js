// Second Cursor hostname feature extractor (JavaScript port).
// MUST stay behaviourally identical to ml/features.py — verified by
// tests/feature_parity.test.mjs against vectors produced by the Python pipeline.

const IPV4 = /^\d{1,3}(\.\d{1,3}){3}$/;
const NON_LETTER = /[^a-z]+/;

export function extractHost(url) {
  let s = (url || '').trim().toLowerCase();
  const i = s.indexOf('://');
  if (i !== -1) s = s.slice(i + 3);
  let end = s.length;
  for (const ch of ['/', '?', '#', '\\']) {
    const j = s.indexOf(ch);
    if (j !== -1 && j < end) end = j;
  }
  s = s.slice(0, end);
  const at = s.lastIndexOf('@');
  if (at !== -1) s = s.slice(at + 1);
  if (s.startsWith('[')) {
    const close = s.indexOf(']');
    return close !== -1 ? s.slice(0, close + 1) : s;
  }
  const colon = s.indexOf(':');
  if (colon !== -1) s = s.slice(0, colon);
  while (s.endsWith('.')) s = s.slice(0, -1);
  if (s.startsWith('www.')) s = s.slice(4);
  return s;
}

function maxRun(s, pred) {
  let best = 0, cur = 0;
  for (const ch of s) {
    if (pred(ch)) { cur += 1; if (cur > best) best = cur; } else cur = 0;
  }
  return best;
}

const isLetter = (ch) => ch >= 'a' && ch <= 'z';
const isDigit = (ch) => ch >= '0' && ch <= '9';
const charClass = (ch) => (isLetter(ch) ? 0 : isDigit(ch) ? 1 : 2);

export class FeatureExtractor {
  constructor(config) {
    this.config = config;
    this.featureNames = [...config.feature_names];
    this.multiSuffixes = new Set(config.multi_label_suffixes);
    this.sharedSuffixes = new Set(config.shared_hosting_suffixes);
    this.allSuffixes = new Set([...this.multiSuffixes, ...this.sharedSuffixes]);
    this.maxSuffixLabels = Math.max(...[...this.allSuffixes].map((x) => x.split('.').length));
    this.suspicious = [...config.suspicious_keywords];
    this.brands = [...config.brand_keywords];
    this.vowels = new Set(config.vowels.split(''));
    this.tldRisk = config.tld_risk || {};
    this.tldRiskDefault = config.tld_risk_default ?? 0;
  }

  splitHost(host) {
    const isIp = IPV4.test(host) || host.startsWith('[') ? 1 : 0;
    const labels = host ? host.split('.') : [];
    if (isIp || labels.length === 0) {
      return { labels, suffix: '', suffixLabels: 0, sld: host, subLabels: [], shared: 0, isIp };
    }
    const n = labels.length;
    let k = 1, shared = 0;
    for (let m = Math.min(this.maxSuffixLabels, n); m > 1; m--) {
      const cand = labels.slice(n - m).join('.');
      if (this.allSuffixes.has(cand)) {
        k = m;
        shared = this.sharedSuffixes.has(cand) ? 1 : 0;
        break;
      }
    }
    const suffix = labels.slice(n - k).join('.');
    let sld = '', sub = [];
    if (n > k) { sld = labels[n - k - 1]; sub = labels.slice(0, n - k - 1); }
    return { labels, suffix, suffixLabels: k, sld, subLabels: sub, shared, isIp: 0 };
  }

  registrableDomain(host) {
    const p = this.splitHost(host);
    if (p.isIp || !p.sld) return host;
    return `${p.sld}.${p.suffix}`;
  }

  keywordCount(host, tokens, words) {
    let c = 0;
    for (const w of words) {
      if (w.length >= 5) { if (host.includes(w)) c += 1; } else if (tokens.has(w)) c += 1;
    }
    return c;
  }

  /** Returns { vector, named, parts } for a bare hostname. */
  extractFromHost(host) {
    const p = this.splitHost(host);
    const n = host.length;
    const labels = p.labels;
    let letters = 0, digits = 0, vowels = 0, hyphens = 0;
    const counts = new Map();
    for (const ch of host) {
      if (isLetter(ch)) letters++;
      if (isDigit(ch)) digits++;
      if (this.vowels.has(ch)) vowels++;
      if (ch === '-') hyphens++;
      counts.set(ch, (counts.get(ch) || 0) + 1);
    }
    let entropy = 0;
    for (const c of counts.values()) { const q = c / n; entropy -= q * Math.log2(q); }

    let clsRun = 0, cur = 0, prev = -1;
    for (const ch of host) {
      const k = charClass(ch);
      cur = k === prev ? cur + 1 : 1;
      prev = k;
      if (cur > clsRun) clsRun = cur;
    }

    const tokens = new Set(host.split(NON_LETTER).filter(Boolean));
    const brandCount = this.keywordCount(host, tokens, this.brands);
    const sld = p.sld;
    let impersonation = 0, impersonatedBrand = null;
    if (!p.isIp) {
      for (const b of this.brands) {
        const hit = b.length >= 5 ? host.includes(b) : tokens.has(b);
        if (hit && sld !== b) { impersonation = 1; impersonatedBrand = b; break; }
      }
    }
    const labelLens = labels.map((x) => x.length);
    const tld = labels.length && !p.isIp ? labels[labels.length - 1] : '';
    const tldRisk = Object.prototype.hasOwnProperty.call(this.tldRisk, tld) ? this.tldRisk[tld] : this.tldRiskDefault;

    const f = {
      host_length: n,
      num_labels: labels.length,
      sld_length: sld.length,
      suffix_length: p.suffix.length,
      suffix_label_count: p.suffixLabels,
      num_hyphens: hyphens,
      num_digits: digits,
      digit_ratio: n ? digits / n : 0,
      letter_ratio: n ? letters / n : 0,
      vowel_ratio: letters ? vowels / letters : 0,
      max_label_length: labelLens.length ? Math.max(...labelLens) : 0,
      mean_label_length: labelLens.length ? labelLens.reduce((a, b) => a + b, 0) / labelLens.length : 0,
      max_consonant_run: maxRun(host, (ch) => isLetter(ch) && !this.vowels.has(ch)),
      max_digit_run: maxRun(host, isDigit),
      char_class_continuation: n ? clsRun / n : 0,
      entropy,
      unique_char_ratio: n ? counts.size / n : 0,
      is_ip: p.isIp,
      has_punycode: host.includes('xn--') ? 1 : 0,
      is_shared_hosting: p.shared,
      suspicious_keyword_count: this.keywordCount(host, tokens, this.suspicious),
      brand_keyword_count: brandCount,
      brand_impersonation: impersonation,
      sld_hyphens: sld.split('-').length - 1,
      sld_digits: [...sld].filter(isDigit).length,
      tld_risk: tldRisk,
    };
    return {
      vector: this.featureNames.map((name) => f[name]),
      named: f,
      parts: { host, sld, suffix: p.suffix, tld, registrable: this.registrableDomain(host), impersonatedBrand },
    };
  }

  /** Scores the registrable domain (see ml/features.py for why); parts.host keeps the full hostname. */
  extract(url) {
    const host = extractHost(url);
    const registrable = this.registrableDomain(host);
    const r = this.extractFromHost(registrable);
    const subdomain = host.length > registrable.length && host.endsWith('.' + registrable) ? host.slice(0, -(registrable.length + 1)) : '';
    r.parts = { ...r.parts, host, registrable, subdomain };
    return r;
  }
}
