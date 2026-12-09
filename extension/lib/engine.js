// Second Cursor classification engine: URL -> { verdict, score, reasons }.
// Environment-agnostic: the caller supplies the onnxruntime module and an asset
// loader, so the same code runs in the MV3 service worker and in Node tests.
import { FeatureExtractor } from './features.js';
import { parseHttpUrl, unwrapRedirects, ruleChecks, hostMatches } from './url-utils.js';
import { BUILTIN_ALLOWLIST } from './allowlist.js';

export const VERDICT = { SAFE: 'safe', UNCERTAIN: 'uncertain', PHISHING: 'phishing', SKIPPED: 'skipped' };

// Human-readable explanations for model inputs that are unusual compared with
// legitimate training hostnames (95th percentile of legitimate training data).
const EXPLAIN = {
  host_length: (v, s) => `Unusually long hostname (${v} chars; 95% of legitimate domains ≤ ${s.p95}).`,
  num_subdomain_labels: (v, s) => `Many subdomain levels (${v}; 95% of legitimate domains ≤ ${s.p95}).`,
  num_hyphens: (v, s) => `Many hyphens in the hostname (${v}).`,
  num_digits: (v, s) => `Many digits in the hostname (${v}).`,
  max_digit_run: (v, s) => `Long run of digits in the hostname (${v}).`,
  entropy: (v, s) => `Random-looking hostname (character entropy ${v.toFixed(2)}).`,
  max_consonant_run: (v, s) => `Unpronounceable character sequence (${v} consonants in a row).`,
  suspicious_keyword_count: (v) => `Hostname contains ${v} phishing-associated word(s) (e.g. login, verify, secure).`,
};

/** Loopback, private-range IPv4, link-local, IPv6 loopback/ULA and single-label intranet names. */
export function isLocalHost(hostname) {
  const h = hostname.toLowerCase().replace(/\.$/, '');
  if (h === 'localhost' || h.endsWith('.localhost') || h.endsWith('.local') || h.endsWith('.internal')) return true;
  if (h.startsWith('[')) return h === '[::1]' || /^\[f[cd]/.test(h) || /^\[fe80/.test(h);
  const m = h.match(/^(\d+)\.(\d+)\.(\d+)\.(\d+)$/);
  if (m) {
    const [a, b] = [+m[1], +m[2]];
    return a === 127 || a === 10 || a === 0 || (a === 192 && b === 168) || (a === 172 && b >= 16 && b <= 31) || (a === 169 && b === 254);
  }
  return !h.includes('.');
}

// Brand keywords that are also ordinary words / common path segments (e.g. /office/login).
const GENERIC_BRAND_WORDS = new Set(['office', 'orange', 'steam', 'visa', 'zoom', 'booking', 'ledger', 'blockchain', 'connect', 'att', 'anz', 'nab', 'rbc', 'aeon', 'smbc', 'amex', 'aol', 'irs']);
const CRED_ACTION = /(^|[^a-z])(log-?in|sign-?in|log-?on|webscr|verify|verification|password|passwd|authenticate|unlock|suspended|account-?update|update-?account)([^a-z]|$)/;

/** Returns the brand whose sign-in page the URL path imitates on a foreign domain, else null. */
export function brandCredentialPath(url, registrable, brands) {
  let path;
  try { path = decodeURIComponent(url.pathname + url.search).toLowerCase(); } catch { path = (url.pathname + url.search).toLowerCase(); }
  if (!CRED_ACTION.test(path)) return null;
  // "Sign in with Google" / "login via Facebook" OAuth buttons and their docs are normal.
  if (/(log-?in|sign-?in|log-?on)[-_ ]?(with|via|using)[-_ ]/.test(path)) return null;
  const tokens = new Set(path.split(/[^a-z0-9]+/).filter(Boolean));
  const reg = (registrable || '').toLowerCase();
  for (const b of brands) {
    if (GENERIC_BRAND_WORDS.has(b) || b.length < 4) continue;
    if (reg.includes(b)) continue; // brand-named domains are scored by the model itself
    if (tokens.has(b)) return b;
  }
  return null;
}

export class Engine {
  constructor({ ort, loadJson, loadBinary }) {
    this.ort = ort;
    this.loadJson = loadJson;
    this.loadBinary = loadBinary;
    this.ready = null;
    this.cache = new Map();
  }

  init() {
    if (!this.ready) {
      this.ready = (async () => {
        const [config, meta, metrics] = await Promise.all([
          this.loadJson('model/feature_config.json'),
          this.loadJson('model/model_meta.json'),
          this.loadJson('model/metrics.json'),
        ]);
        this.fx = new FeatureExtractor(config);
        this.meta = meta;
        this.metrics = metrics;
        const bytes = await this.loadBinary('model/model.onnx');
        this.session = await this.ort.InferenceSession.create(bytes, { executionProviders: ['wasm'] });
      })().catch((e) => { this.ready = null; throw e; });
    }
    return this.ready;
  }

  clearCache() { this.cache.clear(); }

  async predict(vectors) {
    const d = this.fx.featureNames.length;
    const data = new Float32Array(vectors.length * d);
    vectors.forEach((v, i) => data.set(v, i * d));
    const out = await this.session.run({ [this.meta.onnx.input]: new this.ort.Tensor('float32', data, [vectors.length, d]) });
    const probs = out[this.meta.onnx.probability_output].data;
    return vectors.map((_, i) => Number(probs[i * 2 + this.meta.onnx.positive_class_index]));
  }

  /**
   * Classify many URLs. settings: { thresholds?, trustedDomains?, sessionAllowed? (Set of hosts) }
   */
  async classifyMany(rawUrls, settings = {}) {
    await this.init();
    const th = {
      uncertain: settings.thresholds?.uncertain ?? this.meta.thresholds.uncertain,
      phishing: settings.thresholds?.phishing ?? this.meta.thresholds.phishing,
    };
    const trusted = settings.trustedDomains || [];
    const sessionAllowed = settings.sessionAllowed || new Set();
    const results = new Array(rawUrls.length);
    const toScore = [];

    rawUrls.forEach((raw, i) => {
      const key = `${th.uncertain}|${th.phishing}|${trusted.join(',')}|${raw}`;
      if (this.cache.has(key) && !sessionAllowed.size) { results[i] = this.cache.get(key); return; }
      const parsed = parseHttpUrl(raw);
      if (!parsed) { results[i] = { url: raw, verdict: VERDICT.SKIPPED, reasons: [], score: null }; return; }
      const { url, chain } = unwrapRedirects(parsed);
      const f = this.fx.extract(url.href);
      const host = f.parts.host;
      const base = {
        url: url.href, originalUrl: raw, host, registrable: f.parts.registrable,
        unwrappedFrom: chain, score: null, thresholds: th, reasons: [], modelReasons: [], ruleFindings: [],
      };
      if (isLocalHost(url.hostname)) {
        results[i] = { ...base, verdict: VERDICT.SKIPPED, source: 'local', reasons: ['Local / private-network address — outside the model’s scope (public websites).'] };
        return;
      }
      const userTrusted = trusted.find((d) => hostMatches(host, d));
      if (userTrusted) { results[i] = { ...base, verdict: VERDICT.SAFE, source: 'trusted', reasons: [`Domain ${userTrusted} is in your trusted list.`] }; return; }
      const builtin = BUILTIN_ALLOWLIST.find((d) => hostMatches(host, d));
      if (builtin) { results[i] = { ...base, verdict: VERDICT.SAFE, source: 'allowlist', reasons: [`${builtin} is on the built-in list of well-known domains.`] }; return; }
      toScore.push({ i, key, base, f, url, allowedByUser: sessionAllowed.has(host) });
    });

    if (toScore.length) {
      const probs = await this.predict(toScore.map((x) => x.f.vector));
      toScore.forEach((x, j) => {
        const r = this.finish(x, probs[j], th);
        results[x.i] = r;
        if (!x.allowedByUser) {
          this.cache.set(x.key, r);
          if (this.cache.size > 5000) this.cache.delete(this.cache.keys().next().value);
        }
      });
    }
    return results;
  }

  async classify(raw, settings) {
    return (await this.classifyMany([raw], settings))[0];
  }

  finish({ base, f, url, allowedByUser }, p, th) {
    const named = f.named;
    const stats = this.meta.legit_feature_stats;
    const modelReasons = [];
    if (named.tld_risk >= 0.6) {
      modelReasons.push(`The ".${f.parts.tld}" domain ending had a ${(named.tld_risk * 100).toFixed(0)}% phishing rate in the training data.`);
    }
    if (named.is_shared_hosting) modelReasons.push(`Hosted on a shared hosting platform (${f.parts.suffix}) where anyone can publish a site.`);
    if (named.brand_impersonation) modelReasons.push(`Hostname uses the brand name "${f.parts.impersonatedBrand}" on a different domain.`);
    if (named.is_ip) modelReasons.push('Hostname is an IP address.');
    for (const [k, fn] of Object.entries(EXPLAIN)) {
      const s = stats[k];
      if (s && named[k] > s.p95 && named[k] > 0) modelReasons.push(fn(named[k], s));
    }
    const ruleFindings = ruleChecks(url, f.parts);
    // The model scores the registrable domain only, so subdomain abuse is handled here.
    const sub = f.parts.subdomain;
    if (sub) {
      const tokens = new Set(sub.split(/[^a-z]+/).filter(Boolean));
      const brand = this.fx.brands.find((b) => (b.length >= 5 ? sub.includes(b) : tokens.has(b)) && f.parts.sld !== b);
      if (brand) {
        ruleFindings.unshift({ severity: 'strong', code: 'brand_subdomain', text: `The address starts with "${brand}" but the site actually belongs to ${f.parts.registrable}.` });
      }
      if (sub.split('.').length >= 3) {
        ruleFindings.push({ severity: 'medium', code: 'deep_subdomain', text: `Unusually deep subdomain chain (${sub.split('.').length} levels) in front of ${f.parts.registrable}.` });
      }
    }
    // Phishing kits are often uploaded to compromised or throw-away sites whose domain
    // looks harmless (e.g. bakery.com/wp-includes/paypal/signin.php). The hostname model
    // cannot see that, so a brand name together with a credential action in the PATH of a
    // domain that does not belong to the brand is treated as a strong signal.
    const pathBrand = brandCredentialPath(url, f.parts.registrable, this.fx.brands);
    if (pathBrand) {
      ruleFindings.unshift({ severity: 'strong', code: 'brand_cred_path', text: `The link path imitates a "${pathBrand}" sign-in page, but the site belongs to ${f.parts.registrable}.` });
    }
    let verdict = p >= th.phishing ? VERDICT.PHISHING : p >= th.uncertain ? VERDICT.UNCERTAIN : VERDICT.SAFE;
    let escalated = false;
    if (verdict === VERDICT.SAFE && ruleFindings.some((r) => r.severity === 'strong')) {
      verdict = VERDICT.UNCERTAIN;
      escalated = true;
    }
    const reasons = [];
    if (verdict !== VERDICT.SAFE) {
      reasons.push(...modelReasons.slice(0, 4));
      reasons.push(...ruleFindings.filter((r) => r.severity !== 'info').map((r) => r.text));
      if (escalated) reasons.push('Model score was low, but a strong warning rule matched — treated as uncertain.');
      if (!reasons.length) reasons.push('The hostname’s overall character pattern resembles phishing domains in the training data.');
      reasons.push(...ruleFindings.filter((r) => r.severity === 'info').map((r) => r.text));
    }
    return {
      ...base, verdict, score: p, source: 'model', escalatedByRule: escalated, allowedByUser,
      modelReasons, ruleFindings, reasons, confidence: verdict === VERDICT.SAFE ? 1 - p : p,
    };
  }
}
