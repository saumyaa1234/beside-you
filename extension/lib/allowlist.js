// Small built-in list of very high-traffic registrable domains that are treated as
// SAFE without model scoring. Rationale: the PhiUSIIL training data contains
// legitimate *homepages* only, so legitimate service subdomains such as
// accounts.google.com can look unusual to a hostname model. Users can add their own
// domains in Settings → Trusted domains. Note: attackers sometimes abuse content
// hosting on large platforms (e.g. shared documents/forms); an allowlist cannot
// detect that — this limitation is documented in README.md.
export const BUILTIN_ALLOWLIST = [
  'google.com', 'gmail.com', 'youtube.com', 'gstatic.com', 'googleapis.com',
  'microsoft.com', 'live.com', 'outlook.com', 'office.com', 'microsoftonline.com', 'bing.com', 'msn.com',
  'apple.com', 'icloud.com', 'amazon.com', 'amazon.co.uk', 'amazon.de',
  'facebook.com', 'instagram.com', 'whatsapp.com', 'linkedin.com', 'x.com', 'twitter.com',
  'github.com', 'gitlab.com', 'stackoverflow.com', 'wikipedia.org', 'wikimedia.org', 'mozilla.org',
  'reddit.com', 'paypal.com', 'netflix.com', 'yahoo.com', 'zoom.us', 'dropbox.com', 'adobe.com',
  'cloudflare.com', 'chase.com', 'bankofamerica.com', 'wellsfargo.com', 'bbc.co.uk', 'bbc.com',
  'nytimes.com', 'theguardian.com', 'chromewebstore.google.com',
];
