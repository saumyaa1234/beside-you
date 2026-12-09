"""Second Cursor hostname feature extractor (Python reference implementation).

This module MUST stay byte-for-byte behaviourally identical to
extension/lib/features.js. Both read the same JSON config (feature order,
suffix lists, keyword lists and the training-fitted TLD risk table).
tests/ and ml/tests/ verify the two implementations agree on thousands of URLs.

Why hostname-only?
  In PhiUSIIL every legitimate URL is "https://www.<domain>" with no path,
  so the scheme, a leading "www." and the presence of a path perfectly
  separate the classes. A model trained on those would flag every real link
  with a path (i.e. almost every link in an email). We therefore strip the
  scheme, userinfo, port, path, query, fragment and a leading "www." and
  learn only from the hostname. Path-level signals are handled by transparent
  rules in the extension and are reported separately from the model score.

Why the registrable domain (eTLD+1)?
  The same dataset bias applies to subdomains: legitimate rows are bare
  domains, so "has a subdomain" became a proxy for phishing and real service
  hosts such as login.salesforce.com were blocked. The model therefore scores
  the registrable domain; shared-hosting suffixes (web.app, square.site, ...)
  are treated as public suffixes so "evil.web.app" keeps its identity.
  Brand names used inside subdomains are handled by an explicit rule.
"""
from __future__ import annotations

import json
import math
import re
from pathlib import Path

_IPV4 = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")
_NON_LETTER = re.compile(r"[^a-z]+")


def extract_host(url: str) -> str:
    """Manual, dependency-free host extraction mirrored exactly in JS."""
    s = (url or "").strip().lower()
    i = s.find("://")
    if i != -1:
        s = s[i + 3:]
    # authority ends at the first '/', '?', '#' or '\\'
    end = len(s)
    for ch in ("/", "?", "#", "\\"):
        j = s.find(ch)
        if j != -1 and j < end:
            end = j
    s = s[:end]
    at = s.rfind("@")
    if at != -1:
        s = s[at + 1:]
    if s.startswith("["):  # IPv6 literal
        close = s.find("]")
        return s[: close + 1] if close != -1 else s
    colon = s.find(":")
    if colon != -1:
        s = s[:colon]
    while s.endswith("."):
        s = s[:-1]
    if s.startswith("www."):
        s = s[4:]
    return s


def _max_run(s: str, pred) -> int:
    best = cur = 0
    for ch in s:
        if pred(ch):
            cur += 1
            if cur > best:
                best = cur
        else:
            cur = 0
    return best


def _char_class(ch: str) -> int:
    if "a" <= ch <= "z":
        return 0
    if "0" <= ch <= "9":
        return 1
    return 2


class FeatureExtractor:
    def __init__(self, config: dict):
        self.config = config
        self.feature_names: list[str] = list(config["feature_names"])
        self.multi_suffixes = set(config["multi_label_suffixes"])
        self.shared_suffixes = set(config["shared_hosting_suffixes"])
        self.all_suffixes = self.multi_suffixes | self.shared_suffixes
        self.max_suffix_labels = max(x.count(".") + 1 for x in self.all_suffixes)
        self.suspicious = list(config["suspicious_keywords"])
        self.brands = list(config["brand_keywords"])
        self.vowels = set(config["vowels"])
        self.tld_risk: dict[str, float] = config.get("tld_risk", {})
        self.tld_risk_default: float = config.get("tld_risk_default", 0.0)

    @classmethod
    def from_file(cls, path: str | Path) -> "FeatureExtractor":
        with open(path, encoding="utf-8") as f:
            return cls(json.load(f))

    # ------------------------------------------------------------------ parts
    def split_host(self, host: str) -> dict:
        """Return registrable-domain decomposition of a hostname."""
        is_ip = 1 if (_IPV4.match(host) or host.startswith("[")) else 0
        labels = host.split(".") if host else []
        if is_ip or not labels:
            return {"labels": labels, "suffix": "", "suffix_labels": 0, "sld": host,
                    "sub_labels": [], "shared": 0, "is_ip": is_ip}
        k = 1
        shared = 0
        n = len(labels)
        for m in range(min(self.max_suffix_labels, n), 1, -1):
            cand = ".".join(labels[n - m:])
            if cand in self.all_suffixes:
                k = m
                shared = 1 if cand in self.shared_suffixes else 0
                break
        suffix = ".".join(labels[n - k:])
        if n > k:
            sld = labels[n - k - 1]
            sub = labels[: n - k - 1]
        else:
            sld = ""
            sub = []
        return {"labels": labels, "suffix": suffix, "suffix_labels": k, "sld": sld,
                "sub_labels": sub, "shared": shared, "is_ip": 0}

    def registrable_domain(self, host: str) -> str:
        p = self.split_host(host)
        if p["is_ip"] or not p["sld"]:
            return host
        return p["sld"] + "." + p["suffix"]

    def _keyword_count(self, host: str, tokens: set, words: list[str]) -> int:
        c = 0
        for w in words:
            if len(w) >= 5:
                if w in host:
                    c += 1
            elif w in tokens:
                c += 1
        return c

    # --------------------------------------------------------------- features
    def extract_from_host(self, host: str) -> list[float]:
        p = self.split_host(host)
        n = len(host)
        labels = p["labels"]
        letters = sum(1 for ch in host if "a" <= ch <= "z")
        digits = sum(1 for ch in host if "0" <= ch <= "9")
        vowels = sum(1 for ch in host if ch in self.vowels)
        hyphens = host.count("-")

        counts: dict[str, int] = {}
        for ch in host:
            counts[ch] = counts.get(ch, 0) + 1
        entropy = 0.0
        for c in counts.values():
            q = c / n
            entropy -= q * math.log2(q)

        cls_run = 0
        cur = 0
        prev = -1
        for ch in host:
            k = _char_class(ch)
            cur = cur + 1 if k == prev else 1
            prev = k
            if cur > cls_run:
                cls_run = cur

        tokens = set(t for t in _NON_LETTER.split(host) if t)
        brand_count = self._keyword_count(host, tokens, self.brands)
        sld = p["sld"]
        impersonation = 0
        if not p["is_ip"]:
            for b in self.brands:
                hit = (b in host) if len(b) >= 5 else (b in tokens)
                if hit and sld != b:
                    impersonation = 1
                    break

        label_lens = [len(x) for x in labels]
        tld = labels[-1] if labels and not p["is_ip"] else ""

        feats = {
            "host_length": n,
            "num_labels": len(labels),
            "sld_length": len(sld),
            "suffix_length": len(p["suffix"]),
            "suffix_label_count": p["suffix_labels"],
            "num_hyphens": hyphens,
            "num_digits": digits,
            "digit_ratio": digits / n if n else 0.0,
            "letter_ratio": letters / n if n else 0.0,
            "vowel_ratio": vowels / letters if letters else 0.0,
            "max_label_length": max(label_lens) if label_lens else 0,
            "mean_label_length": (sum(label_lens) / len(label_lens)) if label_lens else 0.0,
            "max_consonant_run": _max_run(host, lambda ch: "a" <= ch <= "z" and ch not in self.vowels),
            "max_digit_run": _max_run(host, lambda ch: "0" <= ch <= "9"),
            "char_class_continuation": cls_run / n if n else 0.0,
            "entropy": entropy,
            "unique_char_ratio": len(counts) / n if n else 0.0,
            "is_ip": p["is_ip"],
            "has_punycode": 1 if "xn--" in host else 0,
            "is_shared_hosting": p["shared"],
            "suspicious_keyword_count": self._keyword_count(host, tokens, self.suspicious),
            "brand_keyword_count": brand_count,
            "brand_impersonation": impersonation,
            "sld_hyphens": sld.count("-"),
            "sld_digits": sum(1 for ch in sld if "0" <= ch <= "9"),
            "tld_risk": self.tld_risk.get(tld, self.tld_risk_default),
        }
        return [float(feats[name]) for name in self.feature_names]

    def model_input(self, url: str) -> str:
        """The string the model scores: the registrable domain of the URL's host."""
        return self.registrable_domain(extract_host(url))

    def extract(self, url: str) -> list[float]:
        return self.extract_from_host(self.model_input(url))
