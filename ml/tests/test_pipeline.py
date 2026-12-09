"""Python-side tests: feature extractor behaviour, artifact integrity, leakage
guards and ONNX inference parity. Run: .venv/Scripts/python -m pytest ml/tests -q"""
import json
import sys
from pathlib import Path

import numpy as np
import pytest

ROOT = Path(__file__).resolve().parents[2]
ART = ROOT / "ml" / "artifacts"
sys.path.insert(0, str(ROOT / "ml"))
from features import FeatureExtractor, extract_host  # noqa: E402


@pytest.fixture(scope="module")
def fx():
    return FeatureExtractor.from_file(ART / "feature_config.json")


@pytest.fixture(scope="module")
def meta():
    return json.loads((ART / "model_meta.json").read_text(encoding="utf-8"))


def test_extract_host_normalisation():
    assert extract_host("HTTPS://User:Pw@WWW.Example.CO.UK:443/a?b#c") == "example.co.uk"
    assert extract_host("http://192.168.0.1:8080/login") == "192.168.0.1"
    assert extract_host("example.com/path") == "example.com"
    assert extract_host("https://a.example.com./x") == "a.example.com"
    assert extract_host("") == ""


def test_path_and_scheme_do_not_change_features(fx):
    """The dataset artefacts (scheme, www, path) must not influence the model input."""
    base = fx.extract("https://www.example.org")
    for u in ("http://example.org", "https://example.org/login/verify?x=1", "example.org#frag"):
        assert fx.extract(u) == base


def test_model_scores_registrable_domain_only(fx):
    """Subdomains are a PhiUSIIL artefact (legit rows are bare domains) and must not reach the model."""
    assert fx.model_input("https://login.salesforce.com/x") == "salesforce.com"
    assert fx.extract("https://login.salesforce.com/") == fx.extract("https://salesforce.com")
    # shared hosting keeps the customer's own site as the unit
    assert fx.model_input("https://evil-site.web.app/login") == "evil-site.web.app"


def test_registrable_domain(fx):
    assert fx.registrable_domain("mail.google.com") == "google.com"
    assert fx.registrable_domain("a.b.bbc.co.uk") == "bbc.co.uk"
    assert fx.registrable_domain("phish-1.web.app") == "phish-1.web.app"
    assert fx.registrable_domain("10.0.0.1") == "10.0.0.1"


def test_keyword_rules(fx):
    names = fx.feature_names
    f = dict(zip(names, fx.extract("https://first.com")))
    assert f["brand_keyword_count"] == 0  # short brand "irs" must not match inside "first"
    f = dict(zip(names, fx.extract("https://paypal-secure-login.com")))
    assert f["brand_impersonation"] == 1 and f["suspicious_keyword_count"] >= 2
    f = dict(zip(names, fx.extract("https://paypal.com")))
    assert f["brand_impersonation"] == 0


def test_feature_vector_shape_and_order(fx, meta):
    assert fx.feature_names == meta["feature_names"]
    assert len(fx.extract("https://example.com")) == len(meta["feature_names"])


def test_no_domain_leakage_and_split_sizes(meta):
    split = meta["dataset"]["split"]
    assert split["shared_registrable_domains_between_splits"] == 0
    assert split["train"]["rows"] > split["test"]["rows"] > 0


def test_metrics_are_real_and_consistent():
    m = json.loads((ART / "metrics.json").read_text(encoding="utf-8"))
    t = m["selected_model_test"]["at_0.5"]
    cm = t["confusion_matrix"]
    n = cm["tn"] + cm["fp"] + cm["fn"] + cm["tp"]
    assert n == t["n"]
    assert abs(t["accuracy"] - (cm["tn"] + cm["tp"]) / n) < 1e-9
    assert abs(t["precision"] - cm["tp"] / (cm["tp"] + cm["fp"])) < 1e-9
    assert abs(t["recall"] - cm["tp"] / (cm["tp"] + cm["fn"])) < 1e-9


def test_onnx_matches_recorded_vectors(fx, meta):
    import onnxruntime as ort
    sess = ort.InferenceSession(str(ART / "model.onnx"), providers=["CPUExecutionProvider"])
    vec = json.loads((ART / "feature_test_vectors.json").read_text(encoding="utf-8"))
    X = np.array([fx.extract(c["url"]) for c in vec["cases"]], dtype=np.float32)
    assert np.allclose(X, np.array([c["features"] for c in vec["cases"]], dtype=np.float32))
    p = sess.run([meta["onnx"]["probability_output"]], {meta["onnx"]["input"]: X})[0][:, 1]
    assert np.max(np.abs(p - np.array([c["onnx_prob"] for c in vec["cases"]]))) < 1e-6
    assert np.all((p >= 0) & (p <= 1))


def test_extension_ships_same_artifacts():
    for f in ("model.onnx", "feature_config.json", "model_meta.json", "metrics.json"):
        assert (ROOT / "extension" / "model" / f).read_bytes() == (ART / f).read_bytes(), f
