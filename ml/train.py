"""Second Cursor training pipeline.

Usage:  .venv/Scripts/python ml/train.py

Steps
  1. Locate + load PhiUSIIL CSV (extracting the downloaded zip if necessary).
  2. Build the target  is_phishing = 1 - label   (PhiUSIIL: label 1 = legitimate).
  3. Reduce every URL to its hostname (see features.py for why), drop
     duplicates and hostnames that carry conflicting labels.
  4. Group-split by registrable domain (train 70 / val 15 / test 15) so no
     registrable domain appears in more than one split (prevents domain leakage).
  5. Fit the TLD risk table on the TRAINING split only and write the merged
     feature config.
  6. Train several classifiers, compare on validation, select the best,
     choose operating thresholds on validation, then evaluate every model on
     the untouched test split once.
  7. Export the selected model to ONNX, verify ONNX == scikit-learn output,
     and write metadata, metrics and JS parity test vectors.
"""
from __future__ import annotations

import json
import shutil
import sys
import time
import zipfile
from datetime import datetime, timezone
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.ensemble import (ExtraTreesClassifier, GradientBoostingClassifier,
                              HistGradientBoostingClassifier, RandomForestClassifier)
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (accuracy_score, confusion_matrix, f1_score,
                             precision_score, recall_score, roc_auc_score,
                             average_precision_score)
from sklearn.model_selection import GroupShuffleSplit
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import StandardScaler

ROOT = Path(__file__).resolve().parent.parent
ML = ROOT / "ml"
ART = ML / "artifacts"
EXT_MODEL = ROOT / "extension" / "model"
sys.path.insert(0, str(ML))
from features import FeatureExtractor, extract_host  # noqa: E402

SEED = 42
TLD_SMOOTHING = 20.0


# ----------------------------------------------------------------- dataset
def locate_dataset() -> Path:
    ds = ROOT / "dataset"
    csvs = sorted(ds.rglob("PhiUSIIL*.csv"))
    if csvs:
        return csvs[0]
    zips = sorted(ds.rglob("*phiusiil*.zip"))
    if not zips:
        raise SystemExit("PhiUSIIL dataset not found under ./dataset — please place the zip or CSV there.")
    out = ds / "extracted"
    with zipfile.ZipFile(zips[0]) as z:
        z.extractall(out)
    return sorted(out.rglob("*.csv"))[0]


def load(path: Path, fx: FeatureExtractor) -> tuple[pd.DataFrame, dict]:
    raw = pd.read_csv(path, usecols=["URL", "label"], encoding_errors="replace")
    report = {"source_file": path.name, "raw_rows": int(len(raw)),
              "raw_label_counts": {str(k): int(v) for k, v in raw["label"].value_counts().items()},
              "label_mapping": "PhiUSIIL label 1 = legitimate, 0 = phishing; model target is_phishing = 1 - label"}
    raw = raw.dropna(subset=["URL", "label"])
    raw["is_phishing"] = 1 - raw["label"].astype(int)
    raw["full_host"] = raw["URL"].map(extract_host)
    raw = raw[raw["full_host"].str.len() > 0]
    # Unit of analysis = registrable domain, i.e. exactly what the model scores (see features.py).
    raw["host"] = raw["full_host"].map(fx.registrable_domain)
    report["rows_after_null_and_empty_host_filter"] = int(len(raw))

    label_sets = raw.groupby("host")["is_phishing"].nunique()
    conflicting = set(label_sets[label_sets > 1].index)
    report["conflicting_hosts_dropped"] = len(conflicting)
    raw = raw[~raw["host"].isin(conflicting)]
    df = raw.drop_duplicates(subset=["host"]).reset_index(drop=True)
    report["duplicate_host_rows_dropped"] = int(len(raw) - len(df))
    df["group"] = df["host"].map(fx.registrable_domain)
    report["unique_hosts"] = int(len(df))
    report["unit_of_analysis"] = "registrable domain (eTLD+1, shared-hosting suffixes treated as public suffixes)"
    report["unique_registrable_domains"] = int(df["group"].nunique())
    report["class_counts_after_cleaning"] = {"phishing": int(df.is_phishing.sum()),
                                              "legitimate": int((1 - df.is_phishing).sum())}
    return df, report


def group_split(df: pd.DataFrame):
    g1 = GroupShuffleSplit(n_splits=1, test_size=0.30, random_state=SEED)
    tr_idx, rest_idx = next(g1.split(df, groups=df["group"]))
    rest = df.iloc[rest_idx]
    g2 = GroupShuffleSplit(n_splits=1, test_size=0.50, random_state=SEED)
    va_rel, te_rel = next(g2.split(rest, groups=rest["group"]))
    return df.iloc[tr_idx].copy(), rest.iloc[va_rel].copy(), rest.iloc[te_rel].copy()


def fit_tld_risk(train: pd.DataFrame, fx: FeatureExtractor) -> tuple[dict, float]:
    def tld(h):
        p = fx.split_host(h)
        return "" if p["is_ip"] or not p["labels"] else p["labels"][-1]
    t = train["host"].map(tld)
    prior = float(train["is_phishing"].mean())
    agg = train.assign(tld=t).groupby("tld")["is_phishing"].agg(["sum", "count"])
    table = {k: round((r["sum"] + TLD_SMOOTHING * prior) / (r["count"] + TLD_SMOOTHING), 6)
             for k, r in agg.iterrows() if k}
    return dict(sorted(table.items())), round(prior, 6)


# ----------------------------------------------------------------- metrics
def metrics_at(y, p, thr) -> dict:
    pred = (p >= thr).astype(int)
    tn, fp, fn, tp = confusion_matrix(y, pred, labels=[0, 1]).ravel()
    return {"threshold": float(thr),
            "accuracy": float(accuracy_score(y, pred)),
            "precision": float(precision_score(y, pred, zero_division=0)),
            "recall": float(recall_score(y, pred, zero_division=0)),
            "f1": float(f1_score(y, pred, zero_division=0)),
            "false_positive_rate": float(fp / (fp + tn)) if (fp + tn) else 0.0,
            "confusion_matrix": {"tn": int(tn), "fp": int(fp), "fn": int(fn), "tp": int(tp)}}


def full_metrics(y, p, thr) -> dict:
    m = metrics_at(y, p, thr)
    m["roc_auc"] = float(roc_auc_score(y, p))
    m["pr_auc"] = float(average_precision_score(y, p))
    m["n"] = int(len(y))
    return m


def choose_thresholds(y, p) -> dict:
    grid = np.round(np.arange(0.30, 0.995, 0.005), 3)
    # PHISHING (block) threshold: smallest threshold reaching >= 99% precision.
    high = None
    for t in grid:
        if (p >= t).sum() and precision_score(y, (p >= t).astype(int), zero_division=0) >= 0.99:
            high = float(t)
            break
    if high is None:
        high = 0.95
    # UNCERTAIN (warn) threshold: smallest threshold >= 0.5 with validation FPR <= 5%.
    low = None
    neg = y == 0
    for t in grid:
        if t < 0.5:
            continue
        if ((p[neg] >= t).mean()) <= 0.05:
            low = float(t)
            break
    low = min(low if low is not None else 0.5, high)
    return {"uncertain": low, "phishing": high,
            "rule": "phishing = smallest validation threshold with precision >= 0.99; "
                    "uncertain = smallest threshold >= 0.5 with validation FPR <= 5%"}


# ------------------------------------------------------------ ONNX export
def _patch_onnx_bool_attributes():
    """skl2onnx 1.20 passes numpy bool arrays for TreeEnsemble int attributes when
    converting scikit-learn >= 1.9 HistGradientBoosting models; ONNX requires ints."""
    import onnx.helper as oh
    if getattr(oh.make_attribute, "_sc_patched", False):
        return
    orig = oh.make_attribute

    def make_attribute(key, value, *args, **kwargs):
        if isinstance(value, np.ndarray) and value.dtype == bool:
            value = value.astype(np.int64)
        elif isinstance(value, (list, tuple)) and any(isinstance(v, (bool, np.bool_)) for v in value):
            value = [int(v) if isinstance(v, (bool, np.bool_)) else v for v in value]
        return orig(key, value, *args, **kwargs)
    make_attribute._sc_patched = True
    oh.make_attribute = make_attribute


def export_onnx(model, X, sk_probs, path, ort):
    from skl2onnx import to_onnx
    from skl2onnx.common.data_types import FloatTensorType
    _patch_onnx_bool_attributes()
    est = model.steps[-1][1] if hasattr(model, "steps") else model
    onx = to_onnx(model, initial_types=[("input", FloatTensorType([None, X.shape[1]]))],
                  options={id(est): {"zipmap": False}},
                  target_opset={"": 17, "ai.onnx.ml": 3})
    path.write_bytes(onx.SerializeToString())
    sess = ort.InferenceSession(str(path), providers=["CPUExecutionProvider"])
    prob_name = next(o.name for o in sess.get_outputs() if "prob" in o.name.lower())
    p = sess.run([prob_name], {"input": X.astype(np.float32)})[0][:, 1]
    d = np.abs(p - sk_probs)
    max_diff = float(d.max())
    frac_off = float((d > 1e-3).mean())
    # float32 inputs/thresholds can flip a rare tree split; systematic deviation means a bad conversion
    if frac_off > 0.001:
        raise ValueError(f"ONNX output deviates from scikit-learn on {frac_off:.2%} of samples")
    return sess, prob_name, max_diff


# ------------------------------------------------------------------- main
def main():
    t0 = time.time()
    ART.mkdir(parents=True, exist_ok=True)
    spec = json.loads((ML / "feature_spec.json").read_text(encoding="utf-8"))
    fx0 = FeatureExtractor({**spec, "tld_risk": {}, "tld_risk_default": 0.0})

    path = locate_dataset()
    print(f"[data] {path}")
    df, data_report = load(path, fx0)
    print(f"[data] {json.dumps(data_report, indent=1)}")

    train, val, test = group_split(df)
    assert not (set(train.group) & set(val.group)) and not (set(train.group) & set(test.group)) \
        and not (set(val.group) & set(test.group)), "domain leakage between splits"
    data_report["split"] = {name: {"rows": int(len(d)), "phishing": int(d.is_phishing.sum()),
                                   "legitimate": int((1 - d.is_phishing).sum()),
                                   "registrable_domains": int(d.group.nunique())}
                            for name, d in (("train", train), ("validation", val), ("test", test))}
    data_report["split"]["shared_registrable_domains_between_splits"] = 0
    print(f"[split] {data_report['split']}")

    tld_risk, prior = fit_tld_risk(train, fx0)
    config = {**spec, "tld_risk": tld_risk, "tld_risk_default": prior}
    (ART / "feature_config.json").write_text(json.dumps(config, indent=1), encoding="utf-8")
    fx = FeatureExtractor(config)

    def featurize(d):
        return np.array([fx.extract_from_host(h) for h in d["host"]], dtype=np.float64)
    Xtr, Xva, Xte = featurize(train), featurize(val), featurize(test)
    ytr, yva, yte = train.is_phishing.values, val.is_phishing.values, test.is_phishing.values
    print(f"[features] {Xtr.shape[1]} features, {time.time()-t0:.0f}s")

    models = {
        "logistic_regression": make_pipeline(StandardScaler(), LogisticRegression(max_iter=2000, C=1.0)),
        "random_forest": RandomForestClassifier(n_estimators=120, max_depth=18, min_samples_leaf=3,
                                                n_jobs=-1, random_state=SEED, class_weight="balanced_subsample"),
        "extra_trees": ExtraTreesClassifier(n_estimators=120, max_depth=20, min_samples_leaf=3,
                                            n_jobs=-1, random_state=SEED, class_weight="balanced"),
        "gradient_boosting": GradientBoostingClassifier(n_estimators=200, max_depth=5, learning_rate=0.1,
                                                        subsample=0.8, random_state=SEED),
        "hist_gradient_boosting": HistGradientBoostingClassifier(max_iter=400, learning_rate=0.08,
                                                                 max_leaf_nodes=63, l2_regularization=1.0,
                                                                 random_state=SEED),
    }
    results = {}
    val_probs, test_probs = {}, {}
    for name, m in models.items():
        t = time.time()
        m.fit(Xtr, ytr)
        val_probs[name] = m.predict_proba(Xva)[:, 1]
        results[name] = {"train_seconds": round(time.time() - t, 1),
                         "validation": full_metrics(yva, val_probs[name], 0.5)}
        v = results[name]["validation"]
        print(f"[model] {name:24s} val F1={v['f1']:.4f} AUC={v['roc_auc']:.4f} "
              f"FPR={v['false_positive_rate']:.4f} ({results[name]['train_seconds']}s)")

    # Selection: highest validation PR-AUC (threshold-independent), ties -> F1.
    best = max(results, key=lambda k: (round(results[k]["validation"]["pr_auc"], 4),
                                        results[k]["validation"]["f1"]))
    thresholds = choose_thresholds(yva, val_probs[best])
    print(f"[select] best={best} thresholds={thresholds}")

    # Test split is used only now, once, for every model.
    for name, m in models.items():
        test_probs[name] = m.predict_proba(Xte)[:, 1]
        results[name]["test"] = full_metrics(yte, test_probs[name], 0.5)
    pb = test_probs[best]
    best_test = {
        "at_0.5": full_metrics(yte, pb, 0.5),
        "at_uncertain_threshold": full_metrics(yte, pb, thresholds["uncertain"]),
        "at_phishing_threshold": full_metrics(yte, pb, thresholds["phishing"]),
        "verdict_distribution": {
            "safe": int((pb < thresholds["uncertain"]).sum()),
            "uncertain": int(((pb >= thresholds["uncertain"]) & (pb < thresholds["phishing"])).sum()),
            "phishing": int((pb >= thresholds["phishing"]).sum())},
    }
    for k in ("at_0.5", "at_uncertain_threshold", "at_phishing_threshold"):
        x = best_test[k]
        print(f"[test] {best} {k}: acc={x['accuracy']:.4f} P={x['precision']:.4f} R={x['recall']:.4f} "
              f"F1={x['f1']:.4f} FPR={x['false_positive_rate']:.4f} AUC={x['roc_auc']:.4f}")

    # ------------------------------------------------------------ ONNX export
    import onnxruntime as ort
    onnx_path = ART / "model.onnx"
    ranking = sorted(results, key=lambda k: (round(results[k]["validation"]["pr_auc"], 4),
                                             results[k]["validation"]["f1"]), reverse=True)
    export_log = {}
    for cand in ranking:
        try:
            sess, prob_name, max_diff = export_onnx(models[cand], Xte, test_probs[cand], onnx_path, ort)
            export_log[cand] = f"exported, max abs diff {max_diff:.2e}"
            break
        except Exception as e:  # record honestly and fall back to the next-ranked model
            export_log[cand] = f"export failed: {type(e).__name__}: {str(e)[:200]}"
            print(f"[onnx] {cand}: {export_log[cand]}")
    else:
        raise SystemExit("No model could be exported to ONNX")
    if cand != best:
        print(f"[select] falling back from {best} to {cand} (ONNX export)")
        best = cand
        thresholds = choose_thresholds(yva, val_probs[best])
        pb = test_probs[best]
        best_test = {
            "at_0.5": full_metrics(yte, pb, 0.5),
            "at_uncertain_threshold": full_metrics(yte, pb, thresholds["uncertain"]),
            "at_phishing_threshold": full_metrics(yte, pb, thresholds["phishing"]),
            "verdict_distribution": {
                "safe": int((pb < thresholds["uncertain"]).sum()),
                "uncertain": int(((pb >= thresholds["uncertain"]) & (pb < thresholds["phishing"])).sum()),
                "phishing": int((pb >= thresholds["phishing"]).sum())},
        }
    model = models[best]
    onnx_p = sess.run([prob_name], {"input": Xte.astype(np.float32)})[0][:, 1]
    agree = float(np.mean((onnx_p >= thresholds["phishing"]) == (pb >= thresholds["phishing"])))
    print(f"[onnx] {best}: {onnx_path.stat().st_size/1e6:.2f} MB, "
          f"max |onnx - sklearn| = {max_diff:.2e}, block-verdict agreement {agree:.5f}")

    # ------------------------------------------------------------ metadata
    importances = None
    est = model.steps[-1][1] if hasattr(model, "steps") else model
    if hasattr(est, "feature_importances_"):
        importances = dict(zip(fx.feature_names, map(float, est.feature_importances_)))
    elif hasattr(est, "coef_"):
        importances = dict(zip(fx.feature_names, map(float, np.abs(est.coef_[0]))))
    legit_tr = Xtr[ytr == 0]
    legit_stats = {n: {"p05": float(np.percentile(legit_tr[:, i], 5)),
                       "p50": float(np.percentile(legit_tr[:, i], 50)),
                       "p95": float(np.percentile(legit_tr[:, i], 95))}
                   for i, n in enumerate(fx.feature_names)}

    meta = {
        "model_name": best,
        "model_params": {k: (v if isinstance(v, (int, float, str, bool, type(None))) else str(v))
                         for k, v in est.get_params().items()},
        "trained_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "onnx": {"file": "model.onnx", "input": "input", "probability_output": prob_name,
                 "positive_class_index": 1, "positive_class": "phishing",
                 "size_bytes": onnx_path.stat().st_size,
                 "max_abs_diff_vs_sklearn_on_test": max_diff},
        "feature_names": fx.feature_names,
        "thresholds": thresholds,
        "feature_importances": importances,
        "legit_feature_stats": legit_stats,
        "dataset": data_report,
        "scope_note": ("The model scores the hostname only. PhiUSIIL legitimate URLs are all bare "
                       "'https://www.<domain>' homepages, so scheme, 'www' and path features were "
                       "excluded to avoid learning dataset artefacts. Metrics below are measured on "
                       "PhiUSIIL hostnames and will not exactly reflect real-world browsing."),
    }
    metrics = {"selected_model": best, "selection_rule": "highest validation PR-AUC, ties broken by F1",
               "thresholds": thresholds, "selected_model_test": best_test, "all_models": results,
               "onnx_parity": {"max_abs_diff": max_diff, "verdict_agreement": agree},
               "onnx_export_attempts": export_log}
    (ART / "model_meta.json").write_text(json.dumps(meta, indent=1), encoding="utf-8")
    (ART / "metrics.json").write_text(json.dumps(metrics, indent=1), encoding="utf-8")

    # ------------------------------------------------ JS parity test vectors
    rng = np.random.default_rng(SEED)
    sample = test.iloc[rng.choice(len(test), size=min(3000, len(test)), replace=False)]
    edge = ["https://www.google.com", "http://192.168.0.1:8080/login", "HTTPS://User:Pw@WWW.Example.CO.UK:443/a?b#c",
            "https://xn--pypal-4ve.com/", "paypal-secure-login.web.app", "https://mail.google.com/mail/u/0/#inbox",
            "https://a.b.c.d.e.example.com.", "http://[2001:db8::1]/x", "", "https://att.net", "https://first.com",
            "https://secure-chase-verify.duckdns.org/index.php", "https://foo.s3.amazonaws.com/bar",
            "https://my-site123.github.io/", "https://example.com\\@evil.com", "ftp://files.example.org/x"]
    urls = edge + sample["URL"].tolist()
    feats = np.array([fx.extract(u) for u in urls], dtype=np.float64)
    probs = sess.run([prob_name], {"input": feats.astype(np.float32)})[0][:, 1]
    vectors = {"feature_names": fx.feature_names,
               "cases": [{"url": u, "host": extract_host(u), "model_input": fx.model_input(u), "features": f.tolist(), "onnx_prob": float(p)}
                         for u, f, p in zip(urls, feats, probs)]}
    (ART / "feature_test_vectors.json").write_text(json.dumps(vectors), encoding="utf-8")

    # ------------------------------------------------ ship to the extension
    EXT_MODEL.mkdir(parents=True, exist_ok=True)
    for f in ("model.onnx", "feature_config.json", "model_meta.json", "metrics.json"):
        shutil.copy2(ART / f, EXT_MODEL / f)
    print(f"[done] artifacts in {ART} and copied to {EXT_MODEL} ({time.time()-t0:.0f}s total)")


if __name__ == "__main__":
    main()
