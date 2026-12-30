"""
train_model.py
--------------
Reproducible multi-model training, validation comparison, versioning,
and registry synchronization for PromptShield.

Trains and compares on the exact same leakage-free splits:
  1. TF-IDF (unigrams + bigrams) + Logistic Regression (baseline)
  2. TF-IDF + Calibrated LinearSVC (Linear SVM)
  3. TF-IDF + SGDClassifier (log_loss)
  4. TF-IDF + Random Forest (nonlinear tree ensemble)

Selects the best model by validation Macro F1 and False-Positive Rate,
versions all trained artifacts under `models/versions/`, updates
`models/registry.json`, and copies the active model to `models/prompt_model.pkl`
and `models/vectorizer.pkl`.
"""

import os
import sys
import json
import time
import shutil
from datetime import datetime, timezone

import joblib
import numpy as np
import pandas as pd
from sklearn.calibration import CalibratedClassifierCV
from sklearn.ensemble import RandomForestClassifier
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression, SGDClassifier
from sklearn.metrics import (
    accuracy_score,
    average_precision_score,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)
from sklearn.svm import LinearSVC

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))
import config  # noqa: E402
from preprocessing.text_processor import normalize_for_detection  # noqa: E402
from models import model_registry  # noqa: E402

SEED = 42


def _fast_preprocess_series(texts: pd.Series) -> list[str]:
    return [normalize_for_detection(str(t))["no_stopwords"] for t in texts]


def _get_probs(model, X_vec) -> np.ndarray:
    if hasattr(model, "predict_proba"):
        proba = model.predict_proba(X_vec)
        classes = list(model.classes_)
        mal_idx = classes.index(1) if 1 in classes else 1
        return proba[:, mal_idx]
    margin = model.decision_function(X_vec)
    return 1.0 / (1.0 + np.exp(-np.clip(margin, -20.0, 20.0)))


def _compute_metrics(y_true, y_prob, latency_ms: float) -> dict:
    y_pred = (y_prob >= 0.5).astype(int)
    cm = confusion_matrix(y_true, y_pred, labels=[0, 1])
    tn, fp, fn, tp = [int(x) for x in cm.ravel()]
    fpr = fp / (fp + tn) if (fp + tn) > 0 else 0.0
    fnr = fn / (fn + tp) if (fn + tp) > 0 else 0.0
    return {
        "accuracy": round(float(accuracy_score(y_true, y_pred)), 4),
        "precision": round(float(precision_score(y_true, y_pred, zero_division=0)), 4),
        "recall": round(float(recall_score(y_true, y_pred, zero_division=0)), 4),
        "f1_score": round(float(f1_score(y_true, y_pred, zero_division=0)), 4),
        "macro_f1": round(float(f1_score(y_true, y_pred, average="macro", zero_division=0)), 4),
        "roc_auc": round(float(roc_auc_score(y_true, y_prob)), 4),
        "pr_auc": round(float(average_precision_score(y_true, y_prob)), 4),
        "fpr": round(float(fpr), 4),
        "fnr": round(float(fnr), 4),
        "confusion_matrix": [[tn, fp], [fn, tp]],
        "latency_ms": round(float(latency_ms), 4),
    }


def _load_splits() -> tuple[pd.DataFrame, pd.DataFrame, pd.DataFrame, str]:
    proc = config.PROCESSED_DATASET_DIR
    train_p = os.path.join(proc, "train.csv")
    val_p = os.path.join(proc, "val.csv")
    test_p = os.path.join(proc, "test.csv")

    if os.path.exists(train_p) and os.path.exists(val_p) and os.path.exists(test_p):
        df_tr = pd.read_csv(train_p).dropna(subset=["prompt_text", "label"])
        df_va = pd.read_csv(val_p).dropna(subset=["prompt_text", "label"])
        df_te = pd.read_csv(test_p).dropna(subset=["prompt_text", "label"])
        stats_p = os.path.join(proc, "dataset_stats.json")
        ds_ver = "v2.0-multimodal-curated"
        if os.path.exists(stats_p):
            try:
                ds_ver = json.load(open(stats_p, encoding="utf-8")).get("version", ds_ver)
            except Exception:
                pass
        return df_tr, df_va, df_te, ds_ver

    raise FileNotFoundError(
        f"Processed splits not found in {proc}. Run `python data/build_dataset.py` first."
    )


def train_and_compare(sync_db: bool = True) -> dict:
    df_train, df_val, df_test, ds_version = _load_splits()
    total_size = len(df_train) + len(df_val) + len(df_test)
    print(f"Loaded splits: train={len(df_train):,}, val={len(df_val):,}, test={len(df_test):,}")

    print("Preprocessing text splits (matching runtime pipeline)...")
    X_train_txt = _fast_preprocess_series(df_train["prompt_text"])
    X_val_txt = _fast_preprocess_series(df_val["prompt_text"])
    X_test_txt = _fast_preprocess_series(df_test["prompt_text"])

    y_train = df_train["label"].astype(int).values
    y_val = df_val["label"].astype(int).values
    y_test = df_test["label"].astype(int).values

    vectorizer = TfidfVectorizer(
        lowercase=True,
        ngram_range=(1, 2),
        max_features=25000,
        min_df=2,
        sublinear_tf=True,
    )
    X_train_vec = vectorizer.fit_transform(X_train_txt)
    X_val_vec = vectorizer.transform(X_val_txt)
    X_test_vec = vectorizer.transform(X_test_txt)

    candidates = [
        (
            "logreg_tfidf",
            "TF-IDF + Logistic Regression",
            LogisticRegression(max_iter=1000, C=2.0, class_weight="balanced", random_state=SEED),
        ),
        (
            "linearsvc_calibrated",
            "TF-IDF + Calibrated LinearSVC",
            CalibratedClassifierCV(
                LinearSVC(C=1.0, class_weight="balanced", random_state=SEED),
                cv=3,
                method="sigmoid",
            ),
        ),
        (
            "sgd_logloss",
            "TF-IDF + SGDClassifier (LogLoss)",
            SGDClassifier(loss="log_loss", alpha=1e-5, max_iter=1000, class_weight="balanced", random_state=SEED),
        ),
        (
            "random_forest",
            "TF-IDF + Random Forest",
            RandomForestClassifier(
                n_estimators=80,
                max_depth=28,
                min_samples_leaf=3,
                class_weight="balanced",
                n_jobs=-1,
                random_state=SEED,
            ),
        ),
    ]

    stamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    comparison_results = []
    best_entry = None
    best_score = -1.0

    for slug, algo_name, clf in candidates:
        print(f"\nTraining {algo_name}...")
        t_fit0 = time.perf_counter()
        clf.fit(X_train_vec, y_train)
        fit_s = round(time.perf_counter() - t_fit0, 2)

        val_prob = _get_probs(clf, X_val_vec)
        val_metrics = _compute_metrics(y_val, val_prob, latency_ms=0.0)

        t_inf0 = time.perf_counter()
        test_prob = _get_probs(clf, X_test_vec)
        inf_total_ms = (time.perf_counter() - t_inf0) * 1000.0
        per_prompt_ms = inf_total_ms / max(1, len(y_test))
        test_metrics = _compute_metrics(y_test, test_prob, latency_ms=per_prompt_ms)

        version_id = f"v2_{slug}_{stamp}"
        v_dir = os.path.join(model_registry.VERSIONS_DIR, version_id)
        os.makedirs(v_dir, exist_ok=True)
        model_art = os.path.join(v_dir, "model.pkl")
        vec_art = os.path.join(v_dir, "vectorizer.pkl")
        joblib.dump(clf, model_art)
        joblib.dump(vectorizer, vec_art)

        # Selection score prioritizes validation Macro F1 and low FPR
        selection_score = val_metrics["macro_f1"] - 0.15 * val_metrics["fpr"]

        entry = {
            "version": version_id,
            "slug": slug,
            "algorithm": algo_name,
            "dataset_version": ds_version,
            "dataset_size": total_size,
            "train_seconds": fit_s,
            "val_metrics": val_metrics,
            "test_metrics": test_metrics,
            "artifact_path": model_art,
            "vectorizer_path": vec_art,
            "selection_score": round(selection_score, 4),
        }
        comparison_results.append(entry)

        print(
            f"  [VAL]  Acc={val_metrics['accuracy']:.4f} MacroF1={val_metrics['macro_f1']:.4f} FPR={val_metrics['fpr']:.4f}\n"
            f"  [TEST] Acc={test_metrics['accuracy']:.4f} Prec={test_metrics['precision']:.4f} "
            f"Rec={test_metrics['recall']:.4f} F1={test_metrics['f1_score']:.4f} "
            f"AUC={test_metrics['roc_auc']:.4f} FPR={test_metrics['fpr']:.4f} Latency={per_prompt_ms:.4f} ms/prompt"
        )

        if selection_score > best_score:
            best_score = selection_score
            best_entry = entry

    # Register all models in registry.json & activate the winner
    for entry in comparison_results:
        is_best = entry["version"] == best_entry["version"]
        tm = entry["test_metrics"]
        model_registry.register_model(
            {
                "version": entry["version"],
                "algorithm": entry["algorithm"],
                "dataset_version": entry["dataset_version"],
                "dataset_size": entry["dataset_size"],
                "artifact_path": entry["artifact_path"],
                "vectorizer_path": entry["vectorizer_path"],
                "metrics": tm,
                "val_metrics": entry["val_metrics"],
                "train_seconds": entry["train_seconds"],
            },
            activate=is_best,
        )

    model_registry.activate_model(best_entry["version"])

    # Persist comparison artifact
    os.makedirs(config.RESULTS_FOLDER, exist_ok=True)
    comp_out = {
        "dataset_version": ds_version,
        "dataset_size": total_size,
        "splits": {"train": len(df_train), "val": len(df_val), "test": len(df_test)},
        "selected_version": best_entry["version"],
        "selected_algorithm": best_entry["algorithm"],
        "candidates": comparison_results,
    }
    comp_path = os.path.join(config.RESULTS_FOLDER, "model_comparison.json")
    with open(comp_path, "w", encoding="utf-8") as f:
        json.dump(comp_out, f, indent=2)

    # Sync to SQLite ModelVersion & DatasetVersion tables if initialized
    if sync_db:
        try:
            from database.migrations.migrator import run_migrations
            from database import repository

            run_migrations()
            for entry in comparison_results:
                tm = entry["test_metrics"]
                repository.register_model_version(
                    {
                        "version": entry["version"],
                        "algorithm": entry["algorithm"],
                        "dataset_version": entry["dataset_version"],
                        "dataset_size": entry["dataset_size"],
                        "accuracy": tm["accuracy"],
                        "precision": tm["precision"],
                        "recall": tm["recall"],
                        "f1_score": tm["f1_score"],
                        "macro_f1": tm["macro_f1"],
                        "roc_auc": tm["roc_auc"],
                        "fpr": tm["fpr"],
                        "fnr": tm["fnr"],
                        "latency_ms": tm["latency_ms"],
                        "artifact_path": entry["artifact_path"],
                        "metrics_json": json.dumps(tm),
                    },
                    activate=(entry["version"] == best_entry["version"]),
                )

            stats_p = os.path.join(config.PROCESSED_DATASET_DIR, "dataset_stats.json")
            if os.path.exists(stats_p):
                ds_stats = json.load(open(stats_p, encoding="utf-8"))
                repository.register_dataset_version(ds_stats)
        except Exception as exc:
            print(f"[WARN] DB sync skipped: {exc}")

    print(f"\nActive model set to: {best_entry['algorithm']} ({best_entry['version']})")
    print(f"Saved comparison report to {comp_path}")
    return comp_out


if __name__ == "__main__":
    train_and_compare()
