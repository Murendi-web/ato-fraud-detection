"""
ATO Model Training Pipeline
============================

Usage:
    # Basic training
    python ml/training/train.py --data data/logins_labeled.parquet

    # With hyperparameter tuning (Optuna)
    python ml/training/train.py --data data/logins_labeled.parquet --tune --trials 100

    # With MLflow experiment tracking
    python ml/training/train.py --data data/logins_labeled.parquet --mlflow-uri http://localhost:5000

Requirements:
    pip install lightgbm scikit-learn pandas shap onnxmltools skl2onnx optuna mlflow
"""
from __future__ import annotations

import argparse
import json
import warnings
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.metrics import (
    average_precision_score,
    classification_report,
    confusion_matrix,
    roc_auc_score,
)
from sklearn.model_selection import StratifiedKFold, train_test_split

warnings.filterwarnings("ignore")

# ─── Feature names — MUST match services/scorer/ml_scorer.py ─────────────────
FEATURE_NAMES: list[str] = [
    "failed_attempts_proxy",
    "is_vpn",
    "is_proxy",
    "is_tor",
    "ip_abuse_score",
    "is_new_device",
    "is_new_ip",
    "is_high_risk_country",
    "logins_last_1h",
    "logins_last_24h",
    "failed_last_1h",
    "time_since_last_login_s",
    "typing_speed_cps",
    "mouse_entropy",
    "time_to_submit_ms",
]

TARGET = "is_ato"

HIGH_RISK_COUNTRIES = {"CN", "RU", "NG", "KP", "IR", "BY", "SY"}


# ─── Feature engineering ─────────────────────────────────────────────────────
def engineer_features(df: pd.DataFrame) -> pd.DataFrame:
    df = df.copy().sort_values(["user_id", "timestamp"])

    # Sliding-window velocity (simulated from labeled event log)
    def velocity(series: pd.Series, window_s: int) -> pd.Series:
        return series.expanding().apply(
            lambda x: int(((x.iloc[-1] - x) < window_s).sum()) - 1, raw=False
        )

    ts = df.groupby("user_id")["timestamp"]
    df["logins_last_1h"] = ts.transform(velocity, window_s=3600).clip(lower=0)
    df["logins_last_24h"] = ts.transform(velocity, window_s=86400).clip(lower=0)

    # High-risk country flag
    df["is_high_risk_country"] = df["country_code"].isin(HIGH_RISK_COUNTRIES).astype(int)

    # Behavioral biometrics: replace missing with population median
    df["typing_speed_cps"] = df["typing_speed_cps"].fillna(df["typing_speed_cps"].median())
    df["mouse_entropy"] = df["mouse_entropy"].fillna(0.5)
    df["time_to_submit_ms"] = df["time_to_submit_ms"].fillna(3000)

    # Proxy for "failed_attempts" at the feature level
    df["failed_attempts_proxy"] = df.get("failed_attempts", 0).clip(upper=20)

    # Cap extreme values
    df["time_since_last_login_s"] = df["time_since_last_login_s"].clip(upper=365 * 86400)
    df["logins_last_1h"] = df["logins_last_1h"].clip(upper=200)
    df["logins_last_24h"] = df["logins_last_24h"].clip(upper=2000)
    df["ip_abuse_score"] = df.get("ip_abuse_score", 0.0).clip(0, 100)

    return df


# ─── Model training ───────────────────────────────────────────────────────────
def train_model(
    X_train: pd.DataFrame,
    y_train: pd.Series,
    X_val: pd.DataFrame,
    y_val: pd.Series,
    params: dict | None = None,
):
    import lightgbm as lgb

    base_params = {
        "n_estimators": 500,
        "learning_rate": 0.05,
        "num_leaves": 31,
        "max_depth": -1,
        "min_child_samples": 20,
        "feature_fraction": 0.8,
        "bagging_fraction": 0.8,
        "bagging_freq": 5,
        "reg_alpha": 0.1,
        "reg_lambda": 0.1,
        # Handle class imbalance: fraud is rare (~1-3% of logins)
        "scale_pos_weight": (y_train == 0).sum() / max((y_train == 1).sum(), 1),
        "random_state": 42,
        "n_jobs": -1,
        "verbose": -1,
    }
    if params:
        base_params.update(params)

    model = lgb.LGBMClassifier(**base_params)
    model.fit(
        X_train, y_train,
        eval_set=[(X_val, y_val)],
        callbacks=[lgb.early_stopping(50, verbose=False), lgb.log_evaluation(100)],
    )
    return model


# ─── Optuna hyperparameter search ─────────────────────────────────────────────
def tune(X_train: pd.DataFrame, y_train: pd.Series, n_trials: int = 50) -> dict:
    import lightgbm as lgb
    import optuna
    optuna.logging.set_verbosity(optuna.logging.WARNING)

    def objective(trial):
        params = {
            "num_leaves": trial.suggest_int("num_leaves", 15, 127),
            "learning_rate": trial.suggest_float("learning_rate", 0.01, 0.2, log=True),
            "feature_fraction": trial.suggest_float("feature_fraction", 0.5, 1.0),
            "bagging_fraction": trial.suggest_float("bagging_fraction", 0.5, 1.0),
            "bagging_freq": trial.suggest_int("bagging_freq", 1, 10),
            "reg_alpha": trial.suggest_float("reg_alpha", 1e-3, 10.0, log=True),
            "reg_lambda": trial.suggest_float("reg_lambda", 1e-3, 10.0, log=True),
            "min_child_samples": trial.suggest_int("min_child_samples", 5, 100),
        }

        cv = StratifiedKFold(n_splits=5, shuffle=True, random_state=42)
        scores = []
        for fold_train_idx, fold_val_idx in cv.split(X_train, y_train):
            Xt, Xv = X_train.iloc[fold_train_idx], X_train.iloc[fold_val_idx]
            yt, yv = y_train.iloc[fold_train_idx], y_train.iloc[fold_val_idx]

            m = lgb.LGBMClassifier(
                n_estimators=300,
                scale_pos_weight=(yt == 0).sum() / max((yt == 1).sum(), 1),
                random_state=42,
                n_jobs=-1,
                verbose=-1,
                **params,
            )
            m.fit(Xt, yt, eval_set=[(Xv, yv)],
                  callbacks=[lgb.early_stopping(30, verbose=False)])
            preds = m.predict_proba(Xv)[:, 1]
            scores.append(roc_auc_score(yv, preds))

        return np.mean(scores)

    study = optuna.create_study(direction="maximize")
    study.optimize(objective, n_trials=n_trials, show_progress_bar=True)
    print(f"\nBest AUC: {study.best_value:.4f}")
    print(f"Best params: {study.best_params}")
    return study.best_params


# ─── Evaluation ───────────────────────────────────────────────────────────────
def evaluate(model, X_test: pd.DataFrame, y_test: pd.Series) -> dict:
    probs = model.predict_proba(X_test)[:, 1]
    preds_05 = (probs >= 0.5).astype(int)
    preds_04 = (probs >= 0.4).astype(int)

    metrics = {
        "roc_auc": roc_auc_score(y_test, probs),
        "avg_precision": average_precision_score(y_test, probs),
        "n_test": len(y_test),
        "fraud_rate": float(y_test.mean()),
    }

    print("\n" + "=" * 60)
    print(f"  ROC-AUC:            {metrics['roc_auc']:.4f}")
    print(f"  Avg Precision:      {metrics['avg_precision']:.4f}")
    print(f"  Test size:          {metrics['n_test']:,}")
    print(f"  Fraud rate:         {metrics['fraud_rate']:.2%}")
    print("\n--- Classification report (threshold=0.5) ---")
    print(classification_report(y_test, preds_05, target_names=["legit", "fraud"]))
    print("--- Confusion matrix (threshold=0.4, tuned for recall) ---")
    tn, fp, fn, tp = confusion_matrix(y_test, preds_04).ravel()
    print(f"  True Negatives:  {tn:,}   False Positives: {fp:,}")
    print(f"  False Negatives: {fn:,}   True Positives:  {tp:,}")
    print(f"  False Positive Rate: {fp / (fp + tn):.2%}")
    print(f"  False Negative Rate: {fn / (fn + tp):.2%}")
    print("=" * 60)

    return metrics


# ─── SHAP explainability ──────────────────────────────────────────────────────
def compute_shap(model, X_sample: pd.DataFrame, output_dir: Path) -> None:
    try:
        import shap
        explainer = shap.TreeExplainer(model)
        shap_values = explainer.shap_values(X_sample)
        # shap_values[1] = SHAP for positive class (fraud)
        sv = shap_values[1] if isinstance(shap_values, list) else shap_values

        importance = pd.DataFrame({
            "feature": FEATURE_NAMES,
            "mean_abs_shap": np.abs(sv).mean(axis=0),
        }).sort_values("mean_abs_shap", ascending=False)

        importance.to_csv(output_dir / "shap_importance.csv", index=False)
        print("\nTop features by SHAP importance:")
        print(importance.to_string(index=False))
    except Exception as e:
        print(f"SHAP computation skipped: {e}")


# ─── ONNX export ──────────────────────────────────────────────────────────────
def export_onnx(model, output_path: Path) -> None:
    try:
        from skl2onnx import convert_sklearn
        from skl2onnx.common.data_types import FloatTensorType

        initial_type = [("input", FloatTensorType([None, len(FEATURE_NAMES)]))]
        onnx_model = convert_sklearn(model, initial_types=initial_type)

        output_path.parent.mkdir(parents=True, exist_ok=True)
        with open(output_path, "wb") as f:
            f.write(onnx_model.SerializeToString())
        print(f"\nONNX model saved → {output_path}")
    except ImportError:
        # Fallback: onnxmltools for LightGBM
        try:
            import onnxmltools
            onnx_model = onnxmltools.convert_lightgbm(model)
            output_path.parent.mkdir(parents=True, exist_ok=True)
            onnxmltools.utils.save_model(onnx_model, str(output_path))
            print(f"\nONNX model saved (onnxmltools) → {output_path}")
        except Exception as e:
            print(f"ONNX export failed: {e}\nSave the raw LightGBM model instead.")


# ─── Synthetic data generator (for testing without real data) ─────────────────
def generate_synthetic_data(n: int = 50_000, fraud_rate: float = 0.02) -> pd.DataFrame:
    """Generate synthetic labeled login events for testing the pipeline."""
    rng = np.random.default_rng(42)
    n_fraud = int(n * fraud_rate)
    n_legit = n - n_fraud

    def _make(n_rows: int, is_fraud: bool) -> pd.DataFrame:
        if is_fraud:
            return pd.DataFrame({
                "user_id": [f"usr_{rng.integers(0, 5000)}" for _ in range(n_rows)],
                "timestamp": rng.integers(0, 86400 * 30, n_rows),
                "country_code": rng.choice(["RU", "CN", "NG", "US", "BR"], n_rows, p=[0.3, 0.3, 0.2, 0.1, 0.1]),
                "failed_attempts": rng.integers(5, 15, n_rows),
                "failed_last_1h": rng.integers(3, 20, n_rows),
                "is_vpn": rng.random(n_rows) < 0.7,
                "is_proxy": rng.random(n_rows) < 0.4,
                "is_tor": rng.random(n_rows) < 0.2,
                "ip_abuse_score": rng.uniform(50, 100, n_rows),
                "is_new_device": rng.random(n_rows) < 0.9,
                "is_new_ip": rng.random(n_rows) < 0.85,
                "time_since_last_login_s": rng.integers(60, 3600, n_rows),
                "typing_speed_cps": rng.uniform(8, 20, n_rows),
                "mouse_entropy": rng.uniform(0, 0.15, n_rows),
                "time_to_submit_ms": rng.integers(100, 600, n_rows),
                TARGET: 1,
            })
        else:
            return pd.DataFrame({
                "user_id": [f"usr_{rng.integers(0, 10000)}" for _ in range(n_rows)],
                "timestamp": rng.integers(0, 86400 * 30, n_rows),
                "country_code": rng.choice(["US", "GB", "DE", "CA", "AU"], n_rows, p=[0.5, 0.2, 0.15, 0.1, 0.05]),
                "failed_attempts": rng.integers(0, 2, n_rows),
                "failed_last_1h": rng.integers(0, 2, n_rows),
                "is_vpn": rng.random(n_rows) < 0.1,
                "is_proxy": rng.random(n_rows) < 0.02,
                "is_tor": rng.random(n_rows) < 0.005,
                "ip_abuse_score": rng.uniform(0, 20, n_rows),
                "is_new_device": rng.random(n_rows) < 0.15,
                "is_new_ip": rng.random(n_rows) < 0.2,
                "time_since_last_login_s": rng.integers(3600, 86400 * 30, n_rows),
                "typing_speed_cps": rng.uniform(2, 7, n_rows),
                "mouse_entropy": rng.uniform(0.4, 1.0, n_rows),
                "time_to_submit_ms": rng.integers(2000, 15000, n_rows),
                TARGET: 0,
            })

    df = pd.concat([_make(n_legit, False), _make(n_fraud, True)], ignore_index=True)
    return df.sample(frac=1, random_state=42).reset_index(drop=True)


# ─── Main ─────────────────────────────────────────────────────────────────────
def main() -> None:
    parser = argparse.ArgumentParser(description="Train ATO fraud detection model")
    parser.add_argument("--data", type=Path, default=None,
                        help="Path to labeled parquet/CSV. Omit to use synthetic data.")
    parser.add_argument("--output", type=Path, default=Path("ml/serving/models/ato_model.onnx"),
                        help="Output path for ONNX model")
    parser.add_argument("--tune", action="store_true", help="Run Optuna hyperparameter search")
    parser.add_argument("--trials", type=int, default=50, help="Number of Optuna trials")
    parser.add_argument("--mlflow-uri", type=str, default=None)
    parser.add_argument("--synthetic-n", type=int, default=50_000)
    args = parser.parse_args()

    # ── Load data ──────────────────────────────────────────────────────────
    if args.data and args.data.exists():
        print(f"Loading data from {args.data}")
        if args.data.suffix == ".parquet":
            df = pd.read_parquet(args.data)
        else:
            df = pd.read_csv(args.data)
    else:
        print(f"No data file provided. Generating {args.synthetic_n:,} synthetic events…")
        df = generate_synthetic_data(n=args.synthetic_n)

    print(f"Dataset: {len(df):,} rows | Fraud rate: {df[TARGET].mean():.2%}")

    # ── Feature engineering ────────────────────────────────────────────────
    df = engineer_features(df)
    X = df[FEATURE_NAMES]
    y = df[TARGET]

    # ── Train / val / test split ───────────────────────────────────────────
    X_trainval, X_test, y_trainval, y_test = train_test_split(
        X, y, test_size=0.15, stratify=y, random_state=42
    )
    X_train, X_val, y_train, y_val = train_test_split(
        X_trainval, y_trainval, test_size=0.15, stratify=y_trainval, random_state=42
    )
    print(f"Train: {len(X_train):,} | Val: {len(X_val):,} | Test: {len(X_test):,}")

    # ── MLflow ─────────────────────────────────────────────────────────────
    if args.mlflow_uri:
        import mlflow
        mlflow.set_tracking_uri(args.mlflow_uri)
        mlflow.set_experiment("ato-fraud-detection")
        mlflow.start_run()

    # ── Hyperparameter tuning ──────────────────────────────────────────────
    best_params = None
    if args.tune:
        print(f"\nRunning Optuna search ({args.trials} trials)…")
        best_params = tune(X_train, y_train, n_trials=args.trials)

    # ── Train ──────────────────────────────────────────────────────────────
    print("\nTraining model…")
    model = train_model(X_train, y_train, X_val, y_val, params=best_params)

    # ── Evaluate ───────────────────────────────────────────────────────────
    metrics = evaluate(model, X_test, y_test)

    if args.mlflow_uri:
        import mlflow
        mlflow.log_params(model.get_params())
        mlflow.log_metrics(metrics)

    # ── SHAP ───────────────────────────────────────────────────────────────
    shap_sample = X_test.sample(min(500, len(X_test)), random_state=42)
    compute_shap(model, shap_sample, args.output.parent)

    # ── Export ONNX ────────────────────────────────────────────────────────
    export_onnx(model, args.output)

    # Save feature list alongside model (for serving validation)
    meta_path = args.output.parent / "model_meta.json"
    with open(meta_path, "w") as f:
        json.dump({
            "feature_names": FEATURE_NAMES,
            "metrics": metrics,
            "params": model.get_params() if hasattr(model, "get_params") else {},
        }, f, indent=2)
    print(f"Model metadata → {meta_path}")

    if args.mlflow_uri:
        import mlflow
        mlflow.end_run()


if __name__ == "__main__":
    main()
