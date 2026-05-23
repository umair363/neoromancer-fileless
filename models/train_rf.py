"""
Random Forest Classifier — Fileless Malware Detection
======================================================
Usage: python train_rf.py --dataset ../data-collection/dataset.csv
"""

import pandas as pd
import numpy as np
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import StratifiedKFold, cross_val_predict
from sklearn.metrics import (classification_report, accuracy_score,
    precision_score, recall_score, f1_score, roc_auc_score)
from sklearn.preprocessing import StandardScaler
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import joblib, argparse, os, json

os.makedirs("../figures", exist_ok=True)

FEATURE_COLS = [
    "process_count", "unknown_process_count", "orphan_process_count",
    "rwx_region_count", "suspicious_pe_in_memory",
    "network_connection_count", "established_connections", "listening_ports",
    "total_dlls", "non_system_dlls", "total_handles",
    "service_count", "processes_with_cmdline", "suspicious_cmdline"
]

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--dataset", default="../data-collection/dataset.csv")
    args = parser.parse_args()

    df = pd.read_csv(args.dataset)
    print(f"Loaded {len(df)} samples from {args.dataset}")

    X = df[FEATURE_COLS].values
    y = df["label"].values

    scaler = StandardScaler()
    X_scaled = scaler.fit_transform(X)
    skf = StratifiedKFold(n_splits=5, shuffle=True, random_state=42)

    rf = RandomForestClassifier(n_estimators=200, max_depth=12,
        min_samples_split=5, min_samples_leaf=2,
        class_weight="balanced", random_state=42, n_jobs=-1)

    y_pred = cross_val_predict(rf, X_scaled, y, cv=skf, method="predict")
    y_prob = cross_val_predict(rf, X_scaled, y, cv=skf, method="predict_proba")[:, 1]

    metrics = {
        "model": "Random Forest",
        "accuracy": float(accuracy_score(y, y_pred)),
        "precision": float(precision_score(y, y_pred)),
        "recall": float(recall_score(y, y_pred)),
        "f1": float(f1_score(y, y_pred)),
        "auc_roc": float(roc_auc_score(y, y_prob)),
    }

    print(f"\n{'='*50}")
    print(f"Random Forest Results (5-Fold CV)")
    print(f"{'='*50}")
    for k, v in metrics.items():
        if k != "model":
            print(f"  {k:<12}: {v:.4f}")
    print(f"\n{classification_report(y, y_pred, target_names=['Clean', 'Malware'])}")

    # Train final model on all data
    rf.fit(X_scaled, y)

    # Feature importance plot
    importance = pd.Series(rf.feature_importances_, index=FEATURE_COLS).sort_values(ascending=True)
    fig, ax = plt.subplots(figsize=(10, 7))
    colors = plt.cm.RdYlGn_r(np.linspace(0.2, 0.8, len(importance)))
    importance.plot(kind="barh", ax=ax, color=colors, edgecolor="black", linewidth=0.5)
    ax.set_title("Feature Importance — Random Forest", fontsize=14, fontweight="bold")
    ax.set_xlabel("Importance Score")
    ax.axvline(x=importance.mean(), color="red", linestyle="--", alpha=0.7, label="Mean")
    ax.legend()
    plt.tight_layout()
    plt.savefig("../figures/feature_importance_rf.png", dpi=300, bbox_inches="tight")
    print(f"Saved: figures/feature_importance_rf.png")

    # Per-family detection rates
    print(f"\nPer-Family Detection Rates:")
    family_results = {}
    for family in df["family"].unique():
        if family == "clean":
            continue
        mask = df["family"] == family
        preds = rf.predict(X_scaled[mask])
        rate = (preds == y[mask]).mean()
        family_results[family] = {"samples": int(mask.sum()),
            "detected": int((preds == 1).sum()), "rate": float(rate)}
        print(f"  {family:<15} {rate*100:.1f}%")

    # Save model + results
    joblib.dump(rf, "random_forest.pkl")
    joblib.dump(scaler, "scaler.pkl")

    results = {"metrics": metrics, "family_results": family_results,
        "y_true": y.tolist(), "y_pred": y_pred.tolist(), "y_prob": y_prob.tolist()}
    with open("training_results.json", "w") as f:
        json.dump(results, f, indent=2)
    print(f"Saved: random_forest.pkl, scaler.pkl, training_results.json")

if __name__ == "__main__":
    main()
