"""
Model Evaluation — Confusion Matrix, ROC Curves, Comparison Tables
====================================================================
Generates all publication-quality figures for the research paper.
Usage: python evaluate.py --dataset ../data-collection/dataset.csv
"""

import pandas as pd
import numpy as np
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import StratifiedKFold, cross_val_predict
from sklearn.metrics import (confusion_matrix, roc_curve, roc_auc_score,
    accuracy_score, precision_score, recall_score, f1_score)
from sklearn.preprocessing import StandardScaler
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import seaborn as sns
import argparse, os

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
    X = df[FEATURE_COLS].values
    y = df["label"].values

    scaler = StandardScaler()
    X_scaled = scaler.fit_transform(X)
    skf = StratifiedKFold(n_splits=5, shuffle=True, random_state=42)

    rf = RandomForestClassifier(n_estimators=200, max_depth=12,
        class_weight="balanced", random_state=42, n_jobs=-1)
    y_pred = cross_val_predict(rf, X_scaled, y, cv=skf, method="predict")
    y_prob = cross_val_predict(rf, X_scaled, y, cv=skf, method="predict_proba")[:, 1]

    # ─── Confusion Matrix ───
    cm = confusion_matrix(y, y_pred)
    fig, ax = plt.subplots(figsize=(7, 6))
    sns.heatmap(cm, annot=True, fmt="d", cmap="Blues",
                xticklabels=["Clean", "Malware"],
                yticklabels=["Clean", "Malware"],
                annot_kws={"size": 18}, ax=ax)
    ax.set_title("Confusion Matrix — Random Forest", fontsize=14, fontweight="bold")
    ax.set_xlabel("Predicted", fontsize=12)
    ax.set_ylabel("Actual", fontsize=12)
    plt.tight_layout()
    plt.savefig("../figures/confusion_matrix_rf.png", dpi=300, bbox_inches="tight")
    print("Saved: confusion_matrix_rf.png")

    # ─── ROC Curve ───
    fpr, tpr, _ = roc_curve(y, y_prob)
    auc = roc_auc_score(y, y_prob)
    fig, ax = plt.subplots(figsize=(7, 6))
    ax.plot(fpr, tpr, color="#E24B4A", linewidth=2.5, label=f"RF (AUC = {auc:.4f})")
    ax.plot([0, 1], [0, 1], "k--", alpha=0.5)
    ax.fill_between(fpr, tpr, alpha=0.15, color="#E24B4A")
    ax.set_xlabel("False Positive Rate", fontsize=12)
    ax.set_ylabel("True Positive Rate", fontsize=12)
    ax.set_title("ROC Curve — Random Forest", fontsize=14, fontweight="bold")
    ax.legend(fontsize=12)
    ax.set_xlim([-0.02, 1.02])
    ax.set_ylim([-0.02, 1.05])
    plt.tight_layout()
    plt.savefig("../figures/roc_curve_rf.png", dpi=300, bbox_inches="tight")
    print("Saved: roc_curve_rf.png")

    # ─── Final Metrics Table ───
    metrics = {
        "Accuracy": accuracy_score(y, y_pred),
        "Precision": precision_score(y, y_pred),
        "Recall": recall_score(y, y_pred),
        "F1 Score": f1_score(y, y_pred),
        "AUC-ROC": auc,
    }
    print(f"\n{'='*40}")
    print(f"  Final Evaluation Metrics")
    print(f"{'='*40}")
    for k, v in metrics.items():
        status = "✅" if v >= 0.85 else "⚠️"
        print(f"  {status} {k:<12}: {v:.4f}")

    # ─── Per-Family Detection Rate ───
    rf.fit(X_scaled, y)
    print(f"\n  Per-Family Detection:")
    for family in df["family"].unique():
        if family == "clean":
            continue
        mask = df["family"] == family
        preds = rf.predict(X_scaled[mask])
        rate = (preds == 1).sum() / mask.sum() * 100
        print(f"    {family:<15}: {rate:.1f}%")

    print(f"\nAll figures saved to ../figures/")

if __name__ == "__main__":
    main()
