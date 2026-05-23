"""
Synthetic Dataset Generator + Dataset Verification
====================================================
Generates realistic synthetic memory forensic data for development/testing,
and verifies dataset quality with statistical analysis and visualizations.

Usage:
    python verify_dataset.py --generate          # Generate synthetic data
    python verify_dataset.py --verify            # Verify existing dataset
    python verify_dataset.py --generate --verify  # Both
"""

import pandas as pd
import numpy as np
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import seaborn as sns
import argparse
import os
import sys

# Ensure figures directory exists
os.makedirs("../figures", exist_ok=True)


def generate_synthetic_dataset(output_path: str = "dataset.csv", n_samples: int = 55):
    """
    Generate a realistic synthetic dataset mimicking Volatility3 feature extraction.
    Feature distributions are modeled after real malware analysis literature.
    """
    np.random.seed(42)

    families = {
        "clean": {"count": 18, "label": 0},
        "asyncrat": {"count": 10, "label": 1},
        "formbook": {"count": 9, "label": 1},
        "agenttesla": {"count": 9, "label": 1},
        "njrat": {"count": 9, "label": 1},
    }

    records = []

    for family, info in families.items():
        for i in range(info["count"]):
            if family == "clean":
                record = {
                    "file": f"{family}_{i+1:03d}.dmp",
                    "label": 0,
                    "family": family,
                    "process_count": np.random.randint(60, 95),
                    "unknown_process_count": np.random.randint(0, 4),
                    "orphan_process_count": np.random.randint(0, 2),
                    "rwx_region_count": np.random.randint(0, 3),
                    "suspicious_pe_in_memory": 0,
                    "network_connection_count": np.random.randint(5, 25),
                    "established_connections": np.random.randint(2, 10),
                    "listening_ports": np.random.randint(3, 12),
                    "total_dlls": np.random.randint(400, 700),
                    "non_system_dlls": np.random.randint(10, 40),
                    "total_handles": np.random.randint(8000, 15000),
                    "service_count": np.random.randint(150, 220),
                    "processes_with_cmdline": np.random.randint(40, 70),
                    "suspicious_cmdline": np.random.randint(0, 2),
                }
            else:
                # Malware-specific behavioral profiles
                if family == "asyncrat":
                    rwx = np.random.randint(8, 25)
                    pe_inject = np.random.randint(2, 8)
                    net_conn = np.random.randint(15, 45)
                    est_conn = np.random.randint(5, 20)
                    susp_cmd = np.random.randint(2, 8)
                elif family == "formbook":
                    rwx = np.random.randint(12, 35)
                    pe_inject = np.random.randint(4, 12)
                    net_conn = np.random.randint(10, 30)
                    est_conn = np.random.randint(3, 15)
                    susp_cmd = np.random.randint(1, 5)
                elif family == "agenttesla":
                    rwx = np.random.randint(6, 20)
                    pe_inject = np.random.randint(1, 6)
                    net_conn = np.random.randint(20, 50)
                    est_conn = np.random.randint(8, 25)
                    susp_cmd = np.random.randint(3, 9)
                else:  # njrat
                    rwx = np.random.randint(10, 30)
                    pe_inject = np.random.randint(3, 10)
                    net_conn = np.random.randint(18, 40)
                    est_conn = np.random.randint(6, 18)
                    susp_cmd = np.random.randint(2, 7)

                record = {
                    "file": f"{family}_{i+1:03d}.dmp",
                    "label": 1,
                    "family": family,
                    "process_count": np.random.randint(70, 120),
                    "unknown_process_count": np.random.randint(3, 15),
                    "orphan_process_count": np.random.randint(1, 6),
                    "rwx_region_count": rwx,
                    "suspicious_pe_in_memory": pe_inject,
                    "network_connection_count": net_conn,
                    "established_connections": est_conn,
                    "listening_ports": np.random.randint(4, 18),
                    "total_dlls": np.random.randint(500, 900),
                    "non_system_dlls": np.random.randint(30, 80),
                    "total_handles": np.random.randint(12000, 25000),
                    "service_count": np.random.randint(160, 250),
                    "processes_with_cmdline": np.random.randint(50, 90),
                    "suspicious_cmdline": susp_cmd,
                }

            records.append(record)

    df = pd.DataFrame(records)
    df.to_csv(output_path, index=False)
    print(f"✅ Generated {len(df)} synthetic samples → {output_path}")
    print(f"   Clean: {len(df[df['label']==0])} | Malware: {len(df[df['label']==1])}")
    print(f"   Families: {df['family'].value_counts().to_dict()}")
    return df


def verify_dataset(csv_path: str = "dataset.csv"):
    """Verify dataset quality and generate visualization figures."""
    if not os.path.exists(csv_path):
        print(f"❌ Dataset not found: {csv_path}")
        sys.exit(1)

    df = pd.read_csv(csv_path)
    print(f"\n{'='*60}")
    print(f"📊 Dataset Verification Report")
    print(f"{'='*60}")

    # Basic stats
    print(f"\n📁 Total samples: {len(df)}")
    print(f"\n🏷️  Class distribution:")
    for label, count in df["label"].value_counts().items():
        pct = count / len(df) * 100
        tag = "Clean" if label == 0 else "Malware"
        print(f"   {tag} (label={label}): {count} ({pct:.1f}%)")

    print(f"\n🦠 Family distribution:")
    for family, count in df["family"].value_counts().items():
        print(f"   {family}: {count}")

    # Null check
    nulls = df.isnull().sum()
    if nulls.sum() == 0:
        print(f"\n✅ No null values found")
    else:
        print(f"\n⚠️  Null values detected:")
        print(nulls[nulls > 0])

    # Feature statistics
    feature_cols = [c for c in df.columns if c not in ["file", "label", "family", "timestamp"]]
    print(f"\n📈 Feature summary (mean ± std):")
    print(f"   {'Feature':<30} {'Clean':>12} {'Malware':>12}")
    print(f"   {'-'*54}")
    for feat in feature_cols:
        clean_mean = df[df["label"] == 0][feat].mean()
        clean_std = df[df["label"] == 0][feat].std()
        mal_mean = df[df["label"] == 1][feat].mean()
        mal_std = df[df["label"] == 1][feat].std()
        print(f"   {feat:<30} {clean_mean:>5.1f}±{clean_std:<5.1f} {mal_mean:>5.1f}±{mal_std:<5.1f}")

    # ─── Visualization 1: Feature Distributions ───
    plot_features = [
        "rwx_region_count", "suspicious_pe_in_memory",
        "unknown_process_count", "network_connection_count",
        "non_system_dlls", "suspicious_cmdline"
    ]

    fig, axes = plt.subplots(2, 3, figsize=(16, 10))
    fig.suptitle("Feature Distributions: Clean vs Malware", fontsize=16, fontweight="bold")

    colors = {"Clean": "#1D9E75", "Malware": "#E24B4A"}

    for ax, feat in zip(axes.flatten(), plot_features):
        for label, color_name in [(0, "Clean"), (1, "Malware")]:
            subset = df[df["label"] == label][feat]
            if len(subset.unique()) > 1:
                subset.plot(kind="kde", ax=ax, label=color_name,
                           color=colors[color_name], linewidth=2)
            else:
                ax.axvline(subset.iloc[0], color=colors[color_name],
                          label=color_name, linewidth=2)
        ax.set_title(feat.replace("_", " ").title(), fontsize=11, fontweight="bold")
        ax.legend()
        ax.set_ylabel("")

    plt.tight_layout()
    plt.savefig("../figures/feature_distributions.png", dpi=300, bbox_inches="tight")
    print(f"\n📊 Saved: figures/feature_distributions.png")

    # ─── Visualization 2: Correlation Heatmap ───
    fig, ax = plt.subplots(figsize=(12, 10))
    corr = df[feature_cols].corr()
    sns.heatmap(corr, annot=True, fmt=".2f", cmap="RdBu_r", center=0,
                square=True, ax=ax, linewidths=0.5)
    ax.set_title("Feature Correlation Matrix", fontsize=14, fontweight="bold")
    plt.tight_layout()
    plt.savefig("../figures/correlation_matrix.png", dpi=300, bbox_inches="tight")
    print(f"📊 Saved: figures/correlation_matrix.png")

    # ─── Visualization 3: Box plots by family ───
    fig, axes = plt.subplots(2, 3, figsize=(16, 10))
    fig.suptitle("Feature Distributions by Malware Family", fontsize=16, fontweight="bold")

    palette = {
        "clean": "#1D9E75", "asyncrat": "#E24B4A",
        "formbook": "#F5A623", "agenttesla": "#7B68EE",
        "njrat": "#FF6B6B", "remcos": "#4ECDC4"
    }

    for ax, feat in zip(axes.flatten(), plot_features):
        sns.boxplot(data=df, x="family", y=feat, ax=ax, palette=palette)
        ax.set_title(feat.replace("_", " ").title(), fontsize=11, fontweight="bold")
        ax.set_xlabel("")
        ax.tick_params(axis="x", rotation=30)

    plt.tight_layout()
    plt.savefig("../figures/family_distributions.png", dpi=300, bbox_inches="tight")
    print(f"📊 Saved: figures/family_distributions.png")

    print(f"\n{'='*60}")
    print(f"✅ Verification complete!")

    return df


def main():
    parser = argparse.ArgumentParser(description="Dataset tools")
    parser.add_argument("--generate", action="store_true", help="Generate synthetic data")
    parser.add_argument("--verify", action="store_true", help="Verify dataset")
    parser.add_argument("--output", default="dataset.csv", help="CSV path")
    args = parser.parse_args()

    if not args.generate and not args.verify:
        args.generate = True
        args.verify = True

    if args.generate:
        generate_synthetic_dataset(args.output)

    if args.verify:
        verify_dataset(args.output)


if __name__ == "__main__":
    main()
