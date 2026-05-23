"""
LSTM Classifier — Behavioral Sequence Analysis
================================================
Captures temporal behavior patterns that Random Forest cannot detect.
Usage: python train_lstm.py --dataset ../data-collection/dataset.csv
"""

import torch
import torch.nn as nn
from torch.utils.data import DataLoader, TensorDataset
import numpy as np
import pandas as pd
from sklearn.preprocessing import StandardScaler
from sklearn.model_selection import train_test_split
from sklearn.metrics import accuracy_score, f1_score, roc_auc_score
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import argparse, os, json

os.makedirs("../figures", exist_ok=True)

FEATURE_COLS = [
    "process_count", "unknown_process_count", "orphan_process_count",
    "rwx_region_count", "suspicious_pe_in_memory",
    "network_connection_count", "established_connections", "listening_ports",
    "total_dlls", "non_system_dlls", "total_handles",
    "service_count", "processes_with_cmdline", "suspicious_cmdline"
]

class MalwareLSTM(nn.Module):
    def __init__(self, input_size, hidden_size=64, num_layers=2, num_classes=2):
        super().__init__()
        self.lstm = nn.LSTM(input_size, hidden_size, num_layers,
                            batch_first=True, dropout=0.3)
        self.fc = nn.Sequential(
            nn.Linear(hidden_size, 32),
            nn.ReLU(),
            nn.Dropout(0.3),
            nn.Linear(32, num_classes)
        )

    def forward(self, x):
        out, (hn, _) = self.lstm(x)
        return self.fc(hn[-1])


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--dataset", default="../data-collection/dataset.csv")
    parser.add_argument("--epochs", type=int, default=80)
    parser.add_argument("--lr", type=float, default=0.001)
    args = parser.parse_args()

    df = pd.read_csv(args.dataset)
    print(f"Loaded {len(df)} samples")

    X_raw = df[FEATURE_COLS].values.astype(np.float32)
    y_raw = df["label"].values

    scaler = StandardScaler()
    X_scaled = scaler.fit_transform(X_raw)

    # Reshape into sequences: (samples, timesteps=2, features=7)
    n_features = len(FEATURE_COLS)
    timesteps = 2
    feat_per_step = n_features // timesteps
    X_seq = X_scaled[:, :feat_per_step * timesteps].reshape(-1, timesteps, feat_per_step)

    # Split
    X_train, X_test, y_train, y_test = train_test_split(
        X_seq, y_raw, test_size=0.2, random_state=42, stratify=y_raw)

    train_ds = TensorDataset(torch.FloatTensor(X_train), torch.LongTensor(y_train))
    test_ds = TensorDataset(torch.FloatTensor(X_test), torch.LongTensor(y_test))
    train_loader = DataLoader(train_ds, batch_size=8, shuffle=True)
    test_loader = DataLoader(test_ds, batch_size=8, shuffle=False)

    model = MalwareLSTM(input_size=feat_per_step)
    optimizer = torch.optim.Adam(model.parameters(), lr=args.lr)
    criterion = nn.CrossEntropyLoss()

    # Training loop
    history = {"loss": [], "val_acc": []}

    for epoch in range(args.epochs):
        model.train()
        total_loss = 0
        for xb, yb in train_loader:
            optimizer.zero_grad()
            loss = criterion(model(xb), yb)
            loss.backward()
            optimizer.step()
            total_loss += loss.item()

        avg_loss = total_loss / len(train_loader)
        history["loss"].append(avg_loss)

        # Validation
        model.eval()
        all_preds, all_true = [], []
        with torch.no_grad():
            for xb, yb in test_loader:
                preds = model(xb).argmax(dim=1)
                all_preds.extend(preds.numpy())
                all_true.extend(yb.numpy())
        val_acc = accuracy_score(all_true, all_preds)
        history["val_acc"].append(val_acc)

        if (epoch + 1) % 10 == 0:
            print(f"Epoch {epoch+1}/{args.epochs} | Loss: {avg_loss:.4f} | Val Acc: {val_acc:.4f}")

    # Final evaluation
    model.eval()
    all_preds, all_true, all_probs = [], [], []
    with torch.no_grad():
        for xb, yb in test_loader:
            out = model(xb)
            probs = torch.softmax(out, dim=1)[:, 1]
            preds = out.argmax(dim=1)
            all_preds.extend(preds.numpy())
            all_true.extend(yb.numpy())
            all_probs.extend(probs.numpy())

    metrics = {
        "model": "LSTM",
        "accuracy": float(accuracy_score(all_true, all_preds)),
        "f1": float(f1_score(all_true, all_preds, zero_division=0)),
        "auc_roc": float(roc_auc_score(all_true, all_probs)) if len(set(all_true)) > 1 else 0.0,
    }

    print(f"\n{'='*50}")
    print(f"LSTM Results")
    print(f"{'='*50}")
    for k, v in metrics.items():
        if k != "model":
            print(f"  {k:<12}: {v:.4f}")

    # Training history plot
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(12, 5))
    ax1.plot(history["loss"], color="#E24B4A", linewidth=2)
    ax1.set_title("Training Loss", fontweight="bold")
    ax1.set_xlabel("Epoch")
    ax1.set_ylabel("Loss")

    ax2.plot(history["val_acc"], color="#1D9E75", linewidth=2)
    ax2.set_title("Validation Accuracy", fontweight="bold")
    ax2.set_xlabel("Epoch")
    ax2.set_ylabel("Accuracy")
    ax2.set_ylim(0, 1.05)

    plt.tight_layout()
    plt.savefig("../figures/lstm_training_history.png", dpi=300, bbox_inches="tight")
    print(f"Saved: figures/lstm_training_history.png")

    torch.save(model.state_dict(), "lstm_model.pt")
    with open("lstm_results.json", "w") as f:
        json.dump(metrics, f, indent=2)
    print(f"Saved: lstm_model.pt, lstm_results.json")

if __name__ == "__main__":
    main()
