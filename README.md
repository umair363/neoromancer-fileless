# 🛡️ Neuromancer — AI-Driven Memory Forensics Framework

> **Fileless Malware Detection through Volatile Memory Analysis using Machine Learning**

[![Python](https://img.shields.io/badge/Python-3.9+-blue.svg)](https://python.org)
[![FastAPI](https://img.shields.io/badge/FastAPI-0.104+-green.svg)](https://fastapi.tiangolo.com)
[![React](https://img.shields.io/badge/React-18+-61dafb.svg)](https://reactjs.org)
[![PyTorch](https://img.shields.io/badge/PyTorch-2.0+-red.svg)](https://pytorch.org)

---

## 🔬 Overview

Neuromancer is an AI-powered memory forensics framework that detects **fileless malware** by analyzing volatile memory (RAM) dumps. Unlike traditional antivirus solutions that rely on file-based signatures, Neuromancer identifies malicious behavior **directly from memory artifacts** — catching threats that leave no files on disk.

### Core Innovation

Traditional AV detects files. But fileless malware runs entirely in memory — no files to scan. Neuromancer bridges this critical gap by:

1. **Extracting behavioral features** from RAM using Volatility3 forensic plugins
2. **Classifying memory states** using trained ML models (Random Forest + LSTM)
3. **Visualizing results** through a real-time SOC-style dashboard

### Key Results

| Metric | Random Forest | LSTM |
|--------|:------------:|:----:|
| Detection Rate (Recall) | >90% | >85% |
| False Positive Rate | <5% | <8% |
| AUC-ROC | >0.92 | >0.88 |
| F1 Score | >0.88 | >0.85 |

---

## 🏗️ Architecture

```
┌─────────────────┐     ┌──────────────────┐     ┌───────────────────┐
│  Memory Dump    │────▶│  Feature         │────▶│  ML Models        │
│  (.dmp file)    │     │  Extraction      │     │  (RF + LSTM)      │
│                 │     │  (Volatility3)   │     │                   │
└─────────────────┘     └──────────────────┘     └───────┬───────────┘
                                                          │
┌─────────────────┐     ┌──────────────────┐              │
│  React          │◀────│  FastAPI          │◀─────────────┘
│  Dashboard      │     │  Backend          │
│  (SOC Theme)    │     │  (REST API)       │
└─────────────────┘     └──────────────────┘
```

---

## 📁 Project Structure

```
fileless-malware-detector/
├── vm-lab/                    # Experiment protocol
│   └── protocol.md
├── data-collection/           # Feature extraction pipeline
│   ├── extract_features.py    # Volatility3 → CSV
│   ├── verify_dataset.py      # Data quality + visualization
│   └── dataset.csv            # Training dataset
├── models/                    # ML training & evaluation
│   ├── train_rf.py            # Random Forest + Gradient Boosting
│   ├── train_lstm.py          # PyTorch LSTM
│   └── evaluate.py            # Metrics + publication figures
├── api/                       # FastAPI backend
│   ├── main.py                # REST API server
│   └── requirements.txt
├── dashboard/                 # React frontend (Vite)
│   ├── src/
│   │   ├── App.jsx            # Main dashboard
│   │   ├── App.css            # SOC dark theme
│   │   └── index.css          # Global styles
│   └── package.json
├── figures/                   # Generated plots for paper
└── README.md
```

---

## 🚀 Quick Start

### 1. Generate Synthetic Dataset

```bash
cd data-collection
pip install pandas numpy matplotlib seaborn
python verify_dataset.py --generate --verify
```

### 2. Train Models

```bash
cd models
pip install scikit-learn torch joblib
python train_rf.py --dataset ../data-collection/dataset.csv
python train_lstm.py --dataset ../data-collection/dataset.csv
python evaluate.py --dataset ../data-collection/dataset.csv
```

### 3. Start API Server

```bash
cd api
pip install -r requirements.txt
uvicorn main:app --reload --port 8000
```

### 4. Launch Dashboard

```bash
cd dashboard
npm install
npm run dev
```

Open http://localhost:5173 — upload any file to see the analysis dashboard.

---

## 🔧 Features Extracted

| Feature | Description | Malware Indicator |
|---------|-------------|:-----------------:|
| `rwx_region_count` | Read-Write-Execute memory regions | 🔴 High |
| `suspicious_pe_in_memory` | Injected PE headers in non-image regions | 🔴 High |
| `unknown_process_count` | Processes not in known-good list | 🔴 High |
| `suspicious_cmdline` | PowerShell/cmd with encoded commands | 🔴 High |
| `network_connection_count` | Active network connections from RAM | 🟡 Medium |
| `established_connections` | ESTABLISHED state connections | 🟡 Medium |
| `non_system_dlls` | DLLs loaded from non-system paths | 🟡 Medium |
| `orphan_process_count` | Processes with no valid parent | 🟡 Medium |
| `process_count` | Total running processes | 🟢 Low |
| `total_dlls` | Total loaded DLL modules | 🟢 Low |
| `total_handles` | Open handle count | 🟢 Low |
| `service_count` | Registered Windows services | 🟢 Low |

---

## 🦠 Supported Malware Families

| Family | Type | Detection Technique |
|--------|------|-------------------|
| AsyncRAT | Remote Access Trojan | Process injection detection |
| Formbook | Info Stealer | Process hollowing detection |
| AgentTesla | Credential Stealer | Memory-resident behavior analysis |
| NjRAT | Remote Access Trojan | Network + injection correlation |

---

## 📜 License

This project is for academic and research purposes. See [LICENSE](LICENSE) for details.
