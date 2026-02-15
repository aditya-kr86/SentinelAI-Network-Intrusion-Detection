# 🛡️ SentinelAI – Network Intrusion Detection System

**Production-Grade Dual-Stage ML Pipeline for Network Threat Detection and Explainable Security Analysis**

[![Python](https://img.shields.io/badge/Python-3.9+-3776AB?style=flat-square\&logo=python\&logoColor=white)](https://python.org)
[![FastAPI](https://img.shields.io/badge/FastAPI-Latest-009688?style=flat-square\&logo=fastapi\&logoColor=white)](https://fastapi.tiangolo.com)
[![XGBoost](https://img.shields.io/badge/XGBoost-Enabled-FF6600?style=flat-square)](https://xgboost.readthedocs.io)
[![Docker](https://img.shields.io/badge/Docker-Ready-2496ED?style=flat-square\&logo=docker\&logoColor=white)](https://docker.com)

---

## 📌 Overview

SentinelAI is a deployable Network Intrusion Detection System (NIDS) designed to:

* Detect malicious network traffic (binary classification)
* Classify attack category (multiclass classification)
* Provide SHAP-based explainability
* Assign risk levels and security recommendations
* Serve predictions through a FastAPI microservice
* Support containerized deployment via Docker

The system uses a **dual-stage XGBoost pipeline** optimized for high recall and minimal false negatives in security-critical environments.

---

# 🏗️ System Architecture

```
Raw Network Traffic (41 features)
            ↓
Feature Engineering (31 derived features)
            ↓
Stage 1 → Binary Detection (Normal vs Attack)
            ↓
If Attack Detected
            ↓
Stage 2 → Attack Type Classification
            ↓
SHAP Explainer → Top Contributing Factors
            ↓
Risk Assessment + Security Recommendation
            ↓
API / Dashboard Response
```

---

# 📊 Model Performance

| Metric              | Stage 1 (Detection) | Stage 2 (Classification) |
| ------------------- | ------------------- | ------------------------ |
| ROC-AUC             | 0.9999              | 0.9987                   |
| Recall              | 99.66%              | 98.45%                   |
| Precision           | 99.82%              | 97.89%                   |
| False Negative Rate | 0.34%               | 1.55%                    |

### Security-Oriented Optimization

* Threshold tuned for high recall
* SMOTE applied for imbalance handling
* `scale_pos_weight` for minority attack classes
* Dual-stage design to reduce classification noise

---

# 📦 Dataset

This project uses the **NSL-KDD dataset**, an improved version of the KDD Cup 1999 dataset.

* Training samples: 25,192
* Test samples: 22,544
* 41 network traffic features
* Attack categories: DOS, Probe, R2L, U2R

The dataset reduces redundancy issues found in the original KDD’99 dataset.

---

# 🚀 Quick Start

## 1️⃣ Clone the Repository

```bash
git clone https://github.com/aditya-kr86/SentinelAI-Network-Intrusion-Detection.git
cd SentinelAI-Network-Intrusion-Detection
```

---

## ⚡ Option A — One-Command Setup (Linux / macOS)

```bash
chmod +x start.sh
./start.sh
```

This script will:

* Create virtual environment (if missing)
* Install dependencies
* Train models (if not already trained)
* Launch FastAPI server

Access:

* Web UI → [http://localhost:8000](http://localhost:8000)
* API Docs → [http://localhost:8000/docs](http://localhost:8000/docs)
* Health Check → [http://localhost:8000/health](http://localhost:8000/health)

---

## ⚡ Option B — Manual Setup

### 🔹 Linux / macOS

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
python src/train.py
uvicorn api.main:app --host 0.0.0.0 --port 8000
```

---

### 🔹 Windows (PowerShell)

```powershell
python -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt
python src\train.py
uvicorn api.main:app --host 0.0.0.0 --port 8000
```

---

### 🔹 Windows (CMD)

```cmd
python -m venv .venv
.venv\Scripts\activate.bat
pip install -r requirements.txt
python src\train.py
uvicorn api.main:app --host 0.0.0.0 --port 8000
```

---

# 🔌 API Example

```bash
curl -X POST "http://localhost:8000/predict" \
-H "Content-Type: application/json" \
-d '{ ... network feature payload ... }'
```

Example Response:

```json
{
  "is_attack": false,
  "attack_probability": 0.0023,
  "prediction": "normal",
  "risk_level": "minimal",
  "confidence": 0.9977,
  "explanation": {
    "top_factors": [
      {"feature": "logged_in", "impact": "decreases_risk"},
      {"feature": "same_srv_rate", "impact": "decreases_risk"}
    ]
  }
}
```

---

# 📁 Project Structure

```
SentinelAI-Network-Intrusion-Detection/
│
├── api/
├── src/
├── models/
├── data/
├── notebooks/
├── Dockerfile
├── requirements.txt
├── start.sh
└── README.md
```

---

# 🔍 Engineered Features

31 additional features derived from raw traffic data:

* Byte transfer ratios
* Connection diversity metrics
* Host behavior statistics
* Attack pattern indicators
* Error interaction metrics
* Temporal traffic characteristics

Feature engineering significantly improves attack separability.

---

# 🐳 Docker Deployment

## Build Image

```bash
docker build -t sentinel-ai .
```

## Run Container

```bash
docker run -p 8000:8000 sentinel-ai
```

Access at:

```
http://localhost:8000
```

---

# ⚠️ Limitations

* Dataset is benchmark-based (NSL-KDD)
* No live packet capture integration
* No streaming detection pipeline
* No real-time SOC integration

Future improvements may include:

* Streaming inference pipeline
* Model drift monitoring
* Real-time packet ingestion
* SIEM integration

---

# 🎯 Demonstrated Skills

* Advanced feature engineering
* Imbalanced multi-class classification
* Security-aware model tuning
* SHAP explainability integration
* FastAPI microservice design
* REST API development
* Docker containerization
* Production-ready repository structuring