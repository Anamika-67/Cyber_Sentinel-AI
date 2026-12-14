# 🛡️ CyberSentinel AI

### Unified Cybercrime Intelligence & Digital Trust Platform

![Python](https://img.shields.io/badge/Python-3.11-blue?logo=python)
![FastAPI](https://img.shields.io/badge/FastAPI-Backend-009688?logo=fastapi)
![PyTorch](https://img.shields.io/badge/PyTorch-Deep%20Learning-red?logo=pytorch)
![Scikit-learn](https://img.shields.io/badge/Scikit--learn-Machine%20Learning-orange)
![SQLite](https://img.shields.io/badge/SQLite-Database-blue?logo=sqlite)
![Status](https://img.shields.io/badge/Status-In%20Development-green)

## 📌 Overview

CyberSentinel AI is an AI-powered cybersecurity platform designed to detect phishing messages, AI-generated images, suspicious URLs and fraudulent emails.

The platform combines Machine Learning, Deep Learning, Natural Language Processing, Digital Image Forensics and Knowledge Graph visualization to provide intelligent threat detection and evidence-based risk assessment through a unified interface.

## 🚀 Key Features

### 🎣 Phishing Detection

- Suspicious message classification.
- NLP-based text analysis.
- TF-IDF feature extraction.
- Phishing keyword and pattern identification.
- Risk assessment and detection reports.

### 👤 Deepfake Detection

- AI-generated image detection.
- Deep learning-based image classification.
- Image metadata and forensic analysis.
- Visual feature extraction.
- Prediction confidence and authenticity assessment.

### 🔗 URL Scanner

- Suspicious URL classification.
- Domain and URL structure analysis.
- Malicious pattern identification.
- URL-based feature extraction.
- Static analysis without visiting suspicious websites.

### 📧 Email Analyzer

- Spam and phishing email classification.
- Email subject and body analysis.
- Sender and available header analysis.
- Embedded URL extraction.
- Suspicious email pattern detection.

### 🕸️ Interactive Knowledge Graphs

- Four independent Knowledge Graphs.
- Dynamic input-to-output relationships.
- Dataset-driven feature visualization.
- Detection indicator mapping.
- Model prediction and risk visualization.
- Interactive node exploration.

### 📊 Security Dashboard

- Scan activity monitoring.
- Risk distribution visualization.
- Detection module statistics.
- Recent scan history.
- Detailed analysis reports.

### 🗄️ Persistent Database

- SQLite-based local storage.
- User profile management.
- Scan history and submitted input storage.
- Detection result retrieval.
- Knowledge Graph relationship storage.

## 🏗️ System Architecture

```mermaid
flowchart TD
    A[User Input] --> B[Frontend Interface]
    B --> C[FastAPI Backend]
    C --> D[Input Validation]
    D --> E[Phishing Detection]
    D --> F[Deepfake Detection]
    D --> G[URL Scanner]
    D --> H[Email Analyzer]
    E --> I[ML Classification]
    F --> J[Deep Learning Classification]
    G --> K[URL Classification]
    H --> L[Email Classification]
    I --> M[Risk Assessment]
    J --> M
    K --> M
    L --> M
    M --> N[Analysis Report]
    M --> O[Knowledge Graph]
    N --> P[SQLite Database]
    O --> P
    P --> Q[Security Dashboard]
```

## 🧠 Machine Learning Pipeline

```mermaid
flowchart LR
    A[Dataset] --> B[Data Cleaning]
    B --> C[Preprocessing]
    C --> D[Feature Extraction]
    D --> E[Model Training]
    E --> F[Validation]
    F --> G[Independent Testing]
    G --> H[Model Evaluation]
    H --> I[Model Deployment]
```

## 🛠️ Technology Stack

| Category | Technologies |
|---|---|
| Frontend | HTML5, CSS3, JavaScript |
| Backend | Python, FastAPI, Uvicorn |
| Machine Learning | Scikit-learn |
| Deep Learning | PyTorch |
| Natural Language Processing | TF-IDF |
| Image Processing | OpenCV, Pillow |
| Data Processing | Pandas, NumPy |
| Database | SQLite |
| Knowledge Graph | Cytoscape.js |
| Data Visualization | Chart.js |
| Authentication | JWT, Argon2 |
| Model Serialization | Joblib, PyTorch |
| Version Control | Git, GitHub |
| Development Environment | Google Antigravity |

## 📂 Datasets

The project uses five datasets intended to support four independent cybersecurity detection modules.

| Dataset Category | Application |
|---|---|
| Phishing Message Dataset | Phishing Detection |
| Real and Fake Image Dataset | Deepfake Detection |
| Malicious URL Dataset | URL Scanner |
| Email Spam Classification Dataset | Email Analyzer |
| Additional Supporting Dataset | Assigned according to dataset contents |

Dataset preparation includes:

- Data cleaning and normalization.
- Missing value handling.
- Duplicate removal.
- Feature extraction.
- Class distribution analysis.
- Training, validation and testing splits.
- Data leakage prevention.

## 📈 Model Evaluation

The detection models are evaluated using the following performance metrics:

| Metric | Purpose |
|---|---|
| Accuracy | Overall classification performance |
| Precision | Correct positive predictions |
| Recall | Identification of actual positive cases |
| F1-Score | Balance between precision and recall |
| Confusion Matrix | Classification error analysis |
| False Positive Rate | Incorrect threat
