# 🛡️ CyberSentinel AI

### Unified Cybercrime Intelligence & Digital Trust Platform

![Python](https://img.shields.io/badge/Python-3.11-blue?logo=python)
![FastAPI](https://img.shields.io/badge/FastAPI-Backend-009688?logo=fastapi)
![PyTorch](https://img.shields.io/badge/PyTorch-Deep%20Learning-red?logo=pytorch)
![Scikit-learn](https://img.shields.io/badge/Scikit--learn-Machine%20Learning-orange)
![SQLite](https://img.shields.io/badge/SQLite-Database-blue?logo=sqlite)
![JavaScript](https://img.shields.io/badge/JavaScript-Frontend-yellow?logo=javascript)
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

- SQLite-based data storage.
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

    N --> P[(SQLite Database)]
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

The project uses a five-dataset development approach intended to support four independent cybersecurity detection modules.

| Dataset Category | Application |
|---|---|
| Phishing Message Dataset | Phishing Detection |
| Real and Fake Image Dataset | Deepfake Detection |
| Malicious URL Dataset | URL Scanner |
| Email Spam Classification Dataset | Email Analyzer |
| Additional Supporting Dataset | Assigned according to dataset contents |

### Dataset Preprocessing

- Data cleaning and normalization.
- Missing value handling.
- Duplicate removal.
- Feature extraction.
- Class distribution analysis.
- Training, validation and testing splits.
- Data leakage prevention.

## 🤖 Machine Learning Algorithms

| Detection Module | Candidate Algorithms |
|---|---|
| Phishing Detection | Logistic Regression, Naive Bayes, SVM |
| Deepfake Detection | EfficientNet, ResNet, MobileNet |
| URL Scanner | Random Forest, Logistic Regression |
| Email Analyzer | Naive Bayes, Logistic Regression, SVM |

Final model selection depends on validation and independent testing performance.

## 📈 Model Evaluation

| Metric | Purpose |
|---|---|
| Accuracy | Overall classification performance |
| Precision | Correct positive predictions |
| Recall | Identification of actual positive cases |
| F1-Score | Balance between precision and recall |
| Confusion Matrix | Classification error analysis |
| False Positive Rate | Incorrect threat identification |
| False Negative Rate | Missed threat identification |

**Target Accuracy:** 88% or above for each classification model.

Actual model performance depends on dataset quality, model architecture and independent testing. Verified evaluation results will be updated after training.

## 🔍 Input and Output

| Module | Input | Output |
|---|---|---|
| Phishing Detection | Suspicious message | Phishing prediction and detected indicators |
| Deepfake Detection | Digital image | Image authenticity assessment |
| URL Scanner | Website URL | URL classification and risk assessment |
| Email Analyzer | Email content | Spam and phishing analysis |

## 🕸️ Knowledge Graph Architecture

```mermaid
flowchart TD
    A[User Input] --> B[Preprocessing]
    B --> C[Extracted Features]
    D[Training Dataset] --> E[Trained Model]
    C --> E
    C --> F[Detected Indicators]
    E --> G[Prediction]
    F --> H[Risk Assessment]
    G --> H
    H --> I[Final Analysis Report]
    H --> J[Interactive Knowledge Graph]
    I --> K[(SQLite Database)]
    J --> K
```

Each detection module is designed to generate its own Knowledge Graph based on the submitted input, extracted features, detected indicators and model predictions.

## ⚠️ Risk Classification

| Risk Level | Proposed Score Range |
|---|---|
| 🟢 Low Risk | 0–34 |
| 🟠 Suspicious | 35–64 |
| 🔴 High Risk | 65–100 |
| ⚪ Uncertain | Insufficient evidence |

Risk scores represent application-level assessments and should not be interpreted as guaranteed probabilities.

## 📁 Proposed Project Structure

```text
Cyber_Sentinel-AI/
│
├── frontend/
│   ├── index.html
│   ├── app.html
│   ├── auth.html
│   ├── css/
│   ├── js/
│   └── assets/
│
├── backend/
│   ├── main.py
│   ├── routes/
│   ├── services/
│   ├── models/
│   ├── database/
│   └── data/
│
├── datasets/
│   ├── phishing/
│   ├── deepfake/
│   ├── urls/
│   └── emails/
│
├── training/
│   ├── train_phishing.py
│   ├── train_deepfake.py
│   ├── train_url.py
│   └── train_email.py
│
├── knowledge_graph/
├── tests/
├── documentation/
├── requirements.txt
├── .gitignore
└── README.md
```

## ⚙️ Installation and Setup

### Prerequisites

- Python 3.11
- Git
- pip package manager
- Modern web browser

### 1. Clone the Repository

```bash
git clone https://github.com/Anamika-67/Cyber_Sentinel-AI.git
cd Cyber_Sentinel-AI
```

### 2. Create a Virtual Environment

```bash
python -m venv .venv
```

### 3. Activate the Virtual Environment

Windows:

```powershell
.\.venv\Scripts\Activate.ps1
```

Linux or macOS:

```bash
source .venv/bin/activate
```

### 4. Install Dependencies

```bash
pip install -r requirements.txt
```

### 5. Start the Backend Server

```bash
python -m uvicorn backend.main:app --host 127.0.0.1 --port 8000
```

### 6. Open the Application

```text
http://127.0.0.1:8000
```

### API Documentation

```text
http://127.0.0.1:8000/docs
```

Model weights and required datasets must be prepared before running model-based detection. Installation commands assume the proposed backend structure.

## 🔐 Security and Privacy

- Local data processing in local deployment mode.
- Password hashing and token-based authentication.
- Input validation.
- User-specific scan history.
- Safe image and email file handling.
- Parameterized database queries.
- No automatic execution of suspicious links or attachments.
- No dependency on paid external detection APIs.

## 🌐 Applications

- Digital fraud awareness.
- Cybersecurity education.
- Phishing message identification.
- Suspicious email investigation.
- Digital image authenticity assessment.
- Website URL risk analysis.
- Academic cybersecurity research.

## 🔮 Future Scope

- Video deepfake detection.
- AI-generated voice detection.
- Multilingual phishing detection.
- Financial fraud detection.
- Browser extension integration.
- Real-time threat intelligence integration.
- Advanced explainable AI.
- Mobile application development.
- Enterprise cybersecurity monitoring.

## ⚠️ Limitations

- Detection accuracy depends on training dataset quality.
- Previously unseen attack patterns may reduce model performance.
- Missing image metadata does not prove image manipulation.
- Static URL analysis cannot guarantee website safety.
- Email authentication headers may not always be available.
- AI-generated image detection does not cover every deepfake technique.
- The platform is an academic cybersecurity assistance tool and does not replace professional security investigation.

## 🎓 Academic Project

**Project Name:** CyberSentinel AI

**Domain:** Artificial Intelligence, Machine Learning and Cybersecurity

**Institution:** Brainware University

**Project Type:** Academic Major Project

## 🤝 Contributions

Contributions, feature suggestions, bug reports and technical improvements are welcome through GitHub Issues and Pull Requests.

## 📜 License

Licensing information will be provided in the repository's LICENSE file.

## ⭐ Support

If you find this project useful, consider giving the repository a star.

---

<div align="center">

### 🛡️ CyberSentinel AI

**Detect. Analyze. Visualize. Protect.**

Building a safer and more trustworthy digital environment through artificial intelligence.

</div>
