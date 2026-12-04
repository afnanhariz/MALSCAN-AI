<p align="center">
  <img src="assets/logomalscan.png" alt="MalScan AI Logo" width="320" />
</p>

[![Live Demo on Render](https://img.shields.io/badge/Live%20Demo-Render-46E3B7?style=for-the-badge&logo=render&logoColor=black)](https://malscan-ai.onrender.com/)

> **Live Web App:** https://malscan-ai.onrender.com/ *(Hosted on Render — free tier instances may take ~30–60 seconds to wake up on first load.)*

# MalScan AI: AI-Powered Tool for Malicious Source Code Detection# MalScan AI: AI-Powered Tool for Malicious Source Code Detection

**MalScan AI** is a web-based static application security testing (SAST) tool designed to detect malicious patterns and anomalies in Python (`.py`) source code **without executing the file**. Built as a Bachelor of Computer Science (Honours) Final Year Project (Project ID: `1569 D`) at the International Islamic University Malaysia (IIUM), it helps developers and learners identify potential security risks early in the development lifecycle.

---

## Key Features
* **Safe Static Analysis (No Execution):** Analyzes raw Python source code via Abstract Syntax Tree (AST) parsing and heuristic rules without running potentially harmful scripts.
* **Hybrid Feature Extraction:** Combines syntactic/structural AST attributes (e.g., control flow, nesting depth, function/class structures, imports, dynamic calls) with heuristic behavioral indicators (e.g., suspicious system/API calls, network anomalies, destructive file patterns, evasion checks, and high-entropy/Base64 obfuscation).
* **Supervised Machine Learning Classification:** Evaluates trained classifiers to categorize code as benign or malicious/suspicious and outputs a confidence/risk score.
* **Interactive Web Interface & Reporting:** Built with **Flask**, **Bootstrap**, and **JavaScript**, featuring user authentication and scan history/reporting via **Firebase** (plus downloadable scan reports).

---

## Dataset & Experimental Setup
* **Dataset Size:** **1,066 Python source code files** total — **534 benign** samples and **532 malicious** samples (collected from public repositories and supplemented with synthetic samples to address data scarcity/imbalance).
* **Train / Test Split:** **80:20 stratified split** (**852 training samples** and **214 test samples**), preserving class balance across splits, alongside **k-fold cross-validation** during training.
* **Models Benchmarked:** Random Forest, Gradient Boosting, Logistic Regression, and Support Vector Machine (SVM) using `scikit-learn` (with z-score normalization applied where magnitude-sensitive, such as Logistic Regression and SVM).

---

## Model Performance & Evaluation Results
**Random Forest** was selected as the primary production model due to its strong balance of detection accuracy, precision, recall, and cross-validation stability:

| Model | Accuracy | Precision | Recall | F1-Score | CV-Score |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **Random Forest (Selected)** | **0.9720 (97.20%)** | **0.9810** | **0.9626** | **0.9717** | **0.9488 (±0.0236)** |
| Gradient Boosting | 0.9673 | 0.9808 | 0.9533 | 0.9668 | 0.9460 (±0.0142) |
| Logistic Regression | 0.9439 | 0.9524 | 0.9346 | 0.9434 | 0.9013 (±0.0335) |
| Support Vector Machine (SVM) | 0.9206 | 0.9018 | 0.9439 | 0.9224 | 0.9131 (±0.0237) |

* **Functional Testing:** Validated across core test cases (`T-01` to `T-05`), including benign/malicious `.py` file classification, rejection of unsupported file types (e.g., `.txt`, `.exe`), sequential upload stability, and scan history retrieval.

---
## Demo & Screenshots

### MalScan AI Homepage
![MalScan AI Scan Results](assets/homepage-malscan-ai.png)

### Scan Results & Risk Confidence View
![MalScan AI Code Analysis](assets/scanresult-malscan-ai.png)

### Scan History Function
![MalScan AI Code Analysis](assets/scanhistory-malscan-ai.png)

## Tech Stack
* **Backend & ML:** Python, Flask, Scikit-learn, Pandas, Joblib
* **Frontend:** HTML, CSS, Bootstrap, JavaScript
* **Database & Auth:** Firebase
* **Analysis & Tooling:** Python AST & Heuristic Feature Extraction, Git/GitHub

---

## Limitations & Future Enhancements
* **Limitations:** Currently focused on **Python** source code using **static and heuristic analysis** (so runtime-only or dynamic/environment-triggered behaviors may evade static inspection), and relies partially on synthetic samples alongside public datasets.
* **Future Enhancements:** Extend language support beyond Python (e.g., JavaScript, C++, Java), combine static analysis with dynamic/sandbox analysis, expand real-world malware datasets, and refine risk scoring and report explanations.

---

## Project Context
* **Institution:** Kulliyyah of Information and Communication Technology (KICT), International Islamic University Malaysia (IIUM)
* **Authors:** Muhammad Afnan Hariz Bin Abdul Kahar, Muhammad Uzair Bin Mohammad Zakir
* **Supervisor:** Asst. Prof. Dr. Rizal Bin Mohd. Nor
