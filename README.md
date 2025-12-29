# MALSCAN-AI 🛡️

An AI-powered malware detection system developed for my Final Year Project.

## 📂 Project Structure
* **`web_app.py`**: The main Flask application entry point.
* **`models/`**: Contains the trained Machine Learning models.
* **`scripts/`**: Utilities for dataset generation and training.
* **`feature_extractor.py`**: The core logic for analyzing Python files.
* **`training_pipeline.py`**: The crucial part of the system, where the training, evaluation and testing process occur.
* **`firebase_db.py`**: Store the data for the user and connect it to the cloud firebase.

## 🚀 How to Run
1. Install dependencies:
   ```bash
   pip install -r requirements.txt