# Analysing Cyber Attacks on Personal Data and Mitigation Using AI-Driven Techniques
### AI-based intrusion detection on CIC-IDS2017: the paper's existing models compared with an advanced proposed system

## Problem Statement
Attacks such as denial of service, brute-force credential theft, web attacks (SQL injection, XSS), botnets and infiltration put personal data and online services at risk. Rule-based defences struggle to keep up with changing attacks. This project builds a machine-learning / deep-learning intrusion detection system. It sorts each network flow into one of 8 categories: **BENIGN, DoS, DDoS, PortScan, BruteForce, WebAttack, Bot, Infiltration**.

## IEEE Paper
*Analysing Cyber Attacks on Personal Data and Mitigation Using AI-Driven Techniques* ([ResearchGate](https://www.researchgate.net/publication/403787241_Analysing_Cyber_Attacks_on_Personal_Data_and_Mitigation_Using_AI-Driven_Techniques)).
The paper is a survey. It describes attacks on individuals (phishing, identity theft, ransomware, social engineering) and AI/ML defences: supervised learning, unsupervised learning, deep learning and NLP. It compares the strengths and weaknesses of these techniques. This project puts the paper's supervised-learning techniques into practice as the **existing system**. On the same pipeline it adds more advanced models as the **proposed system**.

## Dataset
**CIC-IDS2017** from the Canadian Institute for Cybersecurity, UNB (<https://www.unb.ca/cic/datasets/ids-2017.html>), using the `MachineLearningCSV` files.
- 8 CSV files covering 5 days of captured traffic: 2,830,743 flows, 78 flow features, 15 labels.
- After cleaning: 2,496,544 unique flows.
- See [`data/README.md`](data/README.md) for per-file details.

## Proposed System
```
Raw CSVs ─► Cleaning ─► Label grouping (15 → 8) ─► Stratified 80/20 split
        (dup column, inf/NaN,                       │
         duplicates, label conflicts)               ▼
                      Feature selection on train (constant + |r|>0.98 removed: 77 → 48)
                                     ▼
              Train-only BENIGN undersampling (300k) + √-balanced class weights
                                     ▼
                 Preprocessing: arcsinh transform → StandardScaler
                                     ▼
   Existing system: LR · Naive Bayes · Linear SVM · Decision Tree · Random Forest
   Proposed system: XGBoost · LightGBM · DNN · 1D-CNN
                                     ▼
   Evaluation on untouched test set (499,309 flows) → best model by macro-F1
```
<img width="1920" height="1080" alt="Screenshot (22)" src="https://github.com/user-attachments/assets/f59ffcb4-5f6f-49ff-b416-9fb63d0f4bf3" />
<img width="1920" height="1080" alt="Screenshot (15)" src="https://github.com/user-attachments/assets/3dbd8569-0260-43ae-96f7-b51b693711fe" />
<img width="1920" height="1080" alt="Screenshot (18)" src="https://github.com/user-attachments/assets/ece7621f-2989-497b-af18-d007f18de771" />
<img width="1920" height="1080" alt="Screenshot (20)" src="https://github.com/user-attachments/assets/63eb6af5-d7bb-4d56-8a3c-07aeca374575" />
<img width="1920" height="1080" alt="Screenshot (21)" src="https://github.com/user-attachments/assets/4a68338a-29b9-498a-ad9a-4cb6c09753ba" />

## Algorithms
| Group | Model | Framework / format |
|---|---|---|
| Existing | Logistic Regression (multinomial) | scikit-learn `.joblib` |
| Existing | Gaussian Naive Bayes | scikit-learn `.joblib` |
| Existing | Linear SVM (hinge loss, SGD) + sigmoid calibration | scikit-learn `.joblib` |
| Existing | Decision Tree (CART) | scikit-learn `.joblib` |
| Existing | Random Forest (100 trees) | scikit-learn `.joblib` |
| Advanced | XGBoost (hist, early stopping) | XGBoost sklearn API `.joblib` |
| Advanced | LightGBM (leaf-wise, early stopping) | LightGBM sklearn API `.joblib` |
| Advanced | Deep Neural Network (256-128-64, BatchNorm, Dropout) | Keras `.keras` |
| Advanced | 1D-CNN (2×Conv1D blocks + dense) | Keras `.keras` |

## Folder Structure
```
PROJECT_MAIN/
├── code/
│   ├── 01_Data_Preprocessing_and_Model_Training.ipynb
│   └── 02_Best_Model_Prediction.ipynb
├── data/
│   ├── raw/                  # 8 CIC-IDS2017 CSV files
│   ├── processed/            # train/val/test parquet, sample_input.csv, predictions
│   └── README.md
├── models/
│   ├── logistic_regression/  naive_bayes/  linear_svm/  decision_tree/  random_forest/
│   ├── xgboost/  lightgbm/  dnn/  cnn_1d/
│   │     └── model.(joblib|keras), metadata.json, preprocessor.joblib,
│   │         label_encoder.joblib, feature_config.json
│   ├── preprocessing/        # shared fitted preprocessing objects
│   ├── best_model/           # copy of the selected model + its preprocessing objects
│   └── model_evaluation_results/   # comparison CSV, reports, confusion matrices, plots
├── webapp/                   # Flask web application (see webapp/README.md)
├── requirements.txt
└── README.md
```

## Installation
```bash
python -m venv venv && source venv/bin/activate      # Windows: venv\Scripts\activate
pip install -r requirements.txt
```
Tested with Python 3.13. Keep the pinned scikit-learn / LightGBM / XGBoost versions so the saved `.joblib` models load correctly.

## How to Run the Training Notebook
1. Put the 8 CIC-IDS2017 CSVs in `data/raw/`.
2. Open the notebook from the `code/` folder (paths are relative to `code/`):
   ```bash
   cd code
   jupyter notebook 01_Data_Preprocessing_and_Model_Training.ipynb
   ```
3. Run all cells. On a 2-core CPU with 8 GB RAM the full run takes about 65 minutes; the 1D-CNN alone takes about 30 minutes.

   Headless option:
   ```bash
   jupyter nbconvert --to notebook --execute --inplace --ExecutePreprocessor.timeout=-1 01_Data_Preprocessing_and_Model_Training.ipynb
   ```

## How to Run the Prediction Notebook
```bash
cd code
jupyter notebook 02_Best_Model_Prediction.ipynb
```
The notebook loads only `models/best_model/`. It then:
- predicts the 24 real held-out flows in `data/processed/sample_input.csv`;
- predicts one manually entered flow;
- shows class probabilities;
- provides `predict_csv(path)` for batch prediction on any CICFlowMeter-style CSV.

## Web Application
`webapp/` contains **CyberShield IDS**, a Flask + Bootstrap + Chart.js app that serves the saved best model. It includes:
- user registration with admin approval;
- single-flow and batch-CSV analysis;
- per-user history;
- an admin panel for users, records and the activity log.

```bash
cd webapp
pip install -r requirements.txt
python app.py        # http://127.0.0.1:5000
```
Default admin: `admin` / `Admin@123`. Details are in [`webapp/README.md`](webapp/README.md).

## Model Results
Results are on the held-out test set (499,309 flows, real class distribution), sorted by macro-F1:

| Model | Group | Accuracy | Macro Precision | Macro Recall | **Macro F1** | Weighted F1 | Macro ROC-AUC | Detection Rate | False-Alarm Rate | Train time (s) |
|---|---|---|---|---|---|---|---|---|---|---|
| **LightGBM** | Advanced | 0.9993 | 0.9551 | 0.9619 | **0.9516** | 0.9993 | 1.0000 | 0.9997 | 0.0008 | 79 |
| XGBoost | Advanced | 0.9992 | 0.9064 | 0.9982 | 0.9426 | 0.9993 | 1.0000 | 0.9998 | 0.0009 | 82 |
| Random Forest | Existing | 0.9990 | 0.9325 | 0.9564 | 0.9404 | 0.9991 | 0.9998 | 0.9993 | 0.0010 | 78 |
| Decision Tree | Existing | 0.9989 | 0.8801 | 0.9120 | 0.8942 | 0.9990 | 0.9559 | 0.9988 | 0.0010 | 18 |
| 1D-CNN | Advanced | 0.9973 | 0.7873 | 0.9971 | 0.8220 | 0.9977 | 1.0000 | 0.9997 | 0.0031 | 1771 |
| DNN | Advanced | 0.9901 | 0.7462 | 0.9769 | 0.7824 | 0.9935 | 0.9998 | 0.9996 | 0.0119 | 429 |
| Logistic Regression | Existing | 0.9845 | 0.6813 | 0.9312 | 0.7196 | 0.9883 | 0.9993 | 0.9977 | 0.0180 | 57 |
| Linear SVM | Existing | 0.9697 | 0.5695 | 0.8679 | 0.6239 | 0.9747 | 0.9929 | 0.9934 | 0.0350 | 71 |
| Naive Bayes | Existing | 0.3893 | 0.5740 | 0.8366 | 0.5437 | 0.5158 | 0.9671 | 0.9875 | 0.7026 | 0.4 |

How to read the metrics:
- **Detection rate:** the share of attack flows flagged as any attack.
- **False-alarm rate:** the share of benign flows flagged as attacks.
- **ROC-AUC 1.0000:** this is rounded to 4 decimals.

The full per-class reports, confusion matrices, per-class F1 heatmap, ROC curves and feature importance are in `models/model_evaluation_results/`.

## Best Model
**LightGBM** (proposed advanced system) has the highest macro-F1, 0.9516. It is saved in `models/best_model/` together with its preprocessing pipeline, label encoder, feature configuration and metadata.

Per-class test F1 for LightGBM:

| Class | F1 |
|---|---|
| BENIGN | 0.9996 |
| DDoS | 0.9998 |
| BruteForce | 0.9995 |
| DoS | 0.9992 |
| PortScan | 0.9974 |
| WebAttack | 0.9873 |
| Infiltration | 0.8333 |
| Bot | 0.7967 |

## Conclusion
- The advanced gradient-boosting models beat every existing-system model from the paper. LightGBM scores 0.9516 macro-F1 and XGBoost 0.9426, against 0.9404 for the best classical model (Random Forest).
- The linear and probabilistic models (Logistic Regression, Linear SVM, Naive Bayes) are clearly weaker on the rare attack classes.
- The deep models (DNN, 1D-CNN) catch almost every attack (detection rate ≥ 0.9996) but raise more false alarms on the Bot and Infiltration classes. On tabular flow features, boosted tree ensembles remain the most accurate and efficient choice.

**Limitations:**
- Infiltration has only 36 flows in the whole dataset, and only 7 in the test set, so its scores are statistically weak.
- Bot traffic is the hardest class (F1 about 0.80) because it overlaps with benign traffic.
- Results come from one random split of CIC-IDS2017, so performance on traffic from other networks needs separate validation.
