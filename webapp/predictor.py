"""Inference service: loads ONLY models/best_model and applies the training-time preprocessing
(same steps as code/02_Best_Model_Prediction.ipynb)."""
import json
import os

import joblib
import numpy as np
import pandas as pd

PROJECT_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
BEST_DIR = os.path.join(PROJECT_DIR, "models", "best_model")
RESULTS_DIR = os.path.join(PROJECT_DIR, "models", "model_evaluation_results")
SAMPLE_PATH = os.path.join(PROJECT_DIR, "data", "processed", "sample_input.csv")
TRUTH_COLUMNS = ("Actual_Category", "Category", "Label")


class Predictor:
    def __init__(self, best_dir=BEST_DIR):
        with open(os.path.join(best_dir, "metadata.json")) as f:
            self.meta = json.load(f)
        with open(os.path.join(best_dir, "feature_config.json")) as f:
            cfg = json.load(f)
        self.features = cfg["selected_features"]
        self.medians = cfg["train_medians"]
        self.category_map = cfg["category_map"]
        self.preprocessor = joblib.load(os.path.join(best_dir, "preprocessor.joblib"))
        self.label_encoder = joblib.load(os.path.join(best_dir, "label_encoder.joblib"))
        self.classes = list(self.label_encoder.classes_)
        path = os.path.join(best_dir, self.meta["model_file"])
        if self.meta["framework"] == "keras":
            from tensorflow import keras
            self.model = keras.models.load_model(path)
        else:
            self.model = joblib.load(path)

    # ---- preprocessing identical to training -------------------------------------------
    def _transform(self, raw: pd.DataFrame) -> np.ndarray:
        data = raw.copy()
        data.columns = data.columns.astype(str).str.strip()
        missing = [c for c in self.features if c not in data.columns]
        if missing:
            raise ValueError(f"Missing required feature column(s): {', '.join(missing[:8])}"
                             + (" ..." if len(missing) > 8 else ""))
        X = data[self.features].apply(pd.to_numeric, errors="coerce").astype("float64")
        X = X.replace([np.inf, -np.inf], np.nan).fillna(self.medians)
        Xp = self.preprocessor.transform(X).astype("float32")
        if self.meta["model_name"] == "1D-CNN":
            Xp = Xp[..., None]
        return Xp

    def predict_proba(self, raw: pd.DataFrame) -> np.ndarray:
        Xp = self._transform(raw)
        if self.meta["framework"] == "keras":
            return self.model.predict(Xp, verbose=0)
        return self.model.predict_proba(Xp)

    def predict(self, raw: pd.DataFrame) -> pd.DataFrame:
        proba = self.predict_proba(raw)
        pred = self.label_encoder.inverse_transform(proba.argmax(axis=1))
        out = pd.DataFrame({"Predicted_Category": pred,
                            "Is_Attack": pred != "BENIGN",
                            "Confidence": proba.max(axis=1).round(4)}, index=raw.index)
        probs = pd.DataFrame(proba.round(4), columns=[f"P({c})" for c in self.classes], index=raw.index)
        return pd.concat([out, probs], axis=1)

    def ground_truth(self, raw: pd.DataFrame):
        """Return true categories if the CSV carries labels (CIC-IDS2017 'Label' or our 'Actual_Category')."""
        cols = {c.strip(): c for c in raw.columns.astype(str)}
        for name in TRUTH_COLUMNS:
            if name in cols:
                vals = raw[cols[name]].astype(str).str.strip()
                vals = vals.str.replace(r"Web Attack.*?(Brute Force|XSS|Sql Injection)", r"Web Attack - \1", regex=True)
                mapped = vals.map(lambda v: v if v in self.classes else self.category_map.get(v))
                return mapped if mapped.notna().any() else None
        return None


def load_sample_flows():
    """Real held-out test flows saved by the training notebook."""
    return pd.read_csv(SAMPLE_PATH)


def load_model_comparison():
    df = pd.read_csv(os.path.join(RESULTS_DIR, "model_comparison.csv"))
    per_class = pd.read_csv(os.path.join(RESULTS_DIR, "per_class_f1.csv"), index_col=0)
    return df, per_class
