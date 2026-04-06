import joblib
import numpy as np
import os

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

class MLEngine:
    def __init__(self):
        try:
            self.clf = joblib.load(os.path.join(BASE_DIR, "classifier.pkl"))
            self.reg = joblib.load(os.path.join(BASE_DIR, "regressor.pkl"))
            self.le = joblib.load(os.path.join(BASE_DIR, "label_encoder.pkl"))
            self.model_loaded = True
        except Exception as e:
            print("⚠️ ML models not loaded:", e)
            self.model_loaded = False

    def predict(self, stats):

        # -------- Feature extraction --------
        bandwidth = float(stats.get("bandwidth_usage", 50))
        latency = float(stats.get("latency", 20))
        request_rate = float(stats.get("request_rate", 40))
        error_rate = float(stats.get("error_rate", 2))

        features = np.array([[bandwidth, latency, request_rate, error_rate]])

        # -------- Fallback (if model fails) --------
        if not self.model_loaded:
            return "normal", 30.0

        try:
            pred = self.clf.predict(features)[0]
            event = self.le.inverse_transform([pred])[0]
            risk = float(self.reg.predict(features)[0])

            # Clamp risk
            risk = max(0, min(100, risk))

            return event, risk

        except Exception as e:
            print("⚠️ Prediction error:", e)
            return "normal", 30.0