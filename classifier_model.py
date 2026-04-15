import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import LabelEncoder
from sklearn.metrics import accuracy_score, classification_report, confusion_matrix
import joblib

# ---------------- LOAD DATA ----------------
df = pd.read_csv("network_data.csv")

# ---------------- PREPROCESS ----------------
le = LabelEncoder()
df["event_label"] = le.fit_transform(df["event_type"])

X = df[["bandwidth_usage", "latency", "request_rate", "error_rate"]]
y = df["event_label"]

joblib.dump(le, "label_encoder.pkl")

# ---------------- SPLIT ----------------
X_train, X_test, y_train, y_test = train_test_split(
    X, y, test_size=0.2, random_state=42
)

# ---------------- TRAIN ----------------
clf = RandomForestClassifier(n_estimators=100)
clf.fit(X_train, y_train)

# ---------------- PREDICT ----------------
y_pred = clf.predict(X_test)

# ---------------- EVALUATION ----------------
print("\n===== CLASSIFICATION RESULTS =====")

accuracy = accuracy_score(y_test, y_pred)
print("Accuracy:", accuracy)

print("\nClassification Report:")
print(classification_report(y_test, y_pred))

print("\nConfusion Matrix:")
print(confusion_matrix(y_test, y_pred))

# ---------------- SAVE MODEL ----------------
joblib.dump(clf, "classifier.pkl")

print("\nModel saved as classifier.pkl")