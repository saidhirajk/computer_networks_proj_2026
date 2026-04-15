import pandas as pd
from sklearn.linear_model import LinearRegression
from sklearn.model_selection import train_test_split
from sklearn.metrics import mean_absolute_error, mean_squared_error, r2_score
import joblib

# ---------------- LOAD DATA ----------------
df = pd.read_csv("network_data.csv")

# ---------------- FEATURES ----------------
X = df[["bandwidth_usage", "latency", "request_rate", "error_rate"]]

# ---------------- TARGET (RISK SCORE) ----------------
import numpy as np

y = (
    df["bandwidth_usage"] * 0.4 +
    df["latency"] * 0.3 +
    df["error_rate"] * 1.5 +
    df["request_rate"] * 0.2 +
    np.random.normal(0, 10, len(df))   
)

# ---------------- SPLIT ----------------
X_train, X_test, y_train, y_test = train_test_split(
    X, y, test_size=0.2, random_state=42
)

# ---------------- TRAIN ----------------
reg = LinearRegression()
reg.fit(X_train, y_train)

# ---------------- PREDICT ----------------
y_pred = reg.predict(X_test)

# ---------------- EVALUATION ----------------
print("\n===== REGRESSION RESULTS =====")

mae = mean_absolute_error(y_test, y_pred)
mse = mean_squared_error(y_test, y_pred)
r2 = r2_score(y_test, y_pred)

print("MAE:", mae)
print("MSE:", mse)
print("R2 Score:", r2)

# ---------------- SAVE MODEL ----------------
joblib.dump(reg, "regressor.pkl")

print("\nModel saved as regressor.pkl")