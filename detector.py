import pandas as pd
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import LabelEncoder
from scapy.all import sniff, IP
import time
import sys
from datetime import datetime
import os

# --- STEP 1: TRAINING ---
print("🧠 PHASE 1: AI is learning...")

try:
    df = pd.read_csv('baseline_normal.csv')
    df.columns = df.columns.str.strip()
    le = LabelEncoder()
    df['Protocol'] = le.fit_transform(df['Protocol'].astype(str))
    features = ['Time', 'Length', 'Protocol']
    X = df[features].dropna()

    model = IsolationForest(contamination=0.05, random_state=42)
    model.fit(X)
    print("✅ Training complete!")

except Exception as e:
    print(f"❌ ERROR: {e}")
    sys.exit()

# --- STEP 2: LOGGING ---
# Moving the log to a folder OneDrive CANNOT touch
log_path = r"C:\Users\Public\security_log.txt"
print(f"\n🚀 PHASE 2: Live Guard Active.")
print(f"📁 SAVING TO: {log_path}")

start_time = time.time()

def process_packet(pkt):
    if pkt.haslayer(IP):
        try:
            p_time = time.time() - start_time
            p_len = len(pkt)
            p_proto_name = pkt.sprintf("%IP.proto%")
            
            try:
                p_proto = le.transform([p_proto_name])[0]
            except:
                p_proto = -1

            current_packet = pd.DataFrame([[p_time, p_len, p_proto]], columns=features)
            prediction = model.predict(current_packet)

            if prediction[0] == -1:
                timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
                alert_msg = f"[{timestamp}] 🚨 ANOMALY: {p_proto_name.upper()} | Size: {p_len} bytes"
                
                print(alert_msg)
                
                # 'with' ensures the file is closed and saved EVERY time an alert happens
                with open(log_path, "a", encoding="utf-8") as f:
                    f.write(alert_msg + "\n")
            else:
                print(".", end="", flush=True)
        except:
            pass

# --- STEP 3: START ---
try:
    sniff(prn=process_packet, store=0)
except KeyboardInterrupt:
    print(f"\n\n🛑 Stopped. Your log is at: {log_path}")