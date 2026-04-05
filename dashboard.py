# """
# NetGuard AI — Production Network Monitoring Dashboard
# Real-time NOC-style dashboard with ML-based anomaly detection & risk prediction.
# Run: streamlit run network_dashboard.py
# """

# import streamlit as st
# import pandas as pd
# import numpy as np
# import joblib
# import time
# from datetime import datetime, timedelta

# # ─────────────────────────────────────────────────────────────────────────────
# # PAGE CONFIG
# # ─────────────────────────────────────────────────────────────────────────────
# st.set_page_config(
#     page_title="NetGuard AI · NOC Dashboard",
#     page_icon="🛡️",
#     layout="wide",
#     initial_sidebar_state="expanded",
# )

# # ─────────────────────────────────────────────────────────────────────────────
# # THEME & CUSTOM CSS
# # ─────────────────────────────────────────────────────────────────────────────
# st.markdown("""
# <style>
# @import url('https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700&family=JetBrains+Mono:wght@400;500&display=swap');

# html, body, [class*="css"] { font-family: 'Inter', sans-serif; }

# .stApp { background-color: #090d14; color: #e6edf3; }

# section[data-testid="stSidebar"] {
#     background: #0d1117;
#     border-right: 1px solid #21262d;
# }
# section[data-testid="stSidebar"] * { color: #c9d1d9 !important; }

# [data-testid="metric-container"] {
#     background: #0d1117;
#     border: 1px solid #21262d;
#     border-radius: 12px;
#     padding: 18px 20px;
#     transition: border-color .2s;
# }
# [data-testid="metric-container"]:hover { border-color: #388bfd; }
# [data-testid="metric-container"] label {
#     color: #8b949e !important;
#     font-size: 11px !important;
#     font-family: 'JetBrains Mono', monospace !important;
#     letter-spacing: 1px;
#     text-transform: uppercase;
# }
# [data-testid="metric-container"] [data-testid="stMetricValue"] {
#     color: #e6edf3 !important;
#     font-size: 26px !important;
#     font-weight: 700 !important;
#     font-family: 'JetBrains Mono', monospace !important;
# }
# [data-testid="metric-container"] [data-testid="stMetricDelta"] {
#     font-size: 11px !important;
#     font-family: 'JetBrains Mono', monospace !important;
# }

# .stTabs [data-baseweb="tab-list"] {
#     background: #0d1117;
#     border-radius: 10px;
#     padding: 4px;
#     gap: 4px;
#     border: 1px solid #21262d;
# }
# .stTabs [data-baseweb="tab"] {
#     border-radius: 8px;
#     color: #8b949e;
#     font-size: 12px;
#     font-weight: 600;
#     padding: 6px 18px;
#     letter-spacing: .3px;
# }
# .stTabs [aria-selected="true"] {
#     background: #161b22 !important;
#     color: #58a6ff !important;
# }

# [data-testid="stDataFrame"] { border: 1px solid #21262d; border-radius: 10px; overflow: hidden; }
# .stAlert { border-radius: 10px; border-left-width: 4px; }

# ::-webkit-scrollbar { width: 5px; height: 5px; }
# ::-webkit-scrollbar-track { background: #090d14; }
# ::-webkit-scrollbar-thumb { background: #30363d; border-radius: 3px; }

# .sh {
#     font-size: 10px;
#     font-weight: 700;
#     color: #484f58;
#     letter-spacing: 1.5px;
#     text-transform: uppercase;
#     font-family: 'JetBrains Mono', monospace;
#     margin-bottom: 10px;
#     padding-bottom: 6px;
#     border-bottom: 1px solid #161b22;
# }

# .pill {
#     display: inline-block;
#     padding: 4px 14px;
#     border-radius: 20px;
#     font-size: 11px;
#     font-family: 'JetBrains Mono', monospace;
#     font-weight: 600;
#     letter-spacing: .5px;
# }
# .pill-ok   { background:rgba(63,185,80,.12); color:#3fb950; border:1px solid rgba(63,185,80,.3); }
# .pill-warn { background:rgba(210,153,34,.12); color:#d2a51e; border:1px solid rgba(210,153,34,.3); }
# .pill-crit { background:rgba(248,81,73,.12);  color:#f85149; border:1px solid rgba(248,81,73,.3); }

# .live-dot {
#     display:inline-block; width:8px; height:8px; border-radius:50%;
#     background:#3fb950; margin-right:6px;
#     animation: blink 1.2s ease-in-out infinite;
# }
# @keyframes blink { 0%,100%{opacity:1} 50%{opacity:.25} }

# .noc-header {
#     background: linear-gradient(135deg, #0d1117 0%, #131a24 100%);
#     border: 1px solid #21262d;
#     border-radius: 14px;
#     padding: 18px 24px;
#     margin-bottom: 6px;
# }

# hr { border-color: #161b22; margin: 12px 0; }
# h1,h2,h3 { color:#e6edf3 !important; }
# .stMultiSelect [data-baseweb="tag"] { background:#21262d; color:#e6edf3; }
# </style>
# """, unsafe_allow_html=True)


# # ─────────────────────────────────────────────────────────────────────────────
# # CONSTANTS
# # ─────────────────────────────────────────────────────────────────────────────
# WINDOW_SIZE  = 400
# BATCH_SIZE   = 15
# FEATURES     = ["bandwidth_usage", "latency", "request_rate", "error_rate"]
# DEPARTMENTS  = ["Engineering", "Finance", "HR", "Admin", "Guest", "Security", "Sales"]
# PROTOCOLS    = ["TCP", "UDP", "ICMP", "HTTP", "HTTPS", "DNS"]
# EVENT_TYPES  = ["normal", "high_traffic", "intrusion", "failure"]
# EVENT_COLORS = {
#     "normal":       "#3fb950",
#     "high_traffic": "#d2a51e",
#     "intrusion":    "#f85149",
#     "failure":      "#a855f7",
# }


# # ─────────────────────────────────────────────────────────────────────────────
# # SYNTHETIC DATA ENGINE
# # ─────────────────────────────────────────────────────────────────────────────
# def _features_for_event(ev, rng):
#     if ev == "normal":
#         return (rng.normal(40,10), rng.normal(20,5),  rng.normal(50,15),  rng.normal(1,.5),  rng.normal(512,80))
#     elif ev == "high_traffic":
#         return (rng.normal(85,8),  rng.normal(60,12), rng.normal(180,20), rng.normal(3,1),   rng.normal(900,100))
#     elif ev == "intrusion":
#         return (rng.normal(60,15), rng.normal(10,3),  rng.normal(220,30), rng.normal(8,2),   rng.normal(200,60))
#     else:
#         return (rng.normal(15,10), rng.normal(200,40),rng.normal(10,5),   rng.normal(20,5),  rng.normal(64,20))


# def _make_risk(bw, lat, req, err):
#     risk = (
#         0.30 * np.clip(np.array(bw)  / 100, 0, 1) +
#         0.25 * np.clip(np.array(lat) / 300, 0, 1) +
#         0.20 * np.clip(np.array(req) / 250, 0, 1) +
#         0.25 * np.clip(np.array(err) / 25,  0, 1)
#     ) * 100
#     return risk


# @st.cache_data(show_spinner=False)
# def generate_base_data(n=5000, seed=42):
#     rng     = np.random.default_rng(seed)
#     weights = [0.58, 0.22, 0.12, 0.08]
#     events  = rng.choice(EVENT_TYPES, size=n, p=weights)
#     rows    = [_features_for_event(e, rng) for e in events]
#     bw, lat, req, err, pkt = map(np.array, zip(*rows))
#     risk    = _make_risk(bw, lat, req, err) + rng.normal(0, 3, n)
#     base    = datetime.now() - timedelta(days=7)
#     times   = [base + timedelta(seconds=int(s))
#                for s in np.sort(rng.uniform(0, 7*86400, n))]
#     return pd.DataFrame({
#         "timestamp":       pd.to_datetime(times),
#         "department":      rng.choice(DEPARTMENTS, size=n),
#         "protocol":        rng.choice(PROTOCOLS,   size=n),
#         "server":          [f"SRV-{i:03d}" for i in rng.integers(1, 21, n)],
#         "bandwidth_usage": np.clip(bw,  0, 100),
#         "latency":         np.clip(lat, 0, 400),
#         "request_rate":    np.clip(req, 0, 300),
#         "error_rate":      np.clip(err, 0, 40),
#         "packet_size":     np.clip(pkt, 0, 1500),
#         "event_type":      events,
#         "risk_score":      np.clip(risk, 0, 100),
#     })


# def generate_batch(n=BATCH_SIZE, seed=None):
#     rng     = np.random.default_rng(seed if seed else int(time.time()*1000) % 2**31)
#     weights = [0.52, 0.25, 0.14, 0.09]
#     events  = rng.choice(EVENT_TYPES, size=n, p=weights)
#     rows    = [_features_for_event(e, rng) for e in events]
#     bw, lat, req, err, pkt = map(np.array, zip(*rows))
#     risk    = _make_risk(bw, lat, req, err) + rng.normal(0, 3, n)
#     now     = datetime.now()
#     times   = [now - timedelta(seconds=i) for i in reversed(range(n))]
#     return pd.DataFrame({
#         "timestamp":       pd.to_datetime(times),
#         "department":      rng.choice(DEPARTMENTS, size=n),
#         "protocol":        rng.choice(PROTOCOLS,   size=n),
#         "server":          [f"SRV-{i:03d}" for i in rng.integers(1, 21, n)],
#         "bandwidth_usage": np.clip(bw,  0, 100),
#         "latency":         np.clip(lat, 0, 400),
#         "request_rate":    np.clip(req, 0, 300),
#         "error_rate":      np.clip(err, 0, 40),
#         "packet_size":     np.clip(pkt, 0, 1500),
#         "event_type":      events,
#         "risk_score":      np.clip(risk, 0, 100),
#     })


# # ─────────────────────────────────────────────────────────────────────────────
# # ML INFERENCE
# # ─────────────────────────────────────────────────────────────────────────────
# def rule_predict(row):
#     if row["error_rate"] > 10 and row["latency"] > 150:
#         return "failure"
#     if row["request_rate"] > 170 and row["error_rate"] > 5:
#         return "intrusion"
#     if row["bandwidth_usage"] > 70 or row["request_rate"] > 140:
#         return "high_traffic"
#     return "normal"


# @st.cache_data(show_spinner=False)
# def load_and_infer(_df, cache_key):
#     df = _df.copy()
#     try:
#         clf = joblib.load("classifier.pkl")
#         reg = joblib.load("regressor.pkl")
#         le  = joblib.load("label_encoder.pkl")
#         df["predicted_event"] = le.inverse_transform(clf.predict(df[FEATURES]))
#         df["risk_score"]      = np.clip(reg.predict(df[FEATURES]), 0, 100)
#     except Exception:
#         if "predicted_event" not in df.columns:
#             df["predicted_event"] = df.apply(rule_predict, axis=1)
#         if "risk_score" not in df.columns:
#             df["risk_score"] = np.clip(
#                 _make_risk(df.bandwidth_usage, df.latency, df.request_rate, df.error_rate), 0, 100)
#     return df


# def infer_batch(df):
#     df = df.copy()
#     try:
#         clf = joblib.load("classifier.pkl")
#         reg = joblib.load("regressor.pkl")
#         le  = joblib.load("label_encoder.pkl")
#         df["predicted_event"] = le.inverse_transform(clf.predict(df[FEATURES]))
#         df["risk_score"]      = np.clip(reg.predict(df[FEATURES]), 0, 100)
#     except Exception:
#         df["predicted_event"] = df.apply(rule_predict, axis=1)
#         df["risk_score"]      = np.clip(
#             _make_risk(df.bandwidth_usage, df.latency, df.request_rate, df.error_rate), 0, 100)
#     return df


# # ─────────────────────────────────────────────────────────────────────────────
# # SESSION STATE
# # ─────────────────────────────────────────────────────────────────────────────
# if "base_df" not in st.session_state:
#     try:
#         raw = pd.read_csv("network_data.csv", parse_dates=["timestamp"])
#     except FileNotFoundError:
#         raw = generate_base_data(5000)
#     st.session_state.base_df    = load_and_infer(raw, str(len(raw)))
#     st.session_state.live_df    = st.session_state.base_df.tail(WINDOW_SIZE).copy()
#     st.session_state.tick       = 0
#     st.session_state.start_time = datetime.now()


# # ─────────────────────────────────────────────────────────────────────────────
# # SIDEBAR
# # ─────────────────────────────────────────────────────────────────────────────
# with st.sidebar:
#     st.markdown("""
#     <div style='display:flex;align-items:center;gap:10px;padding-bottom:14px;
#                 border-bottom:1px solid #21262d;margin-bottom:14px'>
#         <div style='width:34px;height:34px;border-radius:8px;
#                     background:linear-gradient(135deg,#1f6feb,#388bfd);
#                     display:flex;align-items:center;justify-content:center;font-size:18px'>🛡️</div>
#         <div>
#             <div style='font-size:14px;font-weight:700;color:#e6edf3'>NetGuard AI</div>
#             <div style='font-size:10px;color:#484f58;font-family:JetBrains Mono'>NOC · v2.0</div>
#         </div>
#     </div>
#     """, unsafe_allow_html=True)

#     st.markdown('<div class="sh">Live Controls</div>', unsafe_allow_html=True)
#     live_mode    = st.toggle("Enable live stream", value=False)
#     refresh_rate = st.select_slider("Refresh (sec)", [1, 2, 3, 5, 10], value=3,
#                                     disabled=not live_mode)
#     window_size  = st.slider("Window size (records)", 100, 1000, WINDOW_SIZE, step=50)

#     st.divider()
#     st.markdown('<div class="sh">Filters</div>', unsafe_allow_html=True)
#     dept_filter  = st.multiselect("Department",  sorted(DEPARTMENTS), default=sorted(DEPARTMENTS))
#     proto_filter = st.multiselect("Protocol",    sorted(PROTOCOLS),   default=sorted(PROTOCOLS))
#     event_filter = st.multiselect("Event Type",  sorted(EVENT_TYPES), default=sorted(EVENT_TYPES))

#     st.divider()
#     st.markdown('<div class="sh">Alert Threshold</div>', unsafe_allow_html=True)
#     risk_threshold = st.slider("Risk score alert (%)", 10, 95, 70, step=5)

#     st.divider()
#     uptime = datetime.now() - st.session_state.start_time
#     h, rem = divmod(int(uptime.total_seconds()), 3600)
#     m, s   = divmod(rem, 60)
#     st.markdown(f"""
#     <div style='font-size:10px;color:#484f58;font-family:JetBrains Mono;line-height:1.8'>
#         UPTIME &nbsp;· {h:02d}:{m:02d}:{s:02d}<br>
#         TICK &nbsp;&nbsp;· {st.session_state.tick:,}<br>
#         CLOCK &nbsp;· {datetime.now().strftime('%H:%M:%S')}
#     </div>
#     """, unsafe_allow_html=True)


# # ─────────────────────────────────────────────────────────────────────────────
# # LIVE DATA ENGINE
# # ─────────────────────────────────────────────────────────────────────────────
# if live_mode:
#     batch = infer_batch(generate_batch(BATCH_SIZE))
#     st.session_state.live_df = pd.concat(
#         [st.session_state.live_df, batch], ignore_index=True
#     ).tail(window_size)
#     st.session_state.tick += 1
# else:
#     st.session_state.live_df = st.session_state.base_df.tail(window_size).copy()

# df  = st.session_state.live_df
# fdf = df[
#     df["department"].isin(dept_filter) &
#     df["protocol"].isin(proto_filter) &
#     df["predicted_event"].isin(event_filter)
# ].copy()

# if fdf.empty:
#     st.warning("No records match current filters. Adjust the sidebar selections.")
#     st.stop()


# # ─────────────────────────────────────────────────────────────────────────────
# # COMPUTED KPIs  (sliding window)
# # ─────────────────────────────────────────────────────────────────────────────
# avg_risk        = fdf["risk_score"].mean()
# throughput      = fdf["request_rate"].mean()
# packet_ok_rate  = max(0.0, 100.0 - fdf["error_rate"].mean())
# active_alerts   = int((fdf["risk_score"] > risk_threshold).sum())
# avg_latency     = fdf["latency"].mean()
# network_load    = fdf["bandwidth_usage"].mean()
# intrusion_count = int((fdf["predicted_event"] == "intrusion").sum())
# failure_count   = int((fdf["predicted_event"] == "failure").sum())

# mid   = max(1, len(fdf) // 2)
# prev  = fdf.iloc[:mid]
# curr  = fdf.iloc[mid:]
# d_thr = curr["request_rate"].mean()   - prev["request_rate"].mean()
# d_lat = curr["latency"].mean()        - prev["latency"].mean()
# d_bw  = curr["bandwidth_usage"].mean()- prev["bandwidth_usage"].mean()
# d_ok  = (curr["error_rate"].mean()    - prev["error_rate"].mean()) * -1


# # ─────────────────────────────────────────────────────────────────────────────
# # NOC HEADER
# # ─────────────────────────────────────────────────────────────────────────────
# if avg_risk > 70:
#     status_label, status_cls = "⚠ CRITICAL", "pill-crit"
# elif avg_risk > 40:
#     status_label, status_cls = "◉ MODERATE", "pill-warn"
# else:
#     status_label, status_cls = "✓ STABLE",   "pill-ok"

# live_badge = '<span class="live-dot"></span>LIVE' if live_mode else "STATIC"

# st.markdown(f"""
# <div class="noc-header">
#   <div style="display:flex;align-items:center;justify-content:space-between;flex-wrap:wrap;gap:10px">
#     <div>
#       <div style="font-size:20px;font-weight:700;color:#e6edf3;letter-spacing:-.3px">
#         🛡️ &nbsp;NetGuard AI — Network Operations Center
#       </div>
#       <div style="font-size:11px;color:#8b949e;font-family:JetBrains Mono;margin-top:4px">
#         Analyzing last {len(fdf):,} records &nbsp;·&nbsp;
#         {datetime.now().strftime('%A, %d %b %Y  %H:%M:%S')}
#       </div>
#     </div>
#     <div style="display:flex;align-items:center;gap:12px">
#       <span class="pill" style="background:rgba(56,139,253,.1);color:#388bfd;
#             border:1px solid rgba(56,139,253,.3);font-size:10px">{live_badge}</span>
#       <span class="pill {status_cls}">{status_label}</span>
#       <div style="text-align:right">
#         <div style="font-size:22px;font-weight:700;color:#e6edf3;font-family:JetBrains Mono">
#             {avg_risk:.1f}%
#         </div>
#         <div style="font-size:10px;color:#8b949e;font-family:JetBrains Mono">AVG RISK</div>
#       </div>
#     </div>
#   </div>
# </div>
# """, unsafe_allow_html=True)


# # ─────────────────────────────────────────────────────────────────────────────
# # KPI ROW
# # ─────────────────────────────────────────────────────────────────────────────
# k1, k2, k3, k4, k5 = st.columns(5)
# k1.metric("⚡ Throughput",      f"{throughput:.1f} r/s",   delta=f"{d_thr:+.1f} r/s")
# k2.metric("✅ Packet Success",  f"{packet_ok_rate:.1f}%",  delta=f"{d_ok:+.1f}%")
# k3.metric("🚨 Active Alerts",   f"{active_alerts:,}",
#           delta=f"{active_alerts} above {risk_threshold}%", delta_color="inverse")
# k4.metric("🕐 Avg Latency",     f"{avg_latency:.1f} ms",   delta=f"{d_lat:+.1f} ms",  delta_color="inverse")
# k5.metric("📡 Network Load",    f"{network_load:.1f} Mbps", delta=f"{d_bw:+.1f} Mbps", delta_color="inverse")

# st.markdown("<br>", unsafe_allow_html=True)


# # ─────────────────────────────────────────────────────────────────────────────
# # TABS
# # ─────────────────────────────────────────────────────────────────────────────
# tab1, tab2, tab3, tab4, tab5 = st.tabs([
#     "📈  Traffic & Risk",
#     "🔬  Anomaly Explorer",
#     "🏢  Department",
#     "🚨  Alerts & Insights",
#     "📋  Raw Data",
# ])


# # ══════════════════════════════════════════════════════════════════════════════
# # TAB 1 — TRAFFIC & RISK
# # ══════════════════════════════════════════════════════════════════════════════
# with tab1:
#     ts = (
#         fdf.set_index("timestamp")
#         .resample("10min")[["bandwidth_usage","risk_score","latency","error_rate","request_rate"]]
#         .mean().dropna().reset_index()
#     )

#     c1, c2 = st.columns(2)
#     with c1:
#         st.markdown('<div class="sh">Bandwidth Usage — area chart (Mbps)</div>', unsafe_allow_html=True)
#         st.area_chart(ts.set_index("timestamp")[["bandwidth_usage"]], color=["#388bfd"], height=210)
#     with c2:
#         st.markdown('<div class="sh">Predicted Risk Score — area chart (%)</div>', unsafe_allow_html=True)
#         st.area_chart(ts.set_index("timestamp")[["risk_score"]], color=["#f85149"], height=210)

#     c3, c4 = st.columns(2)
#     with c3:
#         st.markdown('<div class="sh">Network Latency — time series (ms)</div>', unsafe_allow_html=True)
#         st.line_chart(ts.set_index("timestamp")[["latency"]], color=["#d2a51e"], height=190)
#     with c4:
#         st.markdown('<div class="sh">Error Rate — time series (%)</div>', unsafe_allow_html=True)
#         st.line_chart(ts.set_index("timestamp")[["error_rate"]], color=["#a855f7"], height=190)

#     st.markdown('<div class="sh">Request Rate — time series (req/s)</div>', unsafe_allow_html=True)
#     st.line_chart(ts.set_index("timestamp")[["request_rate"]], color=["#3fb950"], height=160)


# # ══════════════════════════════════════════════════════════════════════════════
# # TAB 2 — ANOMALY EXPLORER
# # ══════════════════════════════════════════════════════════════════════════════
# with tab2:
#     st.markdown('<div class="sh">Bandwidth vs Latency — anomaly scatter (colour = event type)</div>',
#                 unsafe_allow_html=True)

#     scatter = fdf[["bandwidth_usage","latency","predicted_event"]].copy()
#     if len(scatter) > 800:
#         scatter = scatter.sample(800, random_state=42)

#     for ev in EVENT_TYPES:
#         scatter[ev] = scatter.apply(
#             lambda r: r["latency"] if r["predicted_event"] == ev else float("nan"), axis=1)

#     scatter_pivot = scatter.set_index("bandwidth_usage")[EVENT_TYPES]
#     st.scatter_chart(scatter_pivot, color=[EVENT_COLORS[e] for e in EVENT_TYPES], height=340)

#     legend_html = "".join(
#         f'<span style="display:inline-flex;align-items:center;gap:6px;margin-right:20px;'
#         f'font-size:12px;color:#c9d1d9">'
#         f'<span style="width:10px;height:10px;border-radius:50%;background:{EVENT_COLORS[e]};'
#         f'display:inline-block"></span>{e.replace("_"," ").title()}</span>'
#         for e in EVENT_TYPES)
#     st.markdown(f'<div style="margin-top:4px">{legend_html}</div>', unsafe_allow_html=True)

#     st.divider()

#     c1, c2 = st.columns([2,1])
#     with c1:
#         st.markdown('<div class="sh">Risk Score Distribution — histogram</div>', unsafe_allow_html=True)
#         hist_vals, hist_edges = np.histogram(fdf["risk_score"].dropna(), bins=20, range=(0,100))
#         bin_labels = [f"{int(hist_edges[i])}-{int(hist_edges[i+1])}" for i in range(len(hist_vals))]
#         st.bar_chart(pd.DataFrame({"Risk Range": bin_labels, "Count": hist_vals}).set_index("Risk Range"),
#                      color="#f85149", height=260)

#     with c2:
#         st.markdown('<div class="sh">Event Composition</div>', unsafe_allow_html=True)
#         ev_counts = fdf["predicted_event"].value_counts()
#         total     = ev_counts.sum()
#         for ev, cnt in ev_counts.items():
#             pct   = cnt / total * 100
#             color = EVENT_COLORS.get(ev, "#8b949e")
#             st.markdown(f"""
#             <div style="margin-bottom:12px">
#               <div style="display:flex;justify-content:space-between;font-size:11px;
#                           font-family:JetBrains Mono;margin-bottom:4px">
#                 <span style="color:#c9d1d9">{ev.replace('_',' ').title()}</span>
#                 <span style="color:{color}">{cnt:,} ({pct:.1f}%)</span>
#               </div>
#               <div style="height:6px;background:#161b22;border-radius:3px;overflow:hidden">
#                 <div style="width:{int(pct*1.6)}%;height:100%;background:{color};border-radius:3px"></div>
#               </div>
#             </div>
#             """, unsafe_allow_html=True)

#         st.markdown(f"""
#         <div style="margin-top:16px;padding:12px;background:#0d1117;border-radius:8px;
#                     border:1px solid #21262d;font-family:JetBrains Mono;font-size:11px;line-height:1.9">
#             <div style="color:#8b949e;margin-bottom:4px">RISK STATISTICS</div>
#             <div style="color:#e6edf3">P50 &nbsp;· {fdf['risk_score'].median():.1f}%</div>
#             <div style="color:#e6edf3">P90 &nbsp;· {fdf['risk_score'].quantile(.9):.1f}%</div>
#             <div style="color:#e6edf3">P99 &nbsp;· {fdf['risk_score'].quantile(.99):.1f}%</div>
#             <div style="color:#f85149">MAX  · {fdf['risk_score'].max():.1f}%</div>
#         </div>
#         """, unsafe_allow_html=True)


# # ══════════════════════════════════════════════════════════════════════════════
# # TAB 3 — DEPARTMENT ANALYSIS
# # ══════════════════════════════════════════════════════════════════════════════
# with tab3:
#     c1, c2 = st.columns(2)
#     with c1:
#         st.markdown('<div class="sh">Avg Bandwidth by Department (Mbps)</div>', unsafe_allow_html=True)
#         st.bar_chart(fdf.groupby("department")["bandwidth_usage"].mean().sort_values(ascending=False),
#                      color="#388bfd", height=260)
#     with c2:
#         st.markdown('<div class="sh">Avg Risk Score by Department (%)</div>', unsafe_allow_html=True)
#         st.bar_chart(fdf.groupby("department")["risk_score"].mean().sort_values(ascending=False),
#                      color="#f85149", height=260)

#     st.markdown('<div class="sh">Department Deep-Dive</div>', unsafe_allow_html=True)
#     dept_summary = fdf.groupby("department").agg(
#         Events         = ("bandwidth_usage","count"),
#         Avg_BW_Mbps    = ("bandwidth_usage", lambda x: round(x.mean(),1)),
#         Max_BW_Mbps    = ("bandwidth_usage", lambda x: round(x.max(),1)),
#         Avg_Latency_ms = ("latency",         lambda x: round(x.mean(),1)),
#         Avg_Req_Rate   = ("request_rate",    lambda x: round(x.mean(),1)),
#         Avg_Error_Pct  = ("error_rate",      lambda x: round(x.mean(),2)),
#         Avg_Risk       = ("risk_score",      lambda x: round(x.mean(),1)),
#         High_Risk      = ("risk_score",      lambda x: int((x > risk_threshold).sum())),
#         Intrusions     = ("predicted_event", lambda x: int((x == "intrusion").sum())),
#     ).reset_index().sort_values("Avg_Risk", ascending=False)

#     st.dataframe(dept_summary, use_container_width=True, hide_index=True,
#         column_config={
#             "Avg_Risk":   st.column_config.ProgressColumn("Avg Risk %", min_value=0, max_value=100, format="%.1f"),
#             "High_Risk":  st.column_config.NumberColumn("High Risk ⚠",  format="%d"),
#             "Intrusions": st.column_config.NumberColumn("Intrusions 🔴", format="%d"),
#         })

#     st.divider()
#     c3, c4 = st.columns(2)
#     with c3:
#         st.markdown('<div class="sh">Protocol Distribution</div>', unsafe_allow_html=True)
#         st.bar_chart(fdf["protocol"].value_counts(), color="#00c9a7", height=220)
#     with c4:
#         st.markdown('<div class="sh">Protocol × Event Heatmap (record count)</div>', unsafe_allow_html=True)
#         pivot = fdf.pivot_table(index="protocol", columns="predicted_event",
#                                 values="risk_score", aggfunc="count", fill_value=0)
#         st.dataframe(pivot, use_container_width=True)


# # ══════════════════════════════════════════════════════════════════════════════
# # TAB 4 — ALERTS & INSIGHTS
# # ══════════════════════════════════════════════════════════════════════════════
# with tab4:
#     st.markdown('<div class="sh">Intelligent Insights</div>', unsafe_allow_html=True)

#     top_dept     = fdf.groupby("department")["bandwidth_usage"].mean().idxmax()
#     top_dept_val = fdf.groupby("department")["bandwidth_usage"].mean().max()

#     insights = []
#     if avg_risk > 70:
#         insights.append(("error",
#             f"🔴 **CRITICAL** — Network avg risk at {avg_risk:.1f}%. Immediate investigation required."))
#     elif avg_risk > 40:
#         insights.append(("warning",
#             f"🟡 **MODERATE** — Network avg risk at {avg_risk:.1f}%. Monitor closely."))
#     else:
#         insights.append(("success",
#             f"🟢 **STABLE** — Network avg risk at {avg_risk:.1f}%. Operating normally."))

#     insights.append(("info",
#         f"📊 **{top_dept}** has highest avg bandwidth: {top_dept_val:.1f} Mbps."))

#     if fdf["bandwidth_usage"].max() > 90:
#         spike_count = int((fdf["bandwidth_usage"] > 90).sum())
#         insights.append(("warning",
#             f"🚀 **Traffic spike** — {spike_count} records exceed 90 Mbps. Possible DDoS or bulk transfer."))

#     if fdf["error_rate"].mean() > 5:
#         insights.append(("warning",
#             f"⚡ **Elevated error rate** — {fdf['error_rate'].mean():.1f}% (threshold 5%). "
#             "Check application and backend health."))

#     if fdf["request_rate"].max() > 180:
#         abnormal = int((fdf["request_rate"] > 180).sum())
#         insights.append(("error",
#             f"🔍 **Abnormal request volume** — {abnormal} records exceed 180 req/s. "
#             "Possible intrusion or bot traffic."))

#     if avg_latency > 80:
#         insights.append(("warning",
#             f"🐢 **High latency** — mean {avg_latency:.0f} ms. Network congestion or routing issue suspected."))

#     if intrusion_count > 0:
#         pct = intrusion_count / len(fdf) * 100
#         insights.append(("error",
#             f"🚨 **{intrusion_count} intrusion event(s)** detected ({pct:.1f}% of window). "
#             "Isolate affected nodes immediately."))

#     if failure_count > 0:
#         insights.append(("error",
#             f"💀 **{failure_count} failure event(s)** recorded. "
#             "Review server logs and escalate to on-call team."))

#     for level, msg in insights:
#         {"error": st.error, "warning": st.warning, "success": st.success, "info": st.info}[level](msg)

#     st.divider()
#     st.markdown('<div class="sh">Real-Time Alert Feed (recent high-risk events)</div>', unsafe_allow_html=True)

#     alerts_df = (fdf[fdf["risk_score"] > risk_threshold]
#                  .sort_values("timestamp", ascending=False).head(20))

#     if alerts_df.empty:
#         st.success(f"✅ No events exceed the {risk_threshold}% risk threshold in the current window.")
#     else:
#         for _, row in alerts_df.iterrows():
#             ev    = row["predicted_event"].replace("_"," ").upper()
#             ts_s  = row["timestamp"].strftime("%H:%M:%S") if hasattr(row["timestamp"],"strftime") else ""
#             rs    = row["risk_score"]
#             msg   = (f"**[{ts_s}]** `{ev}` | Dept: **{row['department']}** | "
#                      f"Proto: `{row['protocol']}` | Risk: **{rs:.0f}%** | "
#                      f"BW: {row['bandwidth_usage']:.1f} Mbps | "
#                      f"Latency: {row['latency']:.0f} ms | Error: {row['error_rate']:.1f}%")
#             (st.error if rs >= 85 else st.warning)(msg)

#     st.divider()
#     st.markdown('<div class="sh">Top 25 Highest-Risk Events (current window)</div>', unsafe_allow_html=True)

#     top_risk = (fdf.sort_values("risk_score", ascending=False).head(25)
#                 [["timestamp","department","protocol","server","predicted_event",
#                   "bandwidth_usage","latency","request_rate","error_rate","risk_score"]]
#                 .reset_index(drop=True))
#     top_risk.columns = ["Timestamp","Dept","Protocol","Server","Event",
#                         "BW (Mbps)","Latency (ms)","Req/s","Error %","Risk %"]

#     st.dataframe(top_risk, use_container_width=True, hide_index=True,
#         column_config={
#             "Risk %":    st.column_config.ProgressColumn("Risk %", min_value=0, max_value=100, format="%.1f"),
#             "Timestamp": st.column_config.DatetimeColumn("Timestamp", format="HH:mm:ss"),
#         })


# # ══════════════════════════════════════════════════════════════════════════════
# # TAB 5 — RAW DATA
# # ══════════════════════════════════════════════════════════════════════════════
# with tab5:
#     fc1, fc2, fc3, fc4 = st.columns(4)
#     with fc1: f_dept  = st.selectbox("Dept",  ["All"] + sorted(DEPARTMENTS))
#     with fc2: f_event = st.selectbox("Event", ["All"] + sorted(EVENT_TYPES))
#     with fc3: f_proto = st.selectbox("Proto", ["All"] + sorted(PROTOCOLS))
#     with fc4: n_rows  = st.select_slider("Rows", [50,100,250,500], value=100)

#     raw_view = fdf.copy()
#     if f_dept  != "All": raw_view = raw_view[raw_view["department"]      == f_dept]
#     if f_event != "All": raw_view = raw_view[raw_view["predicted_event"] == f_event]
#     if f_proto != "All": raw_view = raw_view[raw_view["protocol"]        == f_proto]

#     st.markdown(
#         f'<div class="sh">Showing {min(n_rows, len(raw_view)):,} of {len(raw_view):,} records</div>',
#         unsafe_allow_html=True)

#     st.dataframe(raw_view.sort_values("timestamp", ascending=False).head(n_rows),
#         use_container_width=True, hide_index=True,
#         column_config={
#             "risk_score": st.column_config.ProgressColumn(
#                 "Risk Score", min_value=0, max_value=100, format="%.1f"),
#             "timestamp":  st.column_config.DatetimeColumn(
#                 "Timestamp", format="DD MMM HH:mm:ss"),
#         })

#     col_dl, col_stat = st.columns([1,3])
#     with col_dl:
#         st.download_button(
#             "⬇️  Export as CSV",
#             data=raw_view.to_csv(index=False).encode(),
#             file_name=f"netguard_export_{datetime.now().strftime('%Y%m%d_%H%M%S')}.csv",
#             mime="text/csv",
#         )
#     with col_stat:
#         st.markdown(f"""
#         <div style="font-size:11px;color:#484f58;font-family:JetBrains Mono;padding-top:8px">
#             Window: {len(fdf):,} records &nbsp;·&nbsp; Filtered: {len(raw_view):,} &nbsp;·&nbsp;
#             Risk avg: {raw_view['risk_score'].mean():.1f}% &nbsp;·&nbsp;
#             Alerts: {int((raw_view['risk_score'] > risk_threshold).sum())}
#         </div>
#         """, unsafe_allow_html=True)


# # ─────────────────────────────────────────────────────────────────────────────
# # AUTO-REFRESH
# # ─────────────────────────────────────────────────────────────────────────────
# if live_mode:
#     time.sleep(refresh_rate)
#     st.rerun()
"""
NetGuard AI — Auto-Streaming Network Monitoring Dashboard
Always-on real-time simulation. No toggle needed.
Run: streamlit run network_dashboard.py
"""

import streamlit as st
import pandas as pd
import numpy as np
import joblib
import time
from datetime import datetime, timedelta

# ─────────────────────────────────────────────────────────────────────────────
# PAGE CONFIG
# ─────────────────────────────────────────────────────────────────────────────
st.set_page_config(
    page_title="NetGuard AI · NOC",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)

# ─────────────────────────────────────────────────────────────────────────────
# CSS
# ─────────────────────────────────────────────────────────────────────────────
st.markdown("""
<style>
@import url('https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700&family=JetBrains+Mono:wght@400;500&display=swap');

html, body, [class*="css"] { font-family: 'Inter', sans-serif; }
.stApp { background-color: #090d14; color: #e6edf3; }

section[data-testid="stSidebar"] { background:#0d1117; border-right:1px solid #21262d; }
section[data-testid="stSidebar"] * { color:#c9d1d9 !important; }

[data-testid="metric-container"] {
    background:#0d1117; border:1px solid #21262d; border-radius:12px; padding:16px 18px;
}
[data-testid="metric-container"] label {
    color:#8b949e !important; font-size:10px !important;
    font-family:'JetBrains Mono',monospace !important;
    letter-spacing:1.2px; text-transform:uppercase;
}
[data-testid="metric-container"] [data-testid="stMetricValue"] {
    color:#e6edf3 !important; font-size:24px !important;
    font-weight:700 !important; font-family:'JetBrains Mono',monospace !important;
}
[data-testid="metric-container"] [data-testid="stMetricDelta"] {
    font-size:11px !important; font-family:'JetBrains Mono',monospace !important;
}

.stTabs [data-baseweb="tab-list"] {
    background:#0d1117; border-radius:10px; padding:4px; gap:4px; border:1px solid #21262d;
}
.stTabs [data-baseweb="tab"] {
    border-radius:8px; color:#8b949e; font-size:12px; font-weight:600;
    padding:6px 16px; letter-spacing:.3px;
}
.stTabs [aria-selected="true"] { background:#161b22 !important; color:#58a6ff !important; }

[data-testid="stDataFrame"] { border:1px solid #21262d; border-radius:10px; overflow:hidden; }
.stAlert { border-radius:10px; border-left-width:4px; }

::-webkit-scrollbar { width:5px; height:5px; }
::-webkit-scrollbar-track { background:#090d14; }
::-webkit-scrollbar-thumb { background:#30363d; border-radius:3px; }

.sh {
    font-size:10px; font-weight:700; color:#484f58; letter-spacing:1.5px;
    text-transform:uppercase; font-family:'JetBrains Mono',monospace;
    margin-bottom:10px; padding-bottom:6px; border-bottom:1px solid #161b22;
}
.pill {
    display:inline-block; padding:3px 12px; border-radius:20px;
    font-size:11px; font-family:'JetBrains Mono',monospace; font-weight:600;
}
.pill-ok   { background:rgba(63,185,80,.12);  color:#3fb950; border:1px solid rgba(63,185,80,.3);  }
.pill-warn { background:rgba(210,153,34,.12); color:#d2a51e; border:1px solid rgba(210,153,34,.3); }
.pill-crit { background:rgba(248,81,73,.12);  color:#f85149; border:1px solid rgba(248,81,73,.3);  }
.pill-live { background:rgba(56,139,253,.1);  color:#388bfd; border:1px solid rgba(56,139,253,.3); font-size:10px; }

@keyframes blink { 0%,100%{opacity:1} 50%{opacity:.2} }
.live-dot {
    display:inline-block; width:7px; height:7px; border-radius:50%;
    background:#3fb950; margin-right:5px; animation:blink 1.4s infinite;
}
hr { border-color:#161b22; margin:10px 0; }
h1,h2,h3 { color:#e6edf3 !important; }
.stMultiSelect [data-baseweb="tag"] { background:#21262d; color:#e6edf3; }
</style>
""", unsafe_allow_html=True)

# ─────────────────────────────────────────────────────────────────────────────
# CONSTANTS
# ─────────────────────────────────────────────────────────────────────────────
WINDOW      = 300
BATCH       = 12
DELAY       = 2.5
FEATURES    = ["bandwidth_usage", "latency", "request_rate", "error_rate"]
DEPARTMENTS = ["Engineering", "Finance", "HR", "Admin", "Guest", "Security", "Sales"]
PROTOCOLS   = ["TCP", "UDP", "ICMP", "HTTP", "HTTPS", "DNS"]
EVENTS      = ["normal", "high_traffic", "intrusion", "failure"]
EV_COLOR    = {"normal":"#3fb950","high_traffic":"#d2a51e","intrusion":"#f85149","failure":"#a855f7"}

# ─────────────────────────────────────────────────────────────────────────────
# DATA ENGINE
# ─────────────────────────────────────────────────────────────────────────────
def _row(ev, rng):
    if ev == "normal":
        return rng.normal(40,10), rng.normal(20,5),   rng.normal(50,15),  rng.normal(1,.5),  rng.normal(512,80)
    if ev == "high_traffic":
        return rng.normal(85,8),  rng.normal(60,12),  rng.normal(180,20), rng.normal(3,1),   rng.normal(900,100)
    if ev == "intrusion":
        return rng.normal(60,15), rng.normal(10,3),   rng.normal(220,30), rng.normal(8,2),   rng.normal(200,60)
    return     rng.normal(15,10), rng.normal(200,40), rng.normal(10,5),   rng.normal(20,5),  rng.normal(64,20)

def _risk(bw, lat, req, err):
    return np.clip(
        0.30*np.clip(np.array(bw)/100,0,1) + 0.25*np.clip(np.array(lat)/300,0,1) +
        0.20*np.clip(np.array(req)/250,0,1) + 0.25*np.clip(np.array(err)/25,0,1), 0, 1) * 100

def make_chunk(n, seed=None):
    rng  = np.random.default_rng(seed if seed else int(time.time()*1000) % 2**31)
    evs  = rng.choice(EVENTS, n, p=[0.54, 0.24, 0.14, 0.08])
    rows = [_row(e, rng) for e in evs]
    bw, lat, req, err, pkt = map(np.array, zip(*rows))
    risk = _risk(bw, lat, req, err) + rng.normal(0, 2.5, n)
    now  = datetime.now()
    return pd.DataFrame({
        "timestamp":       pd.to_datetime([now - timedelta(seconds=i) for i in reversed(range(n))]),
        "department":      rng.choice(DEPARTMENTS, n),
        "protocol":        rng.choice(PROTOCOLS, n),
        "server":         [f"SRV-{i:03d}" for i in rng.integers(1, 21, n)],
        "bandwidth_usage": np.clip(bw,  0, 100),
        "latency":         np.clip(lat, 0, 400),
        "request_rate":    np.clip(req, 0, 300),
        "error_rate":      np.clip(err, 0, 40),
        "packet_size":     np.clip(pkt, 0, 1500),
        "event_type":      evs,
        "risk_score":      np.clip(risk, 0, 100),
    })

# ─────────────────────────────────────────────────────────────────────────────
# ML INFERENCE
# ─────────────────────────────────────────────────────────────────────────────
def _rule(r):
    if r["error_rate"] > 10 and r["latency"] > 150: return "failure"
    if r["request_rate"] > 170 and r["error_rate"] > 5: return "intrusion"
    if r["bandwidth_usage"] > 70 or r["request_rate"] > 140: return "high_traffic"
    return "normal"

def infer(df):
    df = df.copy()
    try:
        clf = joblib.load("classifier.pkl")
        reg = joblib.load("regressor.pkl")
        le  = joblib.load("label_encoder.pkl")
        df["predicted_event"] = le.inverse_transform(clf.predict(df[FEATURES]))
        df["risk_score"]      = np.clip(reg.predict(df[FEATURES]), 0, 100)
    except Exception:
        if "predicted_event" not in df.columns:
            df["predicted_event"] = df.apply(_rule, axis=1)
        if "risk_score" not in df.columns:
            df["risk_score"] = np.clip(_risk(df.bandwidth_usage, df.latency, df.request_rate, df.error_rate), 0, 100)
    return df

# ─────────────────────────────────────────────────────────────────────────────
# BOOTSTRAP SESSION STATE
# ─────────────────────────────────────────────────────────────────────────────
if "window" not in st.session_state:
    try:
        base = pd.read_csv("network_data.csv", parse_dates=["timestamp"])
        base = infer(base)
    except FileNotFoundError:
        chunks = [infer(make_chunk(BATCH, seed=i)) for i in range(WINDOW // BATCH + 1)]
        base   = pd.concat(chunks, ignore_index=True)

    st.session_state.window     = base.tail(WINDOW).copy()
    st.session_state.tick       = 0
    st.session_state.start_time = datetime.now()
    st.session_state.alert_log  = []

# ─────────────────────────────────────────────────────────────────────────────
# INGEST NEW CHUNK EVERY TICK
# ─────────────────────────────────────────────────────────────────────────────
new_chunk = infer(make_chunk(BATCH))
st.session_state.window = pd.concat(
    [st.session_state.window, new_chunk], ignore_index=True
).tail(WINDOW)
st.session_state.tick += 1

for _, r in new_chunk.iterrows():
    if r["risk_score"] > 70:
        st.session_state.alert_log.append({
            "time":  datetime.now().strftime("%H:%M:%S"),
            "event": r["predicted_event"].replace("_"," ").upper(),
            "dept":  r["department"],
            "risk":  r["risk_score"],
            "lat":   r["latency"],
            "bw":    r["bandwidth_usage"],
            "err":   r["error_rate"],
            "proto": r["protocol"],
        })
st.session_state.alert_log = st.session_state.alert_log[-50:]

# ─────────────────────────────────────────────────────────────────────────────
# SIDEBAR
# ─────────────────────────────────────────────────────────────────────────────
with st.sidebar:
    st.markdown("""
    <div style='display:flex;align-items:center;gap:10px;padding-bottom:14px;
                border-bottom:1px solid #21262d;margin-bottom:14px'>
        <div style='width:34px;height:34px;border-radius:8px;
                    background:linear-gradient(135deg,#1f6feb,#388bfd);
                    display:flex;align-items:center;justify-content:center;font-size:18px'>&#128737;</div>
        <div>
            <div style='font-size:14px;font-weight:700;color:#e6edf3'>NetGuard AI</div>
            <div style='font-size:10px;color:#484f58;font-family:JetBrains Mono'>LIVE &bull; NOC v2</div>
        </div>
    </div>
    """, unsafe_allow_html=True)

    st.markdown('<div class="sh">Filters</div>', unsafe_allow_html=True)
    dept_filter  = st.multiselect("Department",  sorted(DEPARTMENTS), default=sorted(DEPARTMENTS))
    proto_filter = st.multiselect("Protocol",    sorted(PROTOCOLS),   default=sorted(PROTOCOLS))
    event_filter = st.multiselect("Event Type",  sorted(EVENTS),      default=sorted(EVENTS))

    st.divider()
    st.markdown('<div class="sh">Alert Threshold</div>', unsafe_allow_html=True)
    risk_thr = st.slider("Risk score (%)", 10, 95, 70, step=5)

    st.divider()
    uptime = datetime.now() - st.session_state.start_time
    h, rem = divmod(int(uptime.total_seconds()), 3600)
    m, s   = divmod(rem, 60)
    st.markdown(f"""
    <div style='font-size:10px;color:#484f58;font-family:JetBrains Mono;line-height:2'>
        STREAMING LIVE<br>
        UPTIME &nbsp;{h:02d}:{m:02d}:{s:02d}<br>
        TICK &nbsp;&nbsp;#{st.session_state.tick:,}<br>
        WINDOW {len(st.session_state.window):,} records<br>
        ALERTS {len(st.session_state.alert_log)} logged
    </div>
    """, unsafe_allow_html=True)

# ─────────────────────────────────────────────────────────────────────────────
# APPLY FILTERS
# ─────────────────────────────────────────────────────────────────────────────
wdf = st.session_state.window
fdf = wdf[
    wdf["department"].isin(dept_filter) &
    wdf["protocol"].isin(proto_filter) &
    wdf["predicted_event"].isin(event_filter)
].copy()

if fdf.empty:
    st.warning("No records match current filters.")
    time.sleep(DELAY)
    st.rerun()

# ─────────────────────────────────────────────────────────────────────────────
# KPIs
# ─────────────────────────────────────────────────────────────────────────────
avg_risk      = fdf["risk_score"].mean()
throughput    = fdf["request_rate"].mean()
packet_ok     = max(0.0, 100 - fdf["error_rate"].mean())
active_alerts = int((fdf["risk_score"] > risk_thr).sum())
avg_lat       = fdf["latency"].mean()
net_load      = fdf["bandwidth_usage"].mean()
intrusions    = int((fdf["predicted_event"] == "intrusion").sum())
failures      = int((fdf["predicted_event"] == "failure").sum())

mid   = max(1, len(fdf)//2)
d_thr = fdf.iloc[mid:]["request_rate"].mean()    - fdf.iloc[:mid]["request_rate"].mean()
d_lat = fdf.iloc[mid:]["latency"].mean()         - fdf.iloc[:mid]["latency"].mean()
d_bw  = fdf.iloc[mid:]["bandwidth_usage"].mean() - fdf.iloc[:mid]["bandwidth_usage"].mean()
d_ok  = (fdf.iloc[mid:]["error_rate"].mean()     - fdf.iloc[:mid]["error_rate"].mean()) * -1

if avg_risk > 70:   status_lbl, status_cls = "CRITICAL", "pill-crit"
elif avg_risk > 40: status_lbl, status_cls = "MODERATE", "pill-warn"
else:               status_lbl, status_cls = "STABLE",   "pill-ok"

# ─────────────────────────────────────────────────────────────────────────────
# HEADER
# ─────────────────────────────────────────────────────────────────────────────
st.markdown(f"""
<div style="background:linear-gradient(135deg,#0d1117,#131a24);border:1px solid #21262d;
            border-radius:14px;padding:16px 22px;margin-bottom:8px">
  <div style="display:flex;align-items:center;justify-content:space-between;flex-wrap:wrap;gap:10px">
    <div>
      <div style="font-size:18px;font-weight:700;color:#e6edf3">
        &#128737;&nbsp; NetGuard AI &mdash; Network Operations Center
      </div>
      <div style="font-size:11px;color:#8b949e;font-family:JetBrains Mono;margin-top:3px">
        Tick #{st.session_state.tick} &nbsp;&bull;&nbsp; {len(fdf):,} records in window &nbsp;&bull;&nbsp;
        {datetime.now().strftime('%d %b %Y  %H:%M:%S')}
      </div>
    </div>
    <div style="display:flex;align-items:center;gap:12px">
      <span class="pill pill-live">&#9679; LIVE</span>
      <span class="pill {status_cls}">{status_lbl}</span>
      <div style="text-align:right">
        <div style="font-size:24px;font-weight:700;color:#e6edf3;font-family:JetBrains Mono">{avg_risk:.1f}%</div>
        <div style="font-size:10px;color:#8b949e;font-family:JetBrains Mono">AVG RISK</div>
      </div>
    </div>
  </div>
</div>
""", unsafe_allow_html=True)

# ─────────────────────────────────────────────────────────────────────────────
# KPI CARDS
# ─────────────────────────────────────────────────────────────────────────────
c1,c2,c3,c4,c5 = st.columns(5)
c1.metric("Throughput",      f"{throughput:.1f} r/s",   delta=f"{d_thr:+.1f}")
c2.metric("Packet Success",  f"{packet_ok:.1f}%",       delta=f"{d_ok:+.1f}%")
c3.metric("Active Alerts",   f"{active_alerts}",
          delta=f">{risk_thr}% threshold",              delta_color="inverse")
c4.metric("Avg Latency",     f"{avg_lat:.1f} ms",       delta=f"{d_lat:+.1f}", delta_color="inverse")
c5.metric("Network Load",    f"{net_load:.1f} Mbps",    delta=f"{d_bw:+.1f}", delta_color="inverse")

st.markdown("<br>", unsafe_allow_html=True)

# ─────────────────────────────────────────────────────────────────────────────
# TABS
# ─────────────────────────────────────────────────────────────────────────────
tab1, tab2, tab3, tab4 = st.tabs([
    "  Traffic & Risk  ",
    "  Anomaly Explorer  ",
    "  Departments & Protocols  ",
    "  Alerts & Insights  ",
])

# ── TAB 1: TRAFFIC & RISK ────────────────────────────────────────────────────
with tab1:
    ts = (
        fdf.set_index("timestamp")
        .resample("2min")[["bandwidth_usage","risk_score","latency","error_rate","request_rate"]]
        .mean().dropna().reset_index()
    )
    if ts.empty:
        ts = fdf.tail(50)[["timestamp","bandwidth_usage","risk_score","latency","error_rate","request_rate"]].copy()

    a1, a2 = st.columns(2)
    with a1:
        st.markdown('<div class="sh">Bandwidth Usage &mdash; area chart (Mbps)</div>', unsafe_allow_html=True)
        st.area_chart(ts.set_index("timestamp")[["bandwidth_usage"]], color=["#388bfd"], height=200)
    with a2:
        st.markdown('<div class="sh">Risk Score &mdash; area chart (%)</div>', unsafe_allow_html=True)
        st.area_chart(ts.set_index("timestamp")[["risk_score"]], color=["#f85149"], height=200)

    b1, b2 = st.columns(2)
    with b1:
        st.markdown('<div class="sh">Latency &mdash; time series (ms)</div>', unsafe_allow_html=True)
        st.line_chart(ts.set_index("timestamp")[["latency"]], color=["#d2a51e"], height=175)
    with b2:
        st.markdown('<div class="sh">Error Rate &mdash; time series (%)</div>', unsafe_allow_html=True)
        st.line_chart(ts.set_index("timestamp")[["error_rate"]], color=["#a855f7"], height=175)

    st.markdown('<div class="sh">Request Rate &mdash; time series (req/s)</div>', unsafe_allow_html=True)
    st.line_chart(ts.set_index("timestamp")[["request_rate"]], color=["#3fb950"], height=155)

# ── TAB 2: ANOMALY EXPLORER ──────────────────────────────────────────────────
with tab2:
    st.markdown('<div class="sh">Bandwidth vs Latency &mdash; scatter by event type</div>',
                unsafe_allow_html=True)

    sc = fdf[["bandwidth_usage","latency","predicted_event"]].copy()
    if len(sc) > 600:
        sc = sc.sample(600, random_state=42)
    for ev in EVENTS:
        sc[ev] = sc.apply(lambda r, e=ev: r["latency"] if r["predicted_event"]==e else float("nan"), axis=1)

    st.scatter_chart(sc.set_index("bandwidth_usage")[EVENTS],
                     color=[EV_COLOR[e] for e in EVENTS], height=320)

    legend = "".join(
        f'<span style="display:inline-flex;align-items:center;gap:5px;margin-right:18px;'
        f'font-size:12px;color:#c9d1d9">'
        f'<span style="width:9px;height:9px;border-radius:50%;background:{EV_COLOR[e]};'
        f'display:inline-block"></span>{e.replace("_"," ").title()}</span>'
        for e in EVENTS)
    st.markdown(f'<div style="margin-top:4px">{legend}</div>', unsafe_allow_html=True)

    st.divider()

    h1, h2 = st.columns([2,1])
    with h1:
        st.markdown('<div class="sh">Risk Score Distribution &mdash; histogram</div>', unsafe_allow_html=True)
        vals, edges = np.histogram(fdf["risk_score"].dropna(), bins=20, range=(0,100))
        labels = [f"{int(edges[i])}-{int(edges[i+1])}" for i in range(len(vals))]
        st.bar_chart(pd.DataFrame({"range": labels, "count": vals}).set_index("range"),
                     color="#f85149", height=240)

    with h2:
        st.markdown('<div class="sh">Event Breakdown</div>', unsafe_allow_html=True)
        evc   = fdf["predicted_event"].value_counts()
        total = evc.sum()
        for ev, cnt in evc.items():
            pct = cnt/total*100
            col = EV_COLOR.get(ev,"#8b949e")
            st.markdown(f"""
            <div style="margin-bottom:11px">
              <div style="display:flex;justify-content:space-between;font-size:11px;
                          font-family:JetBrains Mono;margin-bottom:3px">
                <span style="color:#c9d1d9">{ev.replace('_',' ').title()}</span>
                <span style="color:{col}">{cnt} ({pct:.0f}%)</span>
              </div>
              <div style="height:5px;background:#161b22;border-radius:3px">
                <div style="width:{int(pct*1.6)}%;height:100%;background:{col};border-radius:3px"></div>
              </div>
            </div>""", unsafe_allow_html=True)

        st.markdown(f"""
        <div style="margin-top:14px;padding:11px;background:#0d1117;border-radius:8px;
                    border:1px solid #21262d;font-family:JetBrains Mono;font-size:11px;line-height:1.9">
            <div style="color:#8b949e;margin-bottom:3px">RISK STATS</div>
            <div style="color:#e6edf3">P50 &nbsp;{fdf['risk_score'].median():.1f}%</div>
            <div style="color:#e6edf3">P90 &nbsp;{fdf['risk_score'].quantile(.9):.1f}%</div>
            <div style="color:#f85149">MAX &nbsp;{fdf['risk_score'].max():.1f}%</div>
        </div>""", unsafe_allow_html=True)

# ── TAB 3: DEPARTMENTS & PROTOCOLS ───────────────────────────────────────────
with tab3:
    d1, d2 = st.columns(2)
    with d1:
        st.markdown('<div class="sh">Avg Bandwidth by Department (Mbps)</div>', unsafe_allow_html=True)
        st.bar_chart(fdf.groupby("department")["bandwidth_usage"].mean().sort_values(ascending=False),
                     color="#388bfd", height=240)
    with d2:
        st.markdown('<div class="sh">Avg Risk Score by Department (%)</div>', unsafe_allow_html=True)
        st.bar_chart(fdf.groupby("department")["risk_score"].mean().sort_values(ascending=False),
                     color="#f85149", height=240)

    st.markdown('<div class="sh">Department Summary</div>', unsafe_allow_html=True)
    dsumm = fdf.groupby("department").agg(
        Events      = ("bandwidth_usage","count"),
        Avg_BW      = ("bandwidth_usage", lambda x: round(x.mean(),1)),
        Avg_Latency = ("latency",         lambda x: round(x.mean(),1)),
        Avg_Error   = ("error_rate",      lambda x: round(x.mean(),2)),
        Avg_Risk    = ("risk_score",      lambda x: round(x.mean(),1)),
        Alerts      = ("risk_score",      lambda x: int((x>risk_thr).sum())),
        Intrusions  = ("predicted_event", lambda x: int((x=="intrusion").sum())),
    ).reset_index().sort_values("Avg_Risk", ascending=False)

    st.dataframe(dsumm, use_container_width=True, hide_index=True,
        column_config={
            "Avg_Risk":   st.column_config.ProgressColumn("Avg Risk %", min_value=0, max_value=100, format="%.1f"),
            "Alerts":     st.column_config.NumberColumn("Alerts", format="%d"),
            "Intrusions": st.column_config.NumberColumn("Intrusions", format="%d"),
        })

    st.divider()
    p1, p2 = st.columns(2)
    with p1:
        st.markdown('<div class="sh">Protocol Distribution</div>', unsafe_allow_html=True)
        st.bar_chart(fdf["protocol"].value_counts(), color="#00c9a7", height=200)
    with p2:
        st.markdown('<div class="sh">Protocol x Event Heatmap (counts)</div>', unsafe_allow_html=True)
        pivot = fdf.pivot_table(index="protocol", columns="predicted_event",
                                values="risk_score", aggfunc="count", fill_value=0)
        st.dataframe(pivot, use_container_width=True)

# ── TAB 4: ALERTS & INSIGHTS ─────────────────────────────────────────────────
with tab4:
    st.markdown('<div class="sh">Intelligent Insights</div>', unsafe_allow_html=True)

    top_dept = fdf.groupby("department")["bandwidth_usage"].mean().idxmax()
    top_val  = fdf.groupby("department")["bandwidth_usage"].mean().max()

    if avg_risk > 70:
        st.error(f"CRITICAL — Avg risk {avg_risk:.1f}%. Immediate action required.")
    elif avg_risk > 40:
        st.warning(f"MODERATE — Avg risk {avg_risk:.1f}%. Monitor closely.")
    else:
        st.success(f"STABLE — Avg risk {avg_risk:.1f}%. Network operating normally.")

    st.info(f"{top_dept} leads bandwidth consumption at {top_val:.1f} Mbps.")

    if fdf["bandwidth_usage"].max() > 90:
        st.warning(f"Traffic spike — {int((fdf['bandwidth_usage']>90).sum())} events exceed 90 Mbps.")
    if fdf["error_rate"].mean() > 5:
        st.warning(f"High error rate — {fdf['error_rate'].mean():.1f}% (threshold 5%).")
    if fdf["request_rate"].max() > 180:
        st.error(f"Abnormal requests — {int((fdf['request_rate']>180).sum())} events exceed 180 req/s.")
    if avg_lat > 80:
        st.warning(f"High latency — mean {avg_lat:.0f} ms. Congestion suspected.")
    if intrusions > 0:
        st.error(f"{intrusions} intrusion(s) detected ({intrusions/len(fdf)*100:.1f}% of window).")
    if failures > 0:
        st.error(f"{failures} failure(s) recorded. Escalate immediately.")

    st.divider()
    st.markdown('<div class="sh">Live Alert Feed &mdash; last 20 events above threshold</div>',
                unsafe_allow_html=True)

    log = list(reversed(st.session_state.alert_log))[:20]
    if not log:
        st.success(f"No events above {risk_thr}% risk threshold yet.")
    else:
        for a in log:
            msg = (f"**[{a['time']}]** `{a['event']}` | Dept: **{a['dept']}** | "
                   f"Proto: `{a['proto']}` | Risk: **{a['risk']:.0f}%** | "
                   f"BW: {a['bw']:.1f} Mbps | Lat: {a['lat']:.0f} ms | Err: {a['err']:.1f}%")
            (st.error if a["risk"] >= 85 else st.warning)(msg)

    st.divider()
    st.markdown('<div class="sh">Top 15 Highest-Risk Events &mdash; current window</div>',
                unsafe_allow_html=True)
    top = (fdf.sort_values("risk_score", ascending=False).head(15)
           [["timestamp","department","protocol","predicted_event",
             "bandwidth_usage","latency","request_rate","error_rate","risk_score"]]
           .reset_index(drop=True))
    top.columns = ["Time","Dept","Proto","Event","BW (Mbps)","Lat (ms)","Req/s","Err %","Risk %"]
    st.dataframe(top, use_container_width=True, hide_index=True,
        column_config={
            "Risk %": st.column_config.ProgressColumn("Risk %", min_value=0, max_value=100, format="%.1f"),
            "Time":   st.column_config.DatetimeColumn("Time", format="HH:mm:ss"),
        })

# ─────────────────────────────────────────────────────────────────────────────
# AUTO-REFRESH
# ─────────────────────────────────────────────────────────────────────────────
time.sleep(DELAY)
st.rerun()