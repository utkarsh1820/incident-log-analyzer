import streamlit as st
import os
import json
from pathlib import Path
from analyzer import analyze_logs, read_uploaded_file

if "GEMINI_API_KEY" in st.secrets:
    os.environ["GEMINI_API_KEY"] = st.secrets["GEMINI_API_KEY"]

if "GEMINI_MODEL" in st.secrets:
    os.environ["GEMINI_MODEL"] = st.secrets["GEMINI_MODEL"]

st.set_page_config(page_title="Incident Log Analyzer", page_icon="🛠️", layout="wide")
st.title("🛠️ Incident Log Analyzer")
st.caption("Compress noisy application logs into an incident timeline, likely causes, and actionable debugging steps.")

with st.sidebar:
    st.header("Incident settings")
    service = st.text_input("Service name", "payments-api")
    window = st.selectbox("Analysis window", ["Last 1 hour", "Last 6 hours", "Last 24 hours"], index=0)
    st.markdown("---")
    st.caption("Gemini AI analysis is enabled when GEMINI_API_KEY is configured. Local rules-based analysis works without it.")
    
sample_dir = Path(__file__).parent / "samples"
sample_names = {
    "Database connection pool exhaustion": "database_pool.log",
    "Slow query after deployment": "slow_query.log",
    "Network interruption": "network_error.log",
    "Python application traceback": "python_traceback.log",
    "Nginx upstream failure": "nginx_upstream.log",
}
choice = st.selectbox("Load a planted sample incident", ["Paste/upload my own logs"] + list(sample_names))
default_logs = ""
if choice != "Paste/upload my own logs":
    default_logs = (sample_dir / sample_names[choice]).read_text(encoding="utf-8")

uploaded = st.file_uploader("Upload a .log or .txt file", type=["log", "txt"])
raw = st.text_area("Or paste raw logs", value=default_logs, height=230, placeholder="2026-12-12 10:14:03 ERROR ...")
if uploaded:
    raw = read_uploaded_file(uploaded)

if st.button("Analyze incident", type="primary", use_container_width=True):
    if not raw.strip():
        st.warning("Paste logs or upload a file first.")
    else:
        with st.spinner("Compressing and analyzing logs..."):
            result = analyze_logs(raw, service=service, window=window)
        st.session_state["incident_result"] = result

result = st.session_state.get("incident_result")
if result:
    st.divider()
    st.subheader("Incident summary")
    m1, m2, m3, m4 = st.columns(4)
    m1.metric("Raw log lines", result["stats"]["raw_lines"])
    m2.metric("Unique patterns", result["stats"]["unique_patterns"])
    m3.metric("Repeated lines removed", result["stats"]["duplicates_removed"])
    m4.metric("Estimated compression", f'{result["stats"]["compression_percent"]}%')
    st.caption(f'Analysis mode: {result["analysis_mode"]} · Service: {service} · Window: {window}')

    left, right = st.columns([1, 1.15])
    with left:
        st.subheader("Incident timeline")
        if not result["timeline"]:
            st.info("No timestamped events were detected. Check that log lines contain a recognizable timestamp.")
        for event in result["timeline"]:
            color = {"CRITICAL":"🔴", "ERROR":"🟠", "WARN":"🟡", "INFO":"🔵", "DEBUG":"⚪"}.get(event["severity"], "⚪")
            with st.expander(f'{color} {event["timestamp"]} · {event["severity"]} · {event["message"][:75]}', expanded=False):
                st.write(event["message"])
                st.caption(f'{event["count"]} matching occurrence(s)')
    with right:
        st.subheader("Likely root causes")
        for i, cause in enumerate(result["hypotheses"], 1):
            with st.container(border=True):
                st.markdown(f"**{i}. {cause['cause']}**")
                st.progress(max(0, min(100, int(cause["confidence"] * 100))), text=f'Confidence: {cause["confidence"]:.0%}')
                st.write(cause["evidence"])
        st.subheader("Suggested next debugging steps")
        for step in result["next_steps"]:
            st.markdown(f"- {step}")

    with st.expander("Top unique error patterns and counts"):
        for p in result["top_patterns"]:
            st.write(f'**{p["count"]}×** `{p["pattern"]}`')
            st.caption(f'First: {p["first_seen"] or "unknown"} · Last: {p["last_seen"] or "unknown"}')

    with st.expander("Condensed input sent to the analysis engine"):
        st.code(result["condensed_summary"], language="text")
    st.download_button("Download analysis as JSON", json.dumps(result, indent=2), "incident-analysis.json", "application/json")
