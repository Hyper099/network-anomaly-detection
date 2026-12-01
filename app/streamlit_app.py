"""Network Anomaly Detection: upload a Wireshark capture and get per-flow alerts."""

import sys
from pathlib import Path

import plotly.express as px
import streamlit as st

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from utils.feature_engineering import CONFIDENCE_THRESHOLD, TIME_WINDOW_SECONDS  # noqa: E402
from utils.inference import (  # noqa: E402
    classify_capture,
    load_artifacts,
    read_wireshark_csv,
    summarise,
)

SAMPLE_CAPTURE = ROOT / "captures" / "attack1.csv"
COLORS = {
    "Benign": "#2e7d32", "Brute_Force": "#ef6c00", "Exploit": "#c2185b",
    "Flood": "#d32f2f", "Malware": "#6a1b9a", "Probe": "#1565c0",
}

st.set_page_config(page_title="Network Anomaly Detection", page_icon="🛡️", layout="wide")


@st.cache_resource
def artifacts():
    return load_artifacts()


arts = artifacts()
meta = arts.metadata

st.title("🛡️ Network Anomaly Detection")
st.caption(
    "Upload a Wireshark CSV export. Packets are grouped into flows "
    f"(source, destination, protocol, {TIME_WINDOW_SECONDS}s window), 18 behavioural "
    "features are extracted, and an XGBoost model labels each flow as Benign, "
    "Brute Force, Exploit, Flood, Malware or Probe."
)

with st.sidebar:
    st.header("Input")
    uploaded = st.file_uploader("Wireshark CSV export", type=["csv"])
    use_sample = st.toggle("Use the bundled sample capture", value=uploaded is None)
    threshold = st.slider(
        "Confidence threshold (%)", 50, 99, int(CONFIDENCE_THRESHOLD),
        help="Flows predicted below this confidence are reported as Benign.",
    )
    st.markdown(
        "**How to export:** Wireshark → File → Export Packet Dissections → As CSV "
        "(keep the default columns: No., Time, Source, Destination, Protocol, Length, Info)."
    )
    st.divider()
    st.subheader("Model evaluation")
    rs, gc = meta["random_split"], meta["grouped_cv"]
    st.metric("Random split: macro-F1", f"{rs['macro_f1']:.2f}", help=f"accuracy {rs['accuracy']:.3f}")
    st.metric(
        "Unseen captures: macro-F1", f"{gc['macro_f1_mean']:.2f}",
        help="Capture-level grouped cross-validation: no capture file is in both train and test.",
    )
    st.caption(
        f"Trained on {meta['n_flows']:,} flows from {meta['n_capture_files']} captures. "
        "The gap between the two scores shows the model generalises poorly to captures "
        "it has never seen; see the README."
    )

source = uploaded.getvalue() if uploaded is not None else (SAMPLE_CAPTURE if use_sample else None)
if source is None:
    st.info("Upload a capture or switch on the sample capture in the sidebar.")
    st.stop()

try:
    packets = read_wireshark_csv(source)
except ValueError as err:
    st.error(str(err))
    st.stop()

with st.spinner("Extracting flows and classifying ..."):
    results = classify_capture(packets, arts, threshold=threshold)

if results.empty:
    st.warning("No flow has 5 or more packets, so there is nothing to classify.")
    st.stop()

summary = summarise(results)
suspicious = results[results["prediction"] != "Benign"]

c1, c2, c3, c4 = st.columns(4)
c1.metric("Packets", f"{len(packets):,}")
c2.metric("Flows classified", f"{len(results):,}")
c3.metric("Suspicious flows", f"{len(suspicious):,}")
c4.metric("Top label", summary.iloc[0]["prediction"])

left, right = st.columns([3, 2])
with left:
    fig = px.bar(summary, x="prediction", y="flows", color="prediction",
                 color_discrete_map=COLORS, text="flows", title="Flows by predicted class")
    fig.update_layout(showlegend=False, xaxis_title=None, yaxis_title="flows")
    st.plotly_chart(fig, use_container_width=True)
with right:
    fig = px.histogram(results, x="confidence", color="raw_prediction", nbins=20,
                       color_discrete_map=COLORS, title="Model confidence per flow")
    fig.add_vline(x=threshold, line_dash="dash", line_color="red")
    st.plotly_chart(fig, use_container_width=True)

st.subheader("Suspicious flows" if len(suspicious) else "No suspicious flows")
cols = ["flow_id", "prediction", "confidence", "packet_count", "duration",
        "packets_per_second", "bytes_per_second", "syn_count", "rst_count", "unique_dst_ports"]
st.dataframe(
    (suspicious if len(suspicious) else results)[cols]
    .sort_values("confidence", ascending=False).round(3),
    use_container_width=True, hide_index=True,
)
st.download_button(
    "Download per-flow results (CSV)",
    results[cols + ["raw_prediction"]].to_csv(index=False).encode(),
    file_name="flow_predictions.csv",
)
