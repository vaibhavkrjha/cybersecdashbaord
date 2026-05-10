import streamlit as st
import pandas as pd
import plotly.express as px
from streamlit_autorefresh import st_autorefresh

# =========================================================
# PAGE CONFIG
# =========================================================

st.set_page_config(
    page_title="Cyber Security Dashboard",
    layout="wide",
    initial_sidebar_state="expanded"
)

st_autorefresh(interval=60000, key="refresh")

# =========================================================
# THEME
# =========================================================

st.markdown("""
<style>
body { background-color: #081028; }
.main { background-color: #081028; color: white; }

section[data-testid="stSidebar"] {
    background-color: #111827;
}

h1, h2, h3 {
    color: #00E5FF;
    font-weight: bold;
}

div[data-testid="metric-container"] {
    background: linear-gradient(135deg,#111827,#172554);
    border: 1px solid #1E3A8A;
    padding: 15px;
    border-radius: 12px;
}
</style>
""", unsafe_allow_html=True)

# =========================================================
# TITLE
# =========================================================

st.title("🛡️ Cyber Security Dashboard")
st.markdown("### Unified Dashboard")

# =========================================================
# LOAD DATA
# =========================================================

DATA_FILE = "threat_intelligence.xlsx"

@st.cache_data(ttl=60)
def load_data():
    df = pd.read_excel(DATA_FILE)
    df.columns = df.columns.str.strip()
    df["Date"] = pd.to_datetime(df["Date"])
    return df

df = load_data()

# =========================================================
# FILTERS
# =========================================================

st.sidebar.header("🔍 Filters")

min_date = df["Date"].min().date()
max_date = df["Date"].max().date()

date_range = st.sidebar.date_input("Date Range", [min_date, max_date])

filtered_df = df.copy()

if len(date_range) == 2:
    start, end = date_range
    filtered_df = filtered_df[
        (filtered_df["Date"].dt.date >= start) &
        (filtered_df["Date"].dt.date <= end)
    ]

def filter_col(df, col):
    if col in df.columns:
        opts = sorted(df[col].dropna().unique())
        sel = st.sidebar.multiselect(col, opts, default=opts)
        df = df[df[col].isin(sel)]
    return df

for col in ["Severity","Type","Incident Status","Asset","Module","Network Type"]:
    filtered_df = filter_col(filtered_df, col)

# =========================================================
# KPI SECTION
# =========================================================

st.subheader("📊 Overview")

critical = len(filtered_df[filtered_df["Severity"].str.upper()=="CRITICAL"])
high = len(filtered_df[filtered_df["Severity"].str.upper()=="HIGH"])

c1, c2, c3, c4 = st.columns(4)

c1.metric("Total", len(filtered_df))
c2.metric("Critical", critical)
c3.metric("High", high)
c4.metric("Open", len(filtered_df[filtered_df["Incident Status"].str.upper()=="OPEN"]))

# =========================================================
# RISK ENGINE
# =========================================================

def risk(df):
    score = (
        len(df[df["Severity"].str.upper()=="CRITICAL"])*10 +
        len(df[df["Severity"].str.upper()=="HIGH"])*5 +
        len(df[df["Incident Status"].str.upper()=="OPEN"])*3
    )

    if score > 150:
        lvl = "🔴 EXTREME"
    elif score > 80:
        lvl = "🟠 HIGH"
    elif score > 40:
        lvl = "🟡 MEDIUM"
    else:
        lvl = "🟢 LOW"

    return score, lvl

score, lvl = risk(filtered_df)

st.subheader("🧠 Risk Intelligence")

st.info("Risk = Critical×10 + High×5 + Open×3")

st.success(f"Risk Score: {score} | Level: {lvl}")

# =========================================================
# ROW 1: INCIDENT TREND + ALERT TYPE
# =========================================================

st.subheader("📈 Threat Overview")

col1, col2 = st.columns(2)

with col1:
    trend = filtered_df.groupby(filtered_df["Date"].dt.date).size().reset_index(name="Count")

    fig1 = px.area(trend, x="Date", y="Count", template="plotly_dark", title="Incident Trend")
    st.plotly_chart(fig1, use_container_width=True)

with col2:
    t = filtered_df["Type"].value_counts().reset_index()
    t.columns = ["Type","Count"]

    fig2 = px.bar(t, x="Type", y="Count", template="plotly_dark", title="Alert Types")
    st.plotly_chart(fig2, use_container_width=True)

# =========================================================
# ROW 2: STATUS + HEATMAP
# =========================================================

st.subheader("📌 Incident Intelligence")

col3, col4 = st.columns(2)

with col3:
    s = filtered_df["Incident Status"].value_counts().reset_index()
    s.columns = ["Status","Count"]

    fig3 = px.pie(s, names="Status", values="Count", hole=0.5, title="Status Overview")
    st.plotly_chart(fig3, use_container_width=True)

with col4:
    heat = pd.crosstab(filtered_df["Severity"], filtered_df["Incident Status"])

    fig4 = px.imshow(heat, text_auto=True, template="plotly_dark", title="Severity vs Status")
    st.plotly_chart(fig4, use_container_width=True)

# =========================================================
# ROW 3: ASSETS + MODULE
# =========================================================

st.subheader("🎯 Infrastructure Risk View")

col5, col6 = st.columns(2)

with col5:
    a = filtered_df["Asset"].value_counts().head(10).reset_index()
    a.columns = ["Asset","Count"]

    fig5 = px.bar(a, x="Asset", y="Count", template="plotly_dark", title="Top Assets")
    st.plotly_chart(fig5, use_container_width=True)

with col6:
    m = filtered_df["Module"].value_counts().reset_index()
    m.columns = ["Module","Count"]

    fig6 = px.bar(m, x="Module", y="Count", template="plotly_dark", title="Module Threats")
    st.plotly_chart(fig6, use_container_width=True)

# =========================================================
# SUMMARY
# =========================================================

st.subheader("📄 AI Summary")

summary = f"""
Total Incidents: {len(filtered_df)}
Critical: {critical}
High: {high}
Risk Score: {score}
Risk Level: {lvl}
Top Asset: {filtered_df['Asset'].mode()[0] if 'Asset' in filtered_df else 'N/A'}
Top Attack Type: {filtered_df['Type'].mode()[0] if 'Type' in filtered_df else 'N/A'}
"""

st.text_area("Report", summary, height=200)

# =========================================================
# TABLE
# =========================================================

st.subheader("🧾 Incident Data")

st.dataframe(filtered_df, use_container_width=True)

# =========================================================
# DOWNLOAD
# =========================================================

csv = filtered_df.to_csv(index=False).encode("utf-8")

st.download_button("⬇ Download Report", csv, "cyber_dashboard.csv", "text/csv")

# =========================================================
# FOOTER
# =========================================================

st.markdown("---")
st.caption("Cyber Security Dashboard | SOC Intelligence System")
