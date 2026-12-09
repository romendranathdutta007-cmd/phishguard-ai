from datetime import datetime
from email import policy
from email.parser import BytesParser
import re
import streamlit as st
from collections import Counter
try:
  from google import genai

  GENAI_AVAILABLE = True
except ImportError:
  GENAI_AVAILABLE = False

# ----------------------------------
# PAGE CONFIG
# ----------------------------------
st.set_page_config(
    page_title="CyberShield AI",
    page_icon="🛡️",
    layout="wide"
)

# ----------------------------------
# SAMPLE EMAILS
# ----------------------------------
SAFE_EMAIL = """Hello John,

Your interview for the Cybersecurity Analyst role is scheduled for Monday at 10:00 AM.
Please bring a valid ID when visiting the riverbank office complex.

Kind regards,
HR Team
"""

PHISHING_EMAIL = """URGENT SECURITY ALERT!

Your bank account has been suspended due to unusual login activity.
Verify your password immediately to restore access.

Click here:
http://192.168.1

Security Department
"""

if "email_text" not in st.session_state:
  st.session_state.email_text = ""

# ----------------------------------
# SIDEBAR
# ----------------------------------

st.sidebar.title("⚙️ AI & Project Settings")

default_api_key = ""

try:
    if "GEMINI_API_KEY" in st.secrets:
        default_api_key = st.secrets["GEMINI_API_KEY"]
except Exception:
    default_api_key = ""

api_key = st.sidebar.text_input(
    "🔑 Gemini API Key (Optional)",
    value=default_api_key,
    type="password",
    help="Pre-configured via Streamlit Secrets if deployed, or paste your own Google Gemini API key."
)

if default_api_key and api_key == default_api_key:
    st.sidebar.success("✅ Live Gemini AI active via Secrets")

st.sidebar.divider()

st.sidebar.title("📊 Project Information")

st.sidebar.info("""
**Project Name:** CyberShield AI

**Domain:** Cybersecurity & Smart Meter Security

**Tech Stack:**
Python + Streamlit + Email Parser + Gemini AI

**Modules:**

📧 Phishing Email Detection

🔐 Brute Force Attack Detection

⚡ RDSS Smart Meter Tamper Detection

📊 RDSS Consumption Anomaly Detection

⚡ RDSS Feeder Loss Analysis

🔌 RDSS Distribution Transformer Monitoring

📄 AI Incident Report Generator

**Features:**

✅ Email Spoofing Detection

✅ SPF / DKIM Validation

✅ URL & IP Risk Analysis

✅ Login Log Analysis

✅ Smart Meter Event Analysis

✅ Energy Theft Indicators

✅ AI-Powered Security Assessment

✅ Downloadable Incident Reports
""")

# ----------------------------------
# HEADER
# ----------------------------------

st.title("🛡️ CyberShield AI")
st.subheader("AI-Powered Cybersecurity Defense Suite")
# ----------------------------------
# INPUT OPTIONS (FILE UPLOAD OR TEXT)
# ----------------------------------
uploaded_file = st.file_uploader(
    "📂 Upload a raw `.eml` email file (Optional — enables Header & Spoofing"
    " checks)",
    type=["eml"],
)

header_findings = []
header_score = 0
email_headers = {}

if uploaded_file is not None:
  msg = BytesParser(policy=policy.default).parsebytes(uploaded_file.read())
  email_headers["From"] = str(msg.get("From", "Unknown"))
  email_headers["Reply-To"] = str(msg.get("Reply-To", "None"))
  email_headers["Subject"] = str(msg.get("Subject", "No Subject"))
  email_headers["Authentication-Results"] = str(
      msg.get("Authentication-Results", "Not Present")
  )

  # Extract plain text body
  body_part = msg.get_body(preferencelist=("plain", "html"))
  if body_part:
    st.session_state.email_text = body_part.get_content()

  # Check From vs Reply-To mismatch
  if email_headers["Reply-To"] != "None":
    from_domain = re.findall(r"@([\w.-]+)", email_headers["From"])
    reply_domain = re.findall(r"@([\w.-]+)", email_headers["Reply-To"])
    if from_domain and reply_domain and from_domain[0] != reply_domain[0]:
      header_findings.append(
          f"Sender Spoofing Risk: `From` domain (`{from_domain[0]}`) does not"
          f" match `Reply-To` domain (`{reply_domain[0]}`)"
      )
      header_score += 4

  # Check SPF / DKIM failures
  auth_lower = email_headers["Authentication-Results"].lower()
  if "spf=fail" in auth_lower or "spf=softfail" in auth_lower:
    header_findings.append("SPF Authentication Failed (Unauthorized mail server)")
    header_score += 3
  if "dkim=fail" in auth_lower:
    header_findings.append("DKIM Signature Verification Failed")
    header_score += 3

col1, col2, col3 = st.columns(3)
with col1:
  if st.button("✅ Load Safe Email", use_container_width=True):
    st.session_state.email_text = SAFE_EMAIL
    st.rerun()
with col2:
  if st.button("🚨 Load Phishing Email", use_container_width=True):
    st.session_state.email_text = PHISHING_EMAIL
    st.rerun()
with col3:
  if st.button("🗑 Clear", use_container_width=True):
    st.session_state.email_text = ""
    st.rerun()

email_text = st.text_area(
    "📧 Email Body Content",
    key="email_text",
    height=220,
    placeholder="Paste suspicious email content here or upload an .eml file above...",
)


# ----------------------------------
# URL INSPECTION ENGINE
# ----------------------------------
def analyze_urls(urls):
  url_findings = []
  url_score = 0
  shorteners = ("bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd")
  risky_tlds = (".xyz", ".top", ".tk", ".ml", ".ga", ".cf", ".gq", ".click")

  for url in urls:
    url_lower = url.lower()
    if url_lower.startswith("http://"):
      url_findings.append(f"Unencrypted HTTP link (`{url}`)")
      url_score += 2
    if re.search(r"https?://\d{1,3}(?:\.\d{1,3}){3}", url_lower):
      url_findings.append(f"Raw IP address in URL (`{url}`)")
      url_score += 4
    if any(short in url_lower for short in shorteners):
      url_findings.append(f"URL shortener hiding destination (`{url}`)")
      url_score += 3
    if any(tld in url_lower for tld in risky_tlds):
      url_findings.append(f"High-risk top-level domain (`{url}`)")
      url_score += 2
    if "@" in url_lower:
      url_findings.append(f"Obfuscated `@` redirect in URL (`{url}`)")
      url_score += 3

  return url_findings, url_score


# ----------------------------------
# PHISHING DETECTION ENGINE
# ----------------------------------
def detect_phishing(email, extra_findings, extra_score):
  score = extra_score
  findings = list(extra_findings)

  indicators = {
      "urgent": ("Urgency Tactic", 2),
      "verify": ("Credential Verification Request", 2),
      "password": ("Sensitive Information Request", 3),
      "login": ("Credential Harvesting Attempt", 2),
      "click here": ("Suspicious Link Prompt", 2),
      "immediately": ("Pressure Technique", 1),
      "bank": ("Financial Targeting", 2),
      "account suspended": ("Fear Manipulation", 3),
      "security alert": ("False Security Warning", 2),
      "confirm your account": ("Account Verification Scam", 2),
      "update your account": ("Fake Update Request", 2),
      "limited time": ("Artificial Urgency", 1),
  }

  email_lower = email.lower()
  for phrase, (description, points) in indicators.items():
    if re.search(rf"\b{re.escape(phrase)}\b", email_lower):
      findings.append(f'{description} (matched: `"{phrase}"`)')
      score += points

  urls = re.findall(r"https?://[^\s]+|www\.[^\s]+", email)
  if urls:
    findings.append(f"External Link(s) Present ({len(urls)} found)")
    score += 1
    url_findings, url_score = analyze_urls(urls)
    findings.extend(url_findings)
    score += url_score

  if score <= 2:
    risk = "SAFE ✅"
    confidence = 96 if score == 0 else (85 if score == 1 else 72)
  elif score <= 6:
    risk = "SUSPICIOUS ⚠️"
    confidence = 65 + (score * 4)
  else:
    risk = "HIGH RISK 🚨"
    confidence = min(82 + (score * 2), 99)

  return risk, score, findings, urls, confidence


# ----------------------------------
# AI EXPLANATION ENGINE
# ----------------------------------
def generate_ai_explanation(email, risk, findings, user_api_key):
  if user_api_key and GENAI_AVAILABLE:
    try:
      client = genai.Client(api_key=user_api_key)
      prompt = (
          "You are a cybersecurity analyst. Summarize why this email was"
          f" classified as {risk}, explain the red flags, and give 3"
          f" actionable next steps.\nFindings: {findings}\nEmail:\n{email}"
      )
      response = client.models.generate_content(
          model="gemini-3.5-flash-lite", contents=prompt
      )
      return f"### 🤖 Live Gemini AI Security Assessment\n\n{response.text}"
    except Exception as e:
      st.warning(f"Live AI API call failed ({e}). Using heuristic report.")

  if not findings:
    return (
        "### 🤖 AI Security Assessment\n\n**Risk Level:** LOW — No phishing"
        " tactics, header anomalies, or malicious links detected."
    )

  bullets = "\n".join([f"- {item}" for item in findings])
  return f"""### 🤖 AI Security Assessment
**Risk Classification:** {risk}

**Flagged Attack Indicators:**
{bullets}

**Recommended Actions:**
1. Do not click links or download attachments.
2. Verify the sender through an official website or phone number.
3. Report the email to your security team and enable MFA.
"""


# ----------------------------------
# ANALYZE & REPORT
# ----------------------------------
if st.button("🔎 Analyze Email", type="primary"):
  if email_text.strip() == "":
    st.warning("Please enter email content or upload an `.eml` file.")
  else:
    risk, score, findings, urls, confidence = detect_phishing(
        email_text, header_findings, header_score
    )

    st.divider()
    c1, c2, c3 = st.columns(3)
    c1.metric("Threat Score", score)
    c2.metric("Indicators Flagged", len(findings))
    c3.metric("Engine Confidence", f"{confidence}%")

    st.divider()
    if "SAFE" in risk:
      st.success(f"**Classification:** {risk}")
    elif "SUSPICIOUS" in risk:
      st.warning(f"**Classification:** {risk}")
    else:
      st.error(f"**Classification:** {risk}")

    if email_headers:
      with st.expander("📨 Parsed Email Headers (.eml)", expanded=True):
        st.json(email_headers)

    col_left, col_right = st.columns([1.2, 1])
    with col_left:
      st.subheader("🚨 Detected Indicators")
      if findings:
        for item in findings:
          st.markdown(f"• {item}")
      else:
        st.success("No phishing indicators detected.")

    with col_right:
      st.subheader("🔗 Extracted URLs")
      if urls:
        for url in urls:
          st.code(url, language="text")
      else:
        st.info("No URLs found.")

    st.divider()
    ai_summary = generate_ai_explanation(email_text, risk, findings, api_key)
    st.markdown(ai_summary)

    # Downloadable Report
# ======================================================
# ======================================================
# BRUTE FORCE ATTACK DETECTION & LOG ANALYSIS
# ======================================================

st.divider()

st.header("🔐 Brute Force Attack Detection & Log Analysis")

SAMPLE_LOGS = """
192.168.1.10 Failed
192.168.1.10 Failed
192.168.1.10 Failed
192.168.1.10 Failed

10.0.0.8 Failed
10.0.0.8 Failed

172.16.1.15 Success
"""

# Session state
if "logs_text" not in st.session_state:
    st.session_state.logs_text = ""

# Buttons
col1, col2 = st.columns(2)

with col1:
    if st.button("📄 Load Sample Logs"):
        st.session_state.logs_text = SAMPLE_LOGS
        st.rerun()

with col2:
    if st.button("🗑 Clear Logs"):
        st.session_state.logs_text = ""
        st.rerun()

# Upload file option
uploaded_log = st.file_uploader(
    "📂 Upload Login Log File",
    type=["txt", "log", "csv"]
)

if uploaded_log is not None:

    try:
        logs_text = uploaded_log.read().decode("utf-8")

        st.success(
            f"✅ Uploaded: {uploaded_log.name}"
        )

        st.text_area(
            "Uploaded Log Content",
            value=logs_text,
            height=250
        )

    except Exception:
        st.error(
            "Unable to read uploaded file."
        )
        logs_text = ""

else:

    logs_text = st.text_area(
        "Or Paste Login Logs",
        key="logs_text",
        height=250,
        placeholder="""
192.168.1.10 Failed
192.168.1.10 Failed
192.168.1.10 Failed
192.168.1.10 Success
"""
    )

# ------------------------------------------------------
# Detection Engine
# ------------------------------------------------------

def detect_bruteforce(log_text):

    failed_attempts = []

    for line in log_text.splitlines():

        line = line.strip()

        if not line:
            continue

        parts = line.split()

        if len(parts) >= 2:

            ip = parts[0]
            status = parts[-1]

            if status.lower() == "failed":
                failed_attempts.append(ip)

    counts = Counter(failed_attempts)

    suspicious_ips = {}

    for ip, count in counts.items():

        if count >= 3:
            suspicious_ips[ip] = count

    return suspicious_ips


# ------------------------------------------------------
# AI Report
# ------------------------------------------------------

def bruteforce_ai_report(ip, count):

    return f"""
### 🤖 AI Attack Analysis

**Risk Level:** HIGH

**Suspicious IP:** `{ip}`

**Failed Login Attempts:** `{count}`

The repeated failed login attempts indicate a possible brute-force password attack.

### Security Recommendations

✅ Block suspicious IP addresses

✅ Enable Multi-Factor Authentication (MFA)

✅ Configure Account Lockout Policies

✅ Enforce Strong Password Requirements

✅ Review Authentication Logs

✅ Monitor Failed Login Trends
"""


# ------------------------------------------------------
# Analysis Button
# ------------------------------------------------------

if st.button("🔍 Analyze Login Logs", type="secondary"):

    if not logs_text.strip():

        st.warning(
            "Please upload a log file or paste login logs."
        )

    else:

        suspicious_ips = detect_bruteforce(logs_text)

        if suspicious_ips:

            st.error(
                "🚨 Possible Brute Force Attack Detected"
            )

            st.subheader(
                "Suspicious IP Addresses"
            )

            for ip, count in suspicious_ips.items():

                col1, col2 = st.columns(2)

                with col1:
                    st.metric(
                        "IP Address",
                        ip
                    )

                with col2:
                    st.metric(
                        "Failed Attempts",
                        count
                    )

                st.markdown(
                    bruteforce_ai_report(
                        ip,
                        count
                    )
                )

        else:

            st.success(
                "✅ No Brute Force Activity Detected"
            )

            st.info(
                "No IP address exceeded the failed-login threshold."
            )
# ======================================================
# RDSS SMART METER TAMPER DETECTION
# ======================================================

st.divider()

st.header("⚡ RDSS Smart Meter Tamper Detection")

TAMPER_SAMPLE = """
MeterID,Event

SM1001,Cover Open
SM1001,Magnetic Influence
SM1001,Reverse Current
"""

if "rdss_tamper" not in st.session_state:
    st.session_state.rdss_tamper = ""

c1, c2 = st.columns(2)

with c1:
    if st.button("⚡ Load Tamper Sample"):
        st.session_state.rdss_tamper = TAMPER_SAMPLE
        st.rerun()

with c2:
    if st.button("🗑 Clear Tamper Events"):
        st.session_state.rdss_tamper = ""
        st.rerun()

uploaded_tamper = st.file_uploader(
    "📂 Upload Meter Tamper Events",
    type=["txt", "csv", "log"],
    key="tamper_upload"
)

if uploaded_tamper:

    tamper_text = uploaded_tamper.read().decode(
        "utf-8"
    )

    st.success(
        f"✅ Uploaded: {uploaded_tamper.name}"
    )

else:

    tamper_text = st.text_area(
        "Or Paste Tamper Events",
        key="rdss_tamper",
        height=180
    )


def analyze_tamper(data):

    score = 0
    findings = []

    rules = {
        "cover open": 3,
        "magnetic influence": 5,
        "reverse current": 4,
        "terminal open": 3,
        "current imbalance": 2,
        "neutral disturbance": 3
    }

    text = data.lower()

    for event, points in rules.items():

        if event in text:

            findings.append(event.title())
            score += points

    if score >= 8:
        risk = "HIGH 🚨"
    elif score >= 4:
        risk = "MEDIUM ⚠️"
    else:
        risk = "LOW ✅"

    return risk, score, findings


if st.button(
    "🔍 Analyze Tamper Events"
):

    risk, score, findings = analyze_tamper(
        tamper_text
    )

    st.metric(
        "Tamper Score",
        score
    )

    if "HIGH" in risk:
        st.error(risk)

    elif "MEDIUM" in risk:
        st.warning(risk)

    else:
        st.success(risk)

    for item in findings:
        st.write("•", item)


# ======================================================
# RDSS CONSUMPTION ANOMALY DETECTION
# ======================================================

st.divider()

st.header("📊 RDSS Consumption Anomaly Detection")

CONSUMPTION_SAMPLE = """
Jan,320
Feb,315
Mar,322
Apr,19
"""

if "rdss_consumption" not in st.session_state:
    st.session_state.rdss_consumption = ""

c1, c2 = st.columns(2)

with c1:
    if st.button("📊 Load Consumption Sample"):
        st.session_state.rdss_consumption = (
            CONSUMPTION_SAMPLE
        )
        st.rerun()

with c2:
    if st.button("🗑 Clear Consumption"):
        st.session_state.rdss_consumption = ""
        st.rerun()

uploaded_consumption = st.file_uploader(
    "📂 Upload Consumption File",
    type=["txt", "csv"],
    key="consumption_upload"
)

if uploaded_consumption:

    consumption_text = (
        uploaded_consumption
        .read()
        .decode("utf-8")
    )

    st.success(
        f"✅ Uploaded: {uploaded_consumption.name}"
    )

else:

    consumption_text = st.text_area(
        "Or Paste Consumption Data",
        key="rdss_consumption",
        height=180
    )


def analyze_consumption(data):

    values = []

    for line in data.splitlines():

        if "," in line:

            try:

                month, units = line.split(",")

                values.append(
                    float(units)
                )

            except:
                pass

    if len(values) < 2:
        return None

    average = (
        sum(values[:-1])
        / len(values[:-1])
    )

    latest = values[-1]

    drop = (
        ((average - latest) / average)
        * 100
    )

    if drop >= 70:

        return (
            "HIGH 🚨",
            round(drop, 2)
        )

    return (
        "NORMAL ✅",
        round(drop, 2)
    )


if st.button(
    "📈 Analyze Consumption"
):

    result = analyze_consumption(
        consumption_text
    )

    if result:

        risk, drop = result

        st.metric(
            "Usage Drop %",
            f"{drop}%"
        )

        if "HIGH" in risk:

            st.error(
                "⚠ Possible Energy Theft / Bypass"
            )

        else:

            st.success(
                "Consumption Pattern Normal"
            )


# ======================================================
# AI INCIDENT REPORT GENERATOR
# ======================================================

st.divider()

st.header("📄 AI Incident Report Generator")

incident_type = st.selectbox(
    "Incident Type",
    [
        "Phishing Attack",
        "Brute Force Attack",
        "Smart Meter Tampering",
        "Consumption Anomaly"
    ]
)

severity = st.selectbox(
    "Severity",
    [
        "Low",
        "Medium",
        "High",
        "Critical"
    ]
)

uploaded_notes = st.file_uploader(
    "📂 Upload Incident Notes",
    type=["txt"],
    key="incident_notes"
)

if uploaded_notes:

    incident_details = (
        uploaded_notes
        .read()
        .decode("utf-8")
    )

else:

    incident_details = st.text_area(
        "Incident Details",
        height=180
    )


if st.button(
    "📄 Generate Incident Report"
):

    incident_id = (
        "INC-"
        + datetime.now().strftime(
            "%Y%m%d%H%M%S"
        )
    )

    report = f"""
CyberShield AI Incident Report

Incident ID:
{incident_id}

Date:
{datetime.now()}

Incident Type:
{incident_type}

Severity:
{severity}

Details:
{incident_details}

Recommended Actions

• Investigate Immediately

• Preserve Logs

• Notify Operations Team

• Verify Affected Assets

• Perform Root Cause Analysis
"""

    st.text_area(
        "Generated Report",
        value=report,
        height=300
    )

    st.download_button(
        "⬇ Download Report",
        report,
        file_name=f"{incident_id}.txt"
    )
  # ======================================================
# RDSS FEEDER LOSS ANALYSIS
# ======================================================

st.divider()

st.header("⚡ RDSS Feeder Loss Analysis")

FEEDER_SAMPLE = """
FDR-01,10000,8500
FDR-02,9000,8900
"""

if "feeder_text" not in st.session_state:
    st.session_state.feeder_text = ""

c1, c2 = st.columns(2)

with c1:
    if st.button("⚡ Load Feeder Sample"):
        st.session_state.feeder_text = FEEDER_SAMPLE
        st.rerun()

with c2:
    if st.button("🗑 Clear Feeder Data"):
        st.session_state.feeder_text = ""
        st.rerun()

uploaded_feeder = st.file_uploader(
    "📂 Upload Feeder Data",
    type=["txt", "csv"],
    key="feeder_upload"
)

if uploaded_feeder:
    feeder_text = uploaded_feeder.read().decode("utf-8")
else:
    feeder_text = st.text_area(
        "Or Paste Feeder Data",
        key="feeder_text",
        height=200
    )

if st.button("📊 Analyze Feeder Loss"):

    for line in feeder_text.splitlines():

        if "," in line:

            try:

                feeder, energy_in, billed = line.split(",")

                energy_in = float(energy_in)
                billed = float(billed)

                loss = (
                    (energy_in - billed)
                    / energy_in
                ) * 100

                st.metric(
                    feeder,
                    f"{loss:.2f}% Loss"
                )

                if loss > 10:
                    st.warning(
                        f"{feeder}: High Loss Detected"
                    )

            except:
                pass
# ======================================================
# RDSS TRANSFORMER HEALTH MONITORING
# ======================================================

st.divider()

st.header("🔌 RDSS Distribution Transformer Monitoring")

DT_SAMPLE = """
DT-01,250
DT-02,75
DT-03,130
"""

if "dt_text" not in st.session_state:
    st.session_state.dt_text = ""

c1, c2 = st.columns(2)

with c1:
    if st.button("🔌 Load DT Sample"):
        st.session_state.dt_text = DT_SAMPLE
        st.rerun()

with c2:
    if st.button("🗑 Clear DT Data"):
        st.session_state.dt_text = ""
        st.rerun()

uploaded_dt = st.file_uploader(
    "📂 Upload Transformer Data",
    type=["txt", "csv"],
    key="dt_upload"
)

if uploaded_dt:
    dt_text = uploaded_dt.read().decode("utf-8")
else:
    dt_text = st.text_area(
        "Or Paste Transformer Data",
        key="dt_text",
        height=200
    )

if st.button("🔍 Analyze Transformer Health"):

    for line in dt_text.splitlines():

        if "," in line:

            try:

                dt_id, loading = line.split(",")

                loading = float(loading)

                st.metric(
                    dt_id,
                    f"{loading}%"
                )

                if loading > 200:

                    st.error(
                        f"{dt_id}: Critical Overload"
                    )

                elif loading > 100:

                    st.warning(
                        f"{dt_id}: Overloaded"
                    )

                else:

                    st.success(
                        f"{dt_id}: Normal"
                    )

            except:
                pass
