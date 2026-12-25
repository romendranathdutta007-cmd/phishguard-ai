import csv
from html import escape
from io import BytesIO
from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.pagesizes import A4
from reportlab.lib.units import mm
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, HRFlowable, Image, KeepTogether
import io
import ipaddress
import re
from pathlib import Path
from collections import Counter
from datetime import datetime
from email import policy
from email.parser import BytesParser
from urllib.parse import urlparse

import pandas as pd
import streamlit as st

try:
    from google import genai
    GEMINI_AVAILABLE = True
except ImportError:
    GEMINI_AVAILABLE = False

st.set_page_config(page_title="CyberShield AI | RDSS & DPDPA", page_icon="🛡️", layout="wide")

SAFE_EMAIL = "Hello John,\nYour interview is scheduled for Monday at 10 AM.\nRegards, HR Team"
PHISH_EMAIL = "URGENT SECURITY ALERT!\nYour bank account has been suspended. Verify your password immediately.\nClick here: http://192.0.2.10/login\nSecurity Department"
LOGIN_SAMPLE = "192.168.1.10 Failed\n192.168.1.10 Failed\n192.168.1.10 Failed\n192.168.1.10 Failed\n10.0.0.8 Failed\n10.0.0.8 Success"
TAMPER_SAMPLE = "MeterID,Event\nSM1001,Cover Open\nSM1001,Magnetic Influence\nSM1002,Reverse Current"
CONSUMPTION_SAMPLE = "Month,kWh\nJan,320\nFeb,315\nMar,322\nApr,19"
FEEDER_SAMPLE = "Feeder,Energy_In,Energy_Billed\nFDR-01,10000,8500\nFDR-02,9000,8900\nFDR-03,12000,9500"
DT_SAMPLE = "Transformer,Loading_Percent\nDT-01,125\nDT-02,75\nDT-03,210"
PRIVACY_SAMPLE = "ConsumerName,Mobile,MeterID,Consumption\nDemo Consumer,9876543210,SM1001,320\nExample User,9123456789,SM1002,210"


def input_area(prefix, label, sample, types=("txt", "csv", "log")):
    """Keep all three methods visible; uploaded data takes priority when present."""
    key = prefix + "_text"
    if key not in st.session_state:
        st.session_state[key] = ""
    a, b = st.columns(2)
    with a:
        if st.button("📄 Load Sample", key=prefix + "_sample"):
            st.session_state[key] = sample
    with b:
        if st.button("🗑 Clear Pasted Data", key=prefix + "_clear"):
            st.session_state[key] = ""
    uploaded = st.file_uploader("📂 Upload " + label, type=list(types), key=prefix + "_upload")
    pasted = st.text_area("Or paste " + label, key=key, height=155)
    if uploaded is not None:
        try:
            content = uploaded.getvalue().decode("utf-8-sig")
            if len(content) > 1_000_000:
                st.error("File is too large. Limit this demo to 1 MB of text.")
                return ""
            st.caption("Using uploaded file: " + uploaded.name + ". Remove it to analyze pasted/sample data.")
            return content
        except UnicodeDecodeError:
            st.error("File must be UTF-8 text. Export the log or CSV as UTF-8 and retry.")
            return ""
    return pasted


def csv_rows(text, columns, aliases=None):
    """Parse CSV with optional header; fail visibly rather than silently skipping records."""
    aliases = aliases or []
    lines = [line for line in text.splitlines() if line.strip()]
    if not lines:
        raise ValueError("No data provided. Upload, paste, or load a sample first.")
    try:
        rows = list(csv.reader(lines, skipinitialspace=True))
    except csv.Error as exc:
        raise ValueError("Invalid CSV formatting: " + str(exc)) from exc
    header_options = [tuple(c.lower() for c in columns)] + [tuple(c.lower() for c in option) for option in aliases]
    if tuple(c.strip().lower() for c in rows[0]) in header_options:
        rows = rows[1:]
    if not rows:
        raise ValueError("The file contains a header but no data rows.")
    for i, row in enumerate(rows, start=2):
        if len(row) != len(columns) or any(not cell.strip() for cell in row):
            raise ValueError(f"Invalid data row {i}: expected {len(columns)} nonempty comma-separated fields. Got: {row}")
    return [[cell.strip() for cell in row] for row in rows]


def number(value, field):
    try:
        n = float(value)
    except ValueError as exc:
        raise ValueError(f"{field} must be numeric, got '{value}'.") from exc
    if not (-1e15 < n < 1e15):
        raise ValueError(f"{field} is outside the supported range.")
    return n


def show_error(exc):
    st.error(str(exc))


def gemini_explanation(prompt, api_key):
    if not api_key or not GEMINI_AVAILABLE:
        return None
    try:
        client = genai.Client(api_key=api_key)
        response = client.models.generate_content(model="gemini-2.5-flash", contents=prompt)
        return response.text
    except Exception as exc:
        st.warning("Gemini unavailable; showing rule-based explanation. " + str(exc))
        return None


def risk_notice(level):
    if level == "HIGH":
        st.error("HIGH risk: investigate")
    elif level == "MEDIUM":
        st.warning("MEDIUM risk: review")
    else:
        st.success("No configured high-risk threshold exceeded. This does not establish safety.")


st.title("🛡️ CyberShield AI")
st.subheader("Cyber Defense, RDSS Smart Meter Analytics & DPDPA Privacy Audit")
st.caption("Educational decision-support prototype. Rule-based alerts are not proof of an attack, energy theft, or legal compliance.")

api_key = ""
try:
    api_key = st.secrets.get("GEMINI_API_KEY", "")
except Exception:
    pass
st.sidebar.title("⚙️ Settings")
api_key = st.sidebar.text_input("Gemini API key (optional)", value=api_key, type="password")
st.sidebar.caption("AI explanations are optional. Do not send real consumer data, passwords, or sensitive logs to an external AI model.")
st.sidebar.markdown("**Modules**\n\n📧 Phishing\n\n🔐 Brute Force\n\n⚡ Meter Tamper\n\n📈 Consumption\n\n🔌 Feeder Loss\n\n🏭 Transformer\n\n📄 Incident Report\n\n🔏 DPDPA Audit\n\n🛡️ Cyber Safety")

tabs = st.tabs(["📧 Phishing", "🔐 Brute Force", "⚡ Tamper", "📈 Consumption", "🔌 Feeder", "🏭 DT", "📄 Incident Report", "🔏 DPDPA Audit", "🛡️ Cyber Safety"])

with tabs[0]:
    st.header("Phishing Email Detection")
    if "email_body" not in st.session_state:
        st.session_state.email_body = ""
    x, y, z = st.columns(3)
    with x:
        if st.button("Load Safe Email"):
            st.session_state.email_body = SAFE_EMAIL
    with y:
        if st.button("Load Phishing Email"):
            st.session_state.email_body = PHISH_EMAIL
    with z:
        if st.button("Clear Email"):
            st.session_state.email_body = ""
    eml = st.file_uploader("Upload .eml (optional)", type=["eml"])
    header_flags = []
    headers = {}
    extracted_body = ""
    if eml:
        try:
            msg = BytesParser(policy=policy.default).parsebytes(eml.getvalue())
            headers = {field: str(msg.get(field, "")) for field in ("From", "Reply-To", "Subject", "Authentication-Results")}
            part = msg.get_body(preferencelist=("plain", "html"))
            if part:
                extracted_body = part.get_content()
            from_domain = re.findall(r"@([\w.-]+)", headers["From"])
            reply_domain = re.findall(r"@([\w.-]+)", headers["Reply-To"])
            if from_domain and reply_domain and from_domain[0].lower() != reply_domain[0].lower():
                header_flags.append("From / Reply-To domain mismatch")
            auth = headers["Authentication-Results"].lower()
            if "spf=fail" in auth or "spf=softfail" in auth:
                header_flags.append("SPF failure reported")
            if "dkim=fail" in auth:
                header_flags.append("DKIM failure reported")
        except Exception as exc:
            show_error(ValueError("Unable to parse .eml: " + str(exc)))
    typed_email = st.text_area("Email body", key="email_body", height=170)
    email = extracted_body if eml and extracted_body else typed_email
    if extracted_body:
        st.caption("Analyzing the uploaded .eml body. Remove the upload to analyze pasted/sample text.")
    if st.button("Analyze Email", key="email_analyze"):
        if not email.strip():
            st.warning("Paste an email or upload a valid .eml file.")
        else:
            rules = {"urgent": 2, "verify": 2, "password": 3, "login": 2, "click here": 2, "immediately": 1, "account suspended": 3, "security alert": 2}
            findings = list(header_flags)
            score = len(header_flags) * 3
            for phrase, points in rules.items():
                if re.search(r"\b" + re.escape(phrase) + r"\b", email, re.I):
                    findings.append("Phrase: " + phrase)
                    score += points
            urls = re.findall(r"https?://[^\s<>\"']+|www\.[^\s<>\"']+", email)
            for url in urls:
                findings.append("Link present: " + url)
                score += 1
                parsed = urlparse(url if url.startswith("http") else "https://" + url)
                if parsed.scheme == "http":
                    findings.append("Unencrypted HTTP link")
                    score += 2
                try:
                    ipaddress.ip_address(parsed.hostname or "")
                    findings.append("IP address used instead of hostname")
                    score += 4
                except ValueError:
                    pass
            level = "HIGH" if score > 6 else "MEDIUM" if score > 2 else "LOW"
            st.metric("Heuristic threat score", score)
            risk_notice(level)
            if headers:
                with st.expander("Parsed headers"):
                    st.json(headers)
            st.write("**Indicators:**", findings if findings else "None detected by these rules")
            st.write("**Extracted URLs:**", urls)
            st.markdown("**Recommendations:** Verify sender independently, avoid unknown links, and report suspicious emails.")
            if st.checkbox("Request Gemini explanation (do not use sensitive data)", key="phish_ai"):
                result = gemini_explanation("Explain these synthetic phishing findings and safe next steps. Findings: " + repr(findings), api_key)
                if result:
                    st.markdown(result)
            st.download_button("Download phishing findings", f"CyberShield AI phishing assessment\nRisk: {level}\nScore: {score}\nFindings:\n" + "\n".join(findings), file_name="phishing_findings.txt")

with tabs[1]:
    st.header("Brute Force Login Detection")
    st.caption("Expected format: IP Failed or IP Success, one attempt per line. Threshold: 3 failures per IP in the supplied data (no time-window inference).")
    logs = input_area("bf", "authentication logs", LOGIN_SAMPLE)
    if st.button("Analyze Login Logs"):
        if not logs.strip():
            st.warning("Upload, paste or load login logs first.")
        else:
            try:
                failures = Counter()
                successes = 0
                for i, line in enumerate(logs.splitlines(), 1):
                    if not line.strip():
                        continue
                    parts = line.split()
                    if len(parts) != 2 or parts[1].lower() not in ("failed", "success"):
                        raise ValueError(f"Line {i}: use 'IP Failed' or 'IP Success'.")
                    try:
                        ipaddress.ip_address(parts[0])
                    except ValueError as exc:
                        raise ValueError(f"Line {i}: invalid IP address '{parts[0]}'.") from exc
                    if parts[1].lower() == "failed":
                        failures[parts[0]] += 1
                    else:
                        successes += 1
                flagged = {ip: count for ip, count in failures.items() if count >= 3}
                a, b, c = st.columns(3)
                a.metric("Failed attempts", sum(failures.values()))
                b.metric("Successful attempts", successes)
                c.metric("Flagged IPs", len(flagged))
                risk_notice("HIGH" if flagged else "LOW")
                st.dataframe(pd.DataFrame([{"IP": ip, "Failed attempts": count, "Flagged": count >= 3} for ip, count in failures.items()]), hide_index=True)
                st.markdown("**Recommended actions:** Review the time window, MFA events and account IDs; rate-limit or temporarily restrict verified malicious sources.")
                st.download_button("Download login findings", "Flagged IPs:\n" + "\n".join(f"{ip}: {count} failures" for ip, count in flagged.items()), file_name="bruteforce_findings.txt")
            except ValueError as exc:
                show_error(exc)

with tabs[2]:
    st.header("RDSS Smart Meter Tamper Events")
    st.caption("CSV format: MeterID,Event. Event flags require meter-event verification and field investigation.")
    data = input_area("tamper", "meter event data", TAMPER_SAMPLE)
    if st.button("Analyze Tamper Events"):
        try:
            rows = csv_rows(data, ("MeterID", "Event"))
            rules = {"cover open": 3, "magnetic influence": 5, "reverse current": 4, "terminal open": 3, "neutral disturbance": 3, "current imbalance": 2}
            result = []
            for meter, event in rows:
                points = rules.get(event.lower(), 0)
                result.append({"Meter": meter, "Event": event, "Score": points, "Flagged": points > 0})
            df = pd.DataFrame(result)
            st.metric("Flagged events", int(df["Flagged"].sum()))
            st.dataframe(df, hide_index=True)
            by_meter = df.groupby("Meter")["Score"].sum().reset_index()
            st.bar_chart(by_meter.set_index("Meter"))
            st.info("Tamper events are indicators, not proof of theft. Verify timestamps, meter diagnostics and site conditions.")
        except ValueError as exc:
            show_error(exc)

with tabs[3]:
    st.header("RDSS Consumption Anomaly Detection")
    st.caption("CSV format: Month,kWh, chronological order. Compares latest reading against average of previous readings.")
    data = input_area("consumption", "monthly consumption", CONSUMPTION_SAMPLE, ("csv", "txt"))
    if st.button("Analyze Consumption"):
        try:
            rows = csv_rows(data, ("Month", "kWh"))
            if len(rows) < 3:
                raise ValueError("Provide at least 3 monthly readings (2 historical and 1 latest).")
            records = [{"Month": month, "kWh": number(kwh, "kWh")} for month, kwh in rows]
            if any(r["kWh"] < 0 for r in records):
                raise ValueError("kWh cannot be negative in this simplified monthly consumption model.")
            df = pd.DataFrame(records)
            avg = df["kWh"].iloc[:-1].mean()
            if avg <= 0:
                raise ValueError("Historical average is zero. A percentage drop cannot be calculated.")
            latest = df["kWh"].iloc[-1]
            drop = (avg - latest) / avg * 100
            st.metric("Latest vs historical average", f"{drop:.1f}% drop" if drop >= 0 else f"{-drop:.1f}% increase")
            risk_notice("HIGH" if drop >= 70 else "MEDIUM" if drop >= 40 else "LOW")
            st.line_chart(df.set_index("Month"))
            st.dataframe(df, hide_index=True)
            st.info("Consumption anomalies may reflect vacancies, seasonal demand, outages, faulty readings or tampering. Do not conclude energy theft from this result alone.")
        except ValueError as exc:
            show_error(exc)

with tabs[4]:
    st.header("RDSS Feeder Energy Balance")
    st.caption("CSV format: Feeder,Energy_In,Energy_Billed. Indicative energy gap, not a formal AT&C loss calculation.")
    data = input_area("feeder", "feeder energy data", FEEDER_SAMPLE, ("csv", "txt"))
    if st.button("Analyze Feeder Loss"):
        try:
            rows = csv_rows(data, ("Feeder", "Energy_In", "Energy_Billed"))
            result = []
            for feeder, incoming, billed in rows:
                incoming, billed = number(incoming, "Energy_In"), number(billed, "Energy_Billed")
                if incoming <= 0 or billed < 0:
                    raise ValueError(f"{feeder}: Energy_In must be positive and Energy_Billed nonnegative.")
                gap = (incoming - billed) / incoming * 100
                result.append({"Feeder": feeder, "Energy gap %": round(gap, 2), "Review": gap > 10 or gap < 0})
            df = pd.DataFrame(result)
            st.dataframe(df, hide_index=True)
            st.bar_chart(df.set_index("Feeder")[["Energy gap %"]])
            st.metric("Feeders needing review", int(df["Review"].sum()))
            st.caption("Negative gaps indicate a data reconciliation issue or differing measurement periods. Match billing periods and meter boundaries before interpretation.")
        except ValueError as exc:
            show_error(exc)

with tabs[5]:
    st.header("RDSS Distribution Transformer Loading")
    st.caption("CSV format: Transformer,Loading_Percent. Demo thresholds: >100% overloaded, >200% critical. Use actual equipment ratings and utility policy in production.")
    data = input_area("dt", "transformer loading data", DT_SAMPLE, ("csv", "txt"))
    if st.button("Analyze Transformer Loading"):
        try:
            rows = csv_rows(data, ("Transformer", "Loading_Percent"), aliases=[("Transformer", "Loading")])
            result = []
            for name, loading in rows:
                value = number(loading, "Loading_Percent")
                if value < 0:
                    raise ValueError(f"{name}: loading cannot be negative.")
                status = "Critical" if value > 200 else "Overloaded" if value > 100 else "Within demo threshold"
                result.append({"Transformer": name, "Loading %": value, "Status": status})
            df = pd.DataFrame(result)
            st.dataframe(df, hide_index=True)
            st.bar_chart(df.set_index("Transformer")[["Loading %"]])
            st.metric("Overloaded / critical", int((df["Loading %"] > 100).sum()))
        except ValueError as exc:
            show_error(exc)

with tabs[6]:
    st.header("Incident Report Generator")
    incident_type = st.selectbox("Incident type", ["Phishing", "Brute Force", "Meter Tamper", "Consumption Anomaly", "Feeder Energy Gap", "DT Overload", "Privacy Incident"])
    severity = st.selectbox("Severity", ["Low", "Medium", "High", "Critical"])
    asset = st.text_input("Affected asset / meter / feeder (use test identifiers)")
    details = input_area("incident", "incident notes", "Example: Repeated failed logins observed in synthetic logs.", ("txt",))
    if st.button("Generate Incident Report"):
        if not details.strip():
            st.warning("Enter incident details before generating a report.")
        else:
            timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            report = f"CyberShield AI - Incident Report\nCreated: {timestamp}\nType: {incident_type}\nSeverity (analyst selected): {severity}\nAsset: {asset or 'Not specified'}\n\nDetails:\n{details}\n\nActions:\n1. Validate the alert and scope.\n2. Preserve relevant evidence securely.\n3. Notify the responsible security/operations team.\n4. Contain confirmed threats proportionately.\n5. Document resolution and lessons learned.\n\nThis is a draft, not an automated incident determination."
            st.text_area("Report preview", report, height=290)
            st.download_button("⬇ Download Incident Report", report, file_name="cybershield_incident_report.txt", mime="text/plain")

AUDIT_CONTROLS = [
    ("notice", "Clear privacy notice and stated purposes", "Review consumer-facing notices, purposes and language."),
    ("basis", "Documented consent or other applicable lawful basis", "Review processing inventory and consent/legitimate-use records."),
    ("minimization", "Purpose limitation and data minimization", "Review meter, billing and HES/MDMS data fields and access."),
    ("safeguards", "Reasonable security safeguards", "Review MFA, encryption, logging, vulnerability and vendor controls."),
    ("breach", "Personal data breach response", "Review escalation, evidence preservation and notification procedures."),
    ("rights", "Data principal rights and grievance handling", "Review access, correction, erasure and grievance workflows."),
    ("retention", "Retention and erasure schedules", "Review retention, deletion and backup handling policies."),
    ("processors", "Processor and vendor governance", "Review HES/MDMS, cloud and third-party contracts."),
    ("notice_links", "Withdrawal, grievance and contact channels", "Review accessible contact details and processes, considering applicable commencement dates."),
    ("breach_notice", "Breach notification readiness", "Document notification decisions, responsible teams, and applicability under phased DPDP Rules."),
]

SAFETY_CONTROLS = [
    ("mfa", "Enable MFA for HES, MDMS, cloud and admin accounts", "Enforce phishing-resistant MFA for privileged users and review exceptions."),
    ("access", "Apply least privilege and periodic access reviews", "Remove unused accounts, use role-based access and separate vendor access."),
    ("patch", "Maintain approved firmware and security patch procedures", "Track versions, verify signatures and schedule safe maintenance windows."),
    ("network", "Segment OT/AMI from enterprise and public networks", "Restrict routes and use controlled gateways for vendor and remote access."),
    ("logging", "Centralize authentication, meter-command and security logs", "Alert on repeated failures, unusual commands and unexpected configuration changes."),
    ("backup", "Test offline/immutable backups and recovery", "Practice recovery of HES/MDMS configuration and critical services."),
    ("crypto", "Protect consumer data in transit and at rest", "Use approved encryption, rotate credentials and protect secrets."),
    ("vendor", "Review third-party and cloud security", "Require security obligations, incident contacts and access termination."),
    ("incident", "Document incident response and escalation", "Define SOC/DISCOM roles, isolation approvals, evidence handling and notifications."),
    ("privacy", "Minimize and restrict identifiable consumer data", "Review data retention, purpose, consent/other legal basis and audit trails."),
    ("asset_inventory", "Maintain OT/AMI cyber asset inventory", "Inventory HES, MDMS, gateways, meters, remote-access links and critical configurations (CEA 2021 guidance)."),
    ("cyber_audit", "Conduct periodic power-sector cybersecurity assessments", "Schedule authorized cyber audits and track remediation with evidence (CEA 2021 guidance)."),
    ("cert_reporting", "CERT-In reporting and log retention readiness", "Review applicable CERT-In incident reporting, time synchronization and log retention directions (2022)."),
]


# Link the defensive controls to the privacy assessment using session-state values.
# These are audit evidence gaps, not automatic legal violations.
PRIVACY_SECURITY_MAP = {
    "mfa": ("safeguards", "High"),
    "access": ("safeguards", "High"),
    "patch": ("safeguards", "Medium"),
    "network": ("safeguards", "High"),
    "logging": ("safeguards", "High"),
    "backup": ("safeguards", "Medium"),
    "crypto": ("safeguards", "High"),
    "vendor": ("processors", "High"),
    "incident": ("breach", "High"),
    "privacy": ("minimization", "Medium"),
    "asset_inventory": ("safeguards", "Medium"),
    "cyber_audit": ("safeguards", "Medium"),
    "cert_reporting": ("breach", "High"),
}


def privacy_security_findings():
    findings = []
    for code, label, action in SAFETY_CONTROLS:
        status = st.session_state.get("safety_" + code, "Not assessed")
        if status in ("Partial", "Missing"):
            linked, priority = PRIVACY_SECURITY_MAP[code]
            findings.append({
                "Control": label,
                "Status": status,
                "Priority": priority if status == "Missing" else "Medium",
                "DPDPA audit area": linked,
                "Recommended action": action,
            })
    return findings


def security_assessment_snapshot():
    return tuple(st.session_state.get("safety_" + code, "Not assessed") for code, _, _ in SAFETY_CONTROLS)

def build_audit_pdf(report_text):
    """Create a readable multipage PDF from the exact combined audit text."""
    output = BytesIO()
    doc = SimpleDocTemplate(output, pagesize=A4, rightMargin=19*mm,
                            leftMargin=19*mm, topMargin=20*mm, bottomMargin=20*mm,
                            title="CyberShield AI - DPDPA Combined Audit")
    styles = getSampleStyleSheet()
    styles.add(ParagraphStyle(name="AuditTitle", parent=styles["Title"],
                              fontName="Helvetica-Bold", fontSize=16, leading=20,
                              textColor=colors.HexColor("#18365b"), spaceAfter=14))
    styles.add(ParagraphStyle(name="AuditHeading", parent=styles["Heading2"],
                              fontSize=10.5, leading=14, textColor=colors.HexColor("#18365b"),
                              spaceBefore=11, spaceAfter=5, keepWithNext=True))
    styles.add(ParagraphStyle(name="AuditBody", parent=styles["BodyText"],
                              fontSize=9, leading=13, spaceAfter=3, wordWrap="CJK"))
    logo_path = Path(__file__).with_name("cybershield_logo.png")
    brand = []
    if logo_path.is_file():
        brand.append(Image(str(logo_path), width=22*mm, height=22*mm))
        brand.append(Spacer(1, 7))
    story = brand + [Paragraph("CyberShield AI | Combined DPDPA Audit", styles["AuditTitle"]),
             Paragraph("Privacy controls and linked cyber safety findings", styles["AuditBody"]),
             HRFlowable(width="100%", thickness=1, color=colors.HexColor("#d3dce7")), Spacer(1, 9)]
    for line in report_text.splitlines():
        stripped = line.strip()
        if not stripped:
            story.append(Spacer(1, 5))
        elif stripped.endswith(":") and not stripped.startswith("-"):
            story.append(Paragraph(escape(stripped), styles["AuditHeading"]))
        else:
            story.append(Paragraph(escape(line).replace("  ", "&nbsp;&nbsp;"), styles["AuditBody"]))
    story.extend([Spacer(1, 10), Paragraph("[Sources]", styles["AuditHeading"]),
                  Paragraph("Visual in this file was generated with Microsoft Copilot.", styles["AuditBody"])])
    def footer(canvas, document):
        canvas.setFont("Helvetica", 8)
        canvas.setFillColor(colors.grey)
        canvas.drawString(19*mm, 12*mm, "Preliminary self-assessment | Not legal certification")
        canvas.drawRightString(A4[0]-19*mm, 12*mm, f"Page {document.page}")
    doc.build(story, onFirstPage=footer, onLaterPages=footer)
    return output.getvalue()


# Assessment imports are local to the session. Use synthetic or anonymized evidence only.
ASSESSMENT_SAMPLE_PRIVACY = """Control,Status,Notes
notice,Implemented,Notice reviewed in demo
basis,Partial,Lawful basis register requires review
safeguards,Not implemented,MFA evidence missing
breach,Partial,Incident escalation draft
"""
ASSESSMENT_SAMPLE_SAFETY = """Control,Status,Notes
mfa,Missing,Privileged MFA not evidenced
network,Partial,IT OT segmentation under review
logging,Implemented,Centralized log review tested
backup,Missing,Restore drill not evidenced
"""


def assessment_import(prefix, sample, controls, allowed):
    """Upload, paste, or sample CSV; apply only after explicit validation."""
    st.markdown("#### Upload, paste or load a sample assessment")
    st.caption("CSV columns: Control,Status,Notes. Only recognized control IDs and statuses are accepted. Uploads take precedence over pasted text.")
    text = input_area(prefix, "assessment CSV", sample, ("csv", "txt"))
    if st.button("Apply assessment to checklist", key=prefix + "_apply"):
        try:
            rows = list(csv.DictReader(io.StringIO(text)))
            if not rows or not {"Control", "Status"}.issubset(set(rows[0])):
                raise ValueError("Provide a CSV header with Control,Status,Notes and at least one row.")
            if len(rows) > 100:
                raise ValueError("Maximum 100 assessment rows per upload.")
            changes = {}
            notes = {}
            for index, row in enumerate(rows, 2):
                code = (row.get("Control") or "").strip().lower()
                status = (row.get("Status") or "").strip()
                if code not in controls:
                    raise ValueError(f"Row {index}: unknown control '{code}'. Valid IDs: {', '.join(controls)}")
                if status not in allowed:
                    raise ValueError(f"Row {index}: invalid status '{status}'. Allowed: {', '.join(allowed)}")
                if code in changes:
                    raise ValueError(f"Row {index}: duplicate control '{code}'.")
                changes[code] = status
                notes[code] = (row.get("Notes") or "").strip()[:500]
            for code, status in changes.items():
                st.session_state[("dpdpa_" if prefix == "dpdpa_assessment" else "safety_") + code] = status
            st.session_state[prefix + "_evidence"] = notes
            st.success(f"Applied {len(changes)} assessment rows. Review the checklist below.")
        except (ValueError, csv.Error) as exc:
            st.error(str(exc))
    return st.session_state.get(prefix + "_evidence", {})

with tabs[7]:
    st.header("DPDPA Compliance & Privacy Audit")
    st.info("Preliminary readiness checklist for India's DPDP Act, 2023 and DPDP Rules, 2025. Obligations have phased commencement dates. This tool is not a legal opinion or compliance certification.")
    organization = st.text_input("Organization / DISCOM (optional)", value="Demo DISCOM")
    st.markdown("**Reference:** DPDP Act 2023 and DPDP Rules 2025. Commencement is phased; control readiness is not a legal conclusion.")
    privacy_evidence = assessment_import("dpdpa_assessment", ASSESSMENT_SAMPLE_PRIVACY,
        {code for code, _, _ in AUDIT_CONTROLS},
        ["Not assessed", "Implemented", "Partial", "Not implemented"])
    st.subheader("1. Audit controls")
    statuses = {}
    for code, label, evidence in AUDIT_CONTROLS:
        statuses[code] = st.selectbox(label, ["Not assessed", "Implemented", "Partial", "Not implemented"], key="dpdpa_" + code)
        st.caption("Evidence to request: " + evidence)
        if privacy_evidence.get(code):
            st.caption("Imported evidence note: " + privacy_evidence[code])
    assessed = sum(status != "Not assessed" for status in statuses.values())
    achieved = sum(1 if status == "Implemented" else 0.5 if status == "Partial" else 0 for status in statuses.values())
    readiness = round(achieved / assessed * 100, 1) if assessed else 0
    a, b, c = st.columns(3)
    a.metric("Controls assessed", f"{assessed}/{len(AUDIT_CONTROLS)}")
    b.metric("Indicative readiness", f"{readiness:.1f}%" if assessed else "N/A")
    c.metric("Gaps / partial", sum(status in ("Partial", "Not implemented") for status in statuses.values()))
    st.caption("Equal-weight demonstration score over assessed controls only. Not a statutory compliance score.")
    st.subheader("Linked cyber safety findings")
    linked_findings = privacy_security_findings()
    safety_reviewed = sum(v != "Not assessed" for v in security_assessment_snapshot())
    severity_filter = st.multiselect("Filter linked findings by review priority",
                                      options=["High", "Medium"],
                                      default=["High", "Medium"],
                                      key="dpdpa_severity_filter")
    filtered_findings = [item for item in linked_findings if item["Priority"] in severity_filter]
    if linked_findings:
        st.warning(f"{len(linked_findings)} total security control gaps or partial controls need evidence-based review.")
        st.caption(f"Showing {len(filtered_findings)} of {len(linked_findings)} findings. Downloads include ALL findings, regardless of display filter.")
        if filtered_findings:
            st.dataframe(pd.DataFrame(filtered_findings), hide_index=True, width="stretch")
        else:
            st.info("No linked findings match the selected priority filter.")
        csv_columns = ["Control", "Status", "Priority", "DPDPA audit area", "Recommended action"]
        filtered_csv = pd.DataFrame(filtered_findings, columns=csv_columns).to_csv(index=False).encode("utf-8-sig")
        st.download_button("⬇ Export filtered findings (CSV)", data=filtered_csv,
                           file_name="CyberShield_Filtered_Privacy_Findings.csv",
                           mime="text/csv", key="dpdpa_filtered_csv")
    elif safety_reviewed == 0:
        st.info("Cyber Safety controls have not been assessed. Open the Cyber Safety tab and record their status to link findings to this audit.")
    elif safety_reviewed < len(SAFETY_CONTROLS):
        st.info("No gaps among assessed security controls, but some remain not assessed.")
    else:
        st.success("No missing or partial controls reported in the Cyber Safety self-assessment. Verify evidence before drawing conclusions.")
    st.caption("Linked findings are advisory and do not automatically change the DPDPA readiness score or establish a legal violation.")
    st.subheader("2. Personal data screening")
    st.warning("Use synthetic or anonymized data only. The scanner examines local uploaded/pasted text and does not send it to Gemini.")
    privacy_text = input_area("privacy", "sample consumer data", PRIVACY_SAMPLE, ("txt", "csv"))
    if st.button("Scan Personal Data Fields"):
        if not privacy_text.strip():
            st.warning("Upload, paste or load sample data first.")
        else:
            labels = {"Name": r"\b(?:consumername|customername|fullname|name)\b", "Mobile": r"\b(?:mobile|phone|contactnumber)\b", "Email": r"\b(?:email|e-mail)\b", "Address": r"\b(?:address|street)\b", "Meter ID": r"\b(?:meterid|meter_id|consumerid)\b"}
            found = [label for label, pattern in labels.items() if re.search(pattern, privacy_text, re.I)]
            mobile_like = len(re.findall(r"(?<!\d)[6-9]\d{9}(?!\d)", privacy_text))
            st.write("**Potential personal-data fields:**", ", ".join(found) if found else "No known header labels found")
            st.metric("Potential Indian mobile-number patterns", mobile_like)
            st.info("This is pattern matching only. It cannot verify identities, lawful processing, consent or data classification.")
    st.subheader("3. Audit observations and report")
    notes = st.text_area("Auditor observations / evidence references (avoid real personal data)", key="audit_notes")
    if st.button("Generate DPDPA Audit Report", type="primary"):
        date = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        lines = ["CYBERSHIELD AI - PRELIMINARY DPDPA PRIVACY AUDIT", f"Organization: {organization}", f"Generated: {date}", "Scope: Demo RDSS smart metering and consumer data processing", f"Controls assessed: {assessed}/{len(AUDIT_CONTROLS)}", f"Indicative readiness: {readiness:.1f}%" if assessed else "Indicative readiness: Not assessed", "", "CONTROL ASSESSMENTS:"]
        for code, label, evidence in AUDIT_CONTROLS:
            lines.extend([f"- {label}: {statuses[code]}", f"  Suggested evidence: {evidence}"])
            if statuses[code] in ("Partial", "Not implemented"):
                lines.append("  Recommended action: Document the gap, assign an owner, and verify remediation with evidence.")
        lines.extend(["", "IMPORTED DPDPA EVIDENCE NOTES:"])
        lines.extend([f"- {code}: {note}" for code, note in privacy_evidence.items()] or ["No imported notes"])
        lines.extend(["", "LINKED CYBER SAFETY FINDINGS:",
                      f"Cyber Safety controls assessed: {safety_reviewed}/{len(SAFETY_CONTROLS)}"])
        if linked_findings:
            for item in linked_findings:
                lines.extend([
                    f"- {item['Control']}",
                    f"  Self-assessed status: {item['Status']}",
                    f"  Review priority: {item['Priority']}",
                    f"  Related privacy audit area: {item['DPDPA audit area']}",
                    f"  Recommended action: {item['Recommended action']}",
                    "  Verification: Request implementation evidence and assign a remediation owner.",
                ])
        else:
            lines.append("No missing/partial controls reported. Unassessed controls remain unknown; verify evidence.")
        unassessed = [label for code, label, _ in SAFETY_CONTROLS
                      if st.session_state.get("safety_" + code, "Not assessed") == "Not assessed"]
        if unassessed:
            lines.extend(["", "CYBER SAFETY CONTROLS NOT YET ASSESSED:"] + ["- " + label for label in unassessed])
        lines.extend(["", "AUDITOR OBSERVATIONS:", notes or "None provided", "", "PRIORITY NEXT STEPS:", "1. Validate processing inventory and applicable legal basis.", "2. Review notice, security controls, vendor agreements and retention.", "3. Confirm rights and breach response workflows with responsible teams.", "4. Map each control to its applicable commencement date and legal requirement.", "", "DISCLAIMER: Preliminary self-assessment only. No legal certification or actual system verification. The DPDP Act and Rules have phased commencement. Confirm current obligations using official Gazette notifications and qualified legal advice.", "Official references: DPDP Rules 2025 https://www.meity.gov.in/ ; CEA Guidelines 2021 https://cea.nic.in/ ; CERT-In Directions 2022 https://www.cert-in.org.in/"])
        report = "\n".join(lines)
        st.session_state["dpdpa_report"] = report
        st.session_state["dpdpa_report_safety_snapshot"] = security_assessment_snapshot()
        st.session_state["dpdpa_report_audit_snapshot"] = (organization, tuple(statuses.items()), notes, tuple(sorted(privacy_evidence.items())), tuple(sorted(st.session_state.get("safety_assessment_evidence", {}).items())))
    if st.session_state.get("dpdpa_report"):
        stale = (st.session_state.get("dpdpa_report_safety_snapshot") != security_assessment_snapshot()
                 or st.session_state.get("dpdpa_report_audit_snapshot") != (organization, tuple(statuses.items()), notes, tuple(sorted(privacy_evidence.items())), tuple(sorted(st.session_state.get("safety_assessment_evidence", {}).items()))))
        if stale:
            st.warning("The DPDPA or Cyber Safety assessment changed. Click Generate DPDPA Audit Report again to refresh linked findings before downloading.")
        else:
            st.text_area("Audit report preview", st.session_state["dpdpa_report"], height=330)
            st.download_button("⬇ Download DPDPA Audit Report (.txt)", st.session_state["dpdpa_report"], file_name="CyberShield_DPDPA_Audit_Report.txt", mime="text/plain")
            st.download_button("⬇ Download Combined Audit Report (PDF)",
                               data=build_audit_pdf(st.session_state["dpdpa_report"]),
                               file_name="CyberShield_DPDPA_Combined_Audit.pdf",
                               mime="application/pdf")

# ======================================================
# CYBER SAFETY AND HARDENING MODULE
# ======================================================

with tabs[8]:
    st.header("🛡️ Cyber Safety & Anti-Hacking Measures")
    st.write("A defensive checklist and response guide for phishing, account compromise, RDSS smart metering and privacy protection.")
    st.warning("This is an advisory self-assessment. It does not scan or secure live systems, block IPs, or prove that an organization is protected.")
    st.markdown("**Power sector references:** CEA Cyber Security in Power Sector Guidelines 2021; CERT-In Directions 2022. CEA 2025 cyber regulations are draft and are not treated as effective requirements.")
    safety_evidence = assessment_import("safety_assessment", ASSESSMENT_SAMPLE_SAFETY,
        {code for code, _, _ in SAFETY_CONTROLS},
        ["Not assessed", "Implemented", "Partial", "Missing"])
    st.subheader("1. Security control assessment")
    safety_status = {}
    for code, label, action in SAFETY_CONTROLS:
        safety_status[code] = st.selectbox(label, ["Not assessed", "Implemented", "Partial", "Missing"], key="safety_" + code)
        st.caption("Recommended measure: " + action)
        if safety_evidence.get(code):
            st.caption("Imported evidence note: " + safety_evidence[code])
    evaluated = sum(v != "Not assessed" for v in safety_status.values())
    earned = sum(1 if v == "Implemented" else 0.5 if v == "Partial" else 0 for v in safety_status.values())
    score = earned / evaluated * 100 if evaluated else 0
    gaps = sum(v in ("Partial", "Missing") for v in safety_status.values())
    c1, c2, c3 = st.columns(3)
    c1.metric("Controls assessed", f"{evaluated}/{len(SAFETY_CONTROLS)}")
    c2.metric("Illustrative readiness", f"{score:.0f}%" if evaluated else "N/A")
    c3.metric("Gaps to address", gaps)
    st.caption("Equal-weight score based only on assessed answers, not a penetration test or security certification.")

    st.subheader("2. What to do if you suspect an attack")
    scenario = st.selectbox("Select an incident", [
        "Phishing / stolen credentials", "Brute-force login attempts", "Smart meter tamper or unauthorized commands",
        "Ransomware / malware", "Consumer personal-data exposure"
    ])
    playbooks = {
        "Phishing / stolen credentials": ["Do not open links or attachments.", "Report the message through your security process.", "If credentials were entered, reset them using the official service and revoke sessions.", "Enable MFA and check sign-in logs."],
        "Brute-force login attempts": ["Review login timestamps, accounts and source IPs.", "Enable MFA, rate limits and lockout policies with safeguards against denial of service.", "Temporarily restrict confirmed malicious access through approved change control.", "Preserve authentication logs and investigate successful sign-ins."],
        "Smart meter tamper or unauthorized commands": ["Verify event authenticity and time synchronization.", "Review HES/MDMS command audit trails and authorized operators.", "Escalate to the utility OT security team and field operations.", "Avoid remote disconnection or firmware changes without approved safety procedures."],
        "Ransomware / malware": ["Notify incident response immediately.", "Isolate affected IT endpoints under approved procedures; coordinate any OT isolation with operations.", "Preserve evidence and review lateral movement.", "Recover only from verified clean backups after containment."],
        "Consumer personal-data exposure": ["Restrict access and preserve audit logs.", "Identify affected data, systems and individuals.", "Escalate to privacy and incident response owners.", "Assess applicable notification duties and timelines under currently effective law."]
    }
    for i, step in enumerate(playbooks[scenario], 1):
        st.write(f"{i}. {step}")

    st.subheader("3. Download cyber safety action plan")
    owner = st.text_input("Responsible team / owner", value="DISCOM Security & Operations", key="safety_owner")
    notes = st.text_area("Assessment notes (no passwords or consumer personal data)", key="safety_notes")
    if st.button("Generate Cyber Safety Plan", key="safety_generate"):
        lines = ["CYBERSHIELD AI - CYBER SAFETY ACTION PLAN",
                 "Generated: " + datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                 "Owner: " + owner, f"Controls assessed: {evaluated}/{len(SAFETY_CONTROLS)}",
                 "Illustrative readiness: " + (f"{score:.0f}%" if evaluated else "Not assessed"), "", "CONTROL STATUS AND ACTIONS:"]
        for code, label, action in SAFETY_CONTROLS:
            lines.extend([f"- {label}: {safety_status[code]}", "  Action: " + action])
        lines.extend(["", "IMPORTED SECURITY EVIDENCE NOTES:"])
        lines.extend([f"- {code}: {note}" for code, note in safety_evidence.items()] or ["No imported notes"])
        lines.extend(["", "SELECTED INCIDENT RESPONSE: " + scenario] +
                     [f"{i}. {step}" for i, step in enumerate(playbooks[scenario], 1)] +
                     ["", "NOTES:", notes or "None", "", "DISCLAIMER: Self-assessment only. Validate with authorized IT/OT, legal and security personnel."])
        st.session_state["safety_report"] = "\n".join(lines)
    if st.session_state.get("safety_report"):
        st.text_area("Cyber safety plan preview", st.session_state["safety_report"], height=270, key="safety_preview")
        st.download_button("⬇ Download Cyber Safety Plan", st.session_state["safety_report"],
                           file_name="CyberShield_Cyber_Safety_Plan.txt", mime="text/plain")

st.divider()
st.caption("CyberShield AI | Romendra Nath Dutta | Synthetic demonstration data only")

