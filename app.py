import csv
import io
import ipaddress
import re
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
st.sidebar.markdown("**Modules**\n\n📧 Phishing\n\n🔐 Brute Force\n\n⚡ Meter Tamper\n\n📈 Consumption\n\n🔌 Feeder Loss\n\n🏭 Transformer\n\n📄 Incident Report\n\n🔏 DPDPA Audit")

tabs = st.tabs(["📧 Phishing", "🔐 Brute Force", "⚡ Tamper", "📈 Consumption", "🔌 Feeder", "🏭 DT", "📄 Incident Report", "🔏 DPDPA Audit"])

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
]

with tabs[7]:
    st.header("DPDPA Compliance & Privacy Audit")
    st.info("Preliminary readiness checklist for India's DPDP Act, 2023 and DPDP Rules, 2025. Obligations have phased commencement dates. This tool is not a legal opinion or compliance certification.")
    organization = st.text_input("Organization / DISCOM (optional)", value="Demo DISCOM")
    st.subheader("1. Audit controls")
    statuses = {}
    for code, label, evidence in AUDIT_CONTROLS:
        statuses[code] = st.selectbox(label, ["Not assessed", "Implemented", "Partial", "Not implemented"], key="dpdpa_" + code)
        st.caption("Evidence to request: " + evidence)
    assessed = sum(status != "Not assessed" for status in statuses.values())
    achieved = sum(1 if status == "Implemented" else 0.5 if status == "Partial" else 0 for status in statuses.values())
    readiness = round(achieved / assessed * 100, 1) if assessed else 0
    a, b, c = st.columns(3)
    a.metric("Controls assessed", f"{assessed}/{len(AUDIT_CONTROLS)}")
    b.metric("Indicative readiness", f"{readiness:.1f}%" if assessed else "N/A")
    c.metric("Gaps / partial", sum(status in ("Partial", "Not implemented") for status in statuses.values()))
    st.caption("Equal-weight demonstration score over assessed controls only. Not a statutory compliance score.")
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
        lines.extend(["", "AUDITOR OBSERVATIONS:", notes or "None provided", "", "PRIORITY NEXT STEPS:", "1. Validate processing inventory and applicable legal basis.", "2. Review notice, security controls, vendor agreements and retention.", "3. Confirm rights and breach response workflows with responsible teams.", "4. Map each control to its applicable commencement date and legal requirement.", "", "DISCLAIMER: Preliminary self-assessment only. No legal certification or actual system verification. The DPDP Act and Rules have phased commencement. Confirm current obligations using official Gazette notifications and qualified legal advice.", "Official references: https://www.meity.gov.in/ ; https://www.indiacode.nic.in/"])
        report = "\n".join(lines)
        st.session_state["dpdpa_report"] = report
    if st.session_state.get("dpdpa_report"):
        st.text_area("Audit report preview", st.session_state["dpdpa_report"], height=330)
        st.download_button("⬇ Download DPDPA Audit Report (.txt)", st.session_state["dpdpa_report"], file_name="CyberShield_DPDPA_Audit_Report.txt", mime="text/plain")

st.divider()
st.caption("CyberShield AI | Romendra Nath Dutta | Be10x Capstone | Synthetic demonstration data only")
