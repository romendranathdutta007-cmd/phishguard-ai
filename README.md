# 🛡️ PhishGuard AI — Intelligent Phishing Detection & Email Security Analyzer

![Python](https://shields.io)
![Streamlit](https://shields.io)
![Gemini AI](https://shields.io)
![Domain](https://shields.io)

**PhishGuard AI** is an interactive cybersecurity web application designed to detect phishing attacks, analyze email authentication headers, inspect suspicious URLs, and generate actionable threat intelligence reports using a hybrid heuristic and generative AI engine.

---

## 🚀 Live Demo

👉 **Launch PhishGuard AI:** [https://phishguard-ai-iwjjlezegmekzwjztwjnn.streamlit.app/](https://phishguard-ai-iwjjlezegmekzwjztwjnn.streamlit.app/)

---

## ✨ Key Features

- **📨 Raw `.eml` Header & Spoofing Analysis**  
  Parses uploaded `.eml` files to detect `From` vs. `Reply-To` domain mismatches and inspects `Authentication-Results` headers for `SPF` and `DKIM` failures.
- **🔍 Exact-Word Heuristic Detection Engine**  
  Uses word-boundary regular expressions (`\b`) to detect social engineering tactics (urgency, credential harvesting, fear manipulation) while preventing false positives on harmless substrings.
- **🔗 Deep URL & Infrastructure Inspection**  
  Extracts embedded links and flags unencrypted `http://` connections, raw IP-based URLs, URL shorteners (`bit.ly`, `tinyurl.com`, etc.), high-risk TLDs (`.xyz`, `.tk`, `.top`), and `@` symbol redirect obfuscation.
- **📊 Calibrated Threat Scoring & Confidence Metrics**  
  Classifies emails into **SAFE ✅**, **SUSPICIOUS ⚠️**, or **HIGH RISK 🚨** with a weighted threat score and calibrated engine confidence percentage.
- **🤖 Hybrid Generative AI Assessment (`gemini-3.5-flash-lite` + Heuristic Fallback)**  
  Connects to **Google Gemini (`gemini-3.5-flash-lite`)** via encrypted Streamlit Secrets (or a user-supplied sidebar key) to generate tailored incident summaries, seamlessly falling back to a rule-based report if offline.
- **📥 Downloadable Security Incident Report**  
  Exports scan results, flagged indicators, and extracted URLs into a timestamped `.txt` incident report for SOC documentation.

---

## 🧪 Testing the App

1. **Built-in Presets:** Click **Load Safe Email** or **Load Phishing Email** in the app interface to test false-positive resistance and URL threat scoring immediately.
2. **Header Spoofing Test (`sample_phish.eml`):** Download [`sample_phish.eml`](./sample_phish.eml) from this repository and drag it into the app's **Upload** box to test `From` vs. `Reply-To` spoofing detection and `SPF`/`DKIM` failure alerts.

---

## 🛠️ Tech Stack

- **Frontend & Hosting:** Streamlit, [Streamlit Community Cloud](https://streamlit.io "Streamlit Community Cloud")
- **Core Parsing & Heuristics:** Python (`re`, `email.parser`, `datetime`)
- **Generative AI:** Google GenAI SDK (`google-genai` using `gemini-3.5-flash-lite`)

---

## 📂 Repository Structure

```text
phishguard-ai/
├── app.py              # Main Streamlit application, header parser & detection engine
├── requirements.txt    # Python dependencies (streamlit, google-genai)
├── sample_phish.eml    # Sample malicious email with spoofed headers & SPF/DKIM failures
└── README.md           # Project documentation
```

---

## 💻 Local Installation & Usage

1. **Clone the repository:**
   ```bash
   git clone https://github.com
   cd phishguard-ai
   ```

2. **Install dependencies:**
   ```bash
   pip install -r requirements.txt
   ```

3. **Run the Streamlit application:**
   ```bash
   streamlit run app.py
   ```

---

## 🔮 Future Roadmap

- [ ] **VirusTotal & URLhaus API Integration** for real-time domain reputation lookups
- [ ] **Machine Learning Classifier** trained on labeled phishing corpora (Enron / Nazario datasets)
- [ ] **QR Code Phishing (Quishing) Scanner** for embedded email images
- [ ] **PDF Incident Report Export** with visual risk gauges

---

## 👨‍💻 Author

**Romendra Nath Dutta**  
Cybersecurity Capstone Project — *PhishGuard AI*
