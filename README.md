# 🛡️ PhishGuard AI — Intelligent Phishing Detection & Email Security Analyzer

[![Streamlit App](https://streamlit.io)](https://streamlit.app)
![Python](https://shields.io)
![Streamlit](https://shields.io)
![Gemini AI](https://shields.io)
![Domain](https://shields.io)

**PhishGuard AI** is an interactive cybersecurity web application designed to detect phishing attacks, analyze email authentication headers, inspect suspicious URLs, and generate actionable threat intelligence reports using a hybrid heuristic and generative AI engine.

---

## 🚀 Live Demo

👉 **Launch PhishGuard AI:** [https://streamlit.app](https://streamlit.app)  
*(Note: Update the link above if you customized your Streamlit subdomain URL.)*

---

## ✨ Key Features

- **📨 Raw `.eml` Header & Spoofing Analysis**  
  Parses uploaded `.eml` files to inspect `From` vs. `Reply-To` domain mismatches and checks `Authentication-Results` headers for `SPF` and `DKIM` failures.
- **🔍 Exact-Word Heuristic Detection Engine**  
  Uses word-boundary regular expressions (`\b`) to detect social engineering tactics (urgency, credential harvesting, fear manipulation) while eliminating false positives on harmless substrings.
- **🔗 Deep URL & Infrastructure Inspection**  
  Extracts embedded links and flags unencrypted `http://` connections, raw IP-based URLs, URL shorteners (`bit.ly`, `tinyurl.com`, etc.), high-risk TLDs (`.xyz`, `.tk`, `.top`), and `@` symbol redirect obfuscation.
- **📊 Calibrated Threat Scoring & Confidence Metrics**  
  Classifies emails into **SAFE ✅**, **SUSPICIOUS ⚠️**, or **HIGH RISK 🚨** with a weighted threat score and calibrated engine confidence percentage.
- **🤖 Hybrid Generative AI Assessment (Google Gemini + Heuristic Fallback)**  
  Integrates with **Google Gemini (`gemini-2.5-flash`)** when an API key is provided in the sidebar to deliver tailored threat summaries, seamlessly falling back to a structured rule-based report when offline.
- **📥 Downloadable Security Incident Report**  
  Exports scan results, flagged indicators, and extracted URLs into a timestamped `.txt` incident report for documentation.

---

## 🛠️ Tech Stack

- **Frontend & Deployment:** Streamlit, Streamlit Community Cloud
- **Core Logic & Parsing:** Python (`re`, `email.parser`, `datetime`)
- **Generative AI:** Google GenAI SDK (`google-genai`)

---

## 📂 Repository Structure

```text
phishguard-ai/
├── app.py              # Main Streamlit application & phishing detection engine
├── requirements.txt    # Python dependencies (streamlit, google-genai)
└── README.md           # Project documentation
```

---

## 💻 Local Installation & Usage

1. **Clone the repository:**
   ```bash
   git clone https://github.com
   cd phishguard-ai
   ```

2. **Install the required packages:**
   ```bash
   pip install -r requirements.txt
   ```

3. **Run the Streamlit application:**
   ```bash
   streamlit run app.py
   ```

4. **Open in your browser:**  
   Navigate to `http://localhost:8501` and test using the built-in **Load Safe Email** / **Load Phishing Email** presets or upload a raw `.eml` file.

---

## 🔮 Future Roadmap

- [ ] **VirusTotal & URLhaus API Integration** for real-time domain reputation lookups
- [ ] **Machine Learning Classifier** trained on labeled phishing corpora (e.g., Enron / Nazario datasets)
- [ ] **QR Code Phishing (Quishing) Scanner** for embedded email images
- [ ] **PDF Incident Report Export** with visual risk gauges

---

## 👨‍💻 Author

**Romendra Nath Dutta**  
Cybersecurity Capstone Project — *PhishGuard AI*
