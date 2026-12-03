# Agentic Phishing Investigation & IOC Triage Lab

An end-to-end SOC phishing investigation pipeline that combines **deterministic email parsing** with an **autonomous tool-calling AI agent** (`gemini-3.5-flash-lite` + WHOIS + VirusTotal). Instead of merely suggesting manual next steps to an analyst, the agent actively queries live threat-intelligence tools, maps behaviors to **MITRE ATT&CK**, generates a Markdown incident report, and exports **Wazuh-ready JSON IOCs** for SIEM ingestion.

> **Note:** Lab project. All sample emails use reserved `.example` domains.

---

## Architecture & Workflow

```text
Email (.eml)
    ├──> Deterministic Parser (parse_email.py: headers, sender/reply-to mismatch, links)
    └──> Autonomous Investigation Agent (agent.py + tools.py)
            ├──> Tool 1: WHOIS Domain Age & Registration Lookup (python-whois)
            ├──> Tool 2: Live URL Reputation Check (VirusTotal API v3)
            ├──> MITRE ATT&CK Technique Mapping & Evidence Synthesis
            └──> Outputs:
                   ├──> reports/<sample>_report.md  (SOC Investigation Report)
                   └──> reports/<sample>_iocs.json   (Defanged IOCs for Wazuh SIEM)
```

---

## Engineering Evolution: What I Learned

Iterating on this project highlighted why guardrails and external tools are critical when applying LLMs to SOC workflows:

| Version | Design | Result & Lesson |
| :--- | :--- | :--- |
| **1** | Small local LLM (`Llama 3.2 3B`) judges email from a basic prompt | Weak: blank findings, low confidence, hallucinated an ATT&CK ID (`B1250`). |
| **2** | Python finds red flags, local LLM gives verdict | Phishing email caught, but false positive on a harmless library email (LLM invented evidence). |
| **3** | Added prompt rules to stop false positives | Library email fixed, but false negative: phishing email labeled *"likely legitimate"*. |
| **4** | Deterministic Python decides verdict; local LLM only explains | Both sample emails classified accurately, but lacked real domain/URL reputation checks. |
| **5 (Current)** | **Multi-tool AI Agent (`agent.py` + `tools.py`)** | **Agent autonomously calls WHOIS & VirusTotal APIs to verify domains/links before writing the report and exporting defanged IOCs (`*_iocs.json`) for Wazuh.** |

**Key Takeaway:** Small LLMs fail when asked to guess security verdicts without evidence. Grounding the agent with **deterministic parsing** and **real threat-intelligence tools (WHOIS + VirusTotal)** eliminates hallucinations and turns static reports into actionable SIEM intelligence.

---

## Setup & Usage

### 1. Install Dependencies
```bash
pip install google-genai python-whois requests python-dotenv
```
*(Optional for offline baseline parser: `pip install ollama` with `llama3.2:3b`)*

### 2. Configure API Keys
Create a `.env` file in the root directory (excluded from Git via `.gitignore`):
```env
GEMINI_API_KEY=your_google_ai_studio_key
VT_API_KEY=your_virustotal_api_key
```

### 3. Run the Agentic Investigator
```bash
python agent.py sample_phish.eml
python agent.py sample_legit.eml
```

Generated reports and defanged IOC bundles are saved automatically to `reports/`.

---

## Sample Output (`sample_phish.eml`)

* **Verdict:** Malicious (Credential Phishing)
* **Evidence:**
  * **Domain Spoofing / Typosquatting:** Sender domain (`micr0soft-support.example`) impersonates Microsoft and has no valid public WHOIS registration.
  * **Mismatched Reply-To:** `Reply-To` points to an external collection domain (`helpdesk@free-mail-collect.example`).
  * **Credential Harvesting Link:** Unencrypted HTTP link (`hxxp://secure-login[.]micr0soft-support[.]example/verify?user=sankar`) flagged for credential theft.
* **MITRE ATT&CK:** `T1598.003` (Phishing for Information: Spearphishing Link) / `T1566.002` (Spearphishing Link)
* **Exported SIEM Artifact (`reports/sample_phish_iocs.json`):** Defanged domains, URLs, and sender addresses ready for Wazuh CDB list ingestion.

---

## Future Roadmap
* **URLScan.io Sandbox Integration:** Detonate live URLs in a remote headless browser and attach screenshots to the Markdown report.
* **Email Authentication Validation:** Programmatically verify `SPF`, `DKIM`, and `DMARC` headers plus attachment SHA-256 hashes.
* **Automated Wazuh SIEM Sync:** Push `*_iocs.json` automatically into a Wazuh CDB threat-intel list to trigger endpoint alerts on DNS/HTTP callbacks.
