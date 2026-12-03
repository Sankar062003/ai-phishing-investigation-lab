import os
import base64
import requests
import whois
from dotenv import load_dotenv

load_dotenv()

def check_domain_age(domain: str) -> str:
    """Checks when a domain was registered to detect fake or newly created phishing domains."""
    try:
        info = whois.whois(domain)
        creation_date = info.creation_date
        if isinstance(creation_date, list):
            creation_date = creation_date[0]
        if not creation_date:
            return f"Domain '{domain}' has NO public registration record (High risk / Fake TLD)."
        return f"Domain '{domain}' was registered on: {creation_date}"
    except Exception as e:
        return f"Domain '{domain}' lookup failed or is unregistered: {str(e)}"

def check_url_virustotal(url: str) -> str:
    """Queries VirusTotal API to check if a URL is flagged as malicious by security vendors."""
    api_key = os.getenv("8c8bde50add9f7cad0a21021e17f62be0c9bb506741085c8c1725422f00e1c03")
    if not api_key or "Optional" in api_key:
        return "VirusTotal API key not configured; skipped live URL reputation check."
    try:
        url_id = base64.urlsafe_b64encode(url.encode()).decode().strip("=")
        headers = {"x-apikey": api_key}
        resp = requests.get(f"https://virustotal.com{url_id}", headers=headers, timeout=10)
        if resp.status_code == 200:
            stats = resp.json()["data"]["attributes"]["last_analysis_stats"]
            return f"VirusTotal results for {url}: Malicious={stats['malicious']}, Suspicious={stats['suspicious']}, Harmless={stats['harmless']}"
        return f"URL '{url}' not found in VirusTotal database (Status {resp.status_code})."
    except Exception as e:
        return f"VirusTotal check error: {str(e)}"
