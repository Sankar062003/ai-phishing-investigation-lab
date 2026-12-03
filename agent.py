import os
import sys
import json
from dotenv import load_dotenv
from google import genai
from google.genai import types
from tools import check_domain_age, check_url_virustotal

load_dotenv()

# 1. Connect securely using .env
client = genai.Client(api_key=os.getenv("GEMINI_API_KEY"))

# 2. Read the email file
email_file = sys.argv[1]
with open(email_file, "r", encoding="utf-8") as f:
    email_text = f.read()

print(f"Investigating {email_file} with Multi-Tool SOC Agent...\n")

# 3. Run Agent with WHOIS + VirusTotal tools
chat = client.chats.create(
    model="gemini-3.5-flash-lite",
    config=types.GenerateContentConfig(
        tools=[check_domain_age, check_url_virustotal],
        system_instruction=(
            "You are a Tier-2 SOC Analyst. Always call check_domain_age on domains and "
            "check_url_virustotal on links before writing your final verdict. "
            "End your response with a JSON block labeled ```json containing: "
            "verdict, mitre_id, defanged_domains, defanged_urls, and sender_addresses."
        )
    )
)

response = chat.send_message(
    f"Investigate this email and produce a structured SOC report + IOC JSON:\n\n{email_text}"
)

print(response.text)

# 4. Save Markdown report & extracted IOC JSON
os.makedirs("reports", exist_ok=True)
base_name = os.path.splitext(os.path.basename(email_file))[0]

with open(f"reports/{base_name}_report.md", "w", encoding="utf-8") as out:
    out.write(response.text)

if "```json" in response.text:
    json_str = response.text.split("```json")[1].split("```")[0].strip()
    with open(f"reports/{base_name}_iocs.json", "w", encoding="utf-8") as j_out:
        j_out.write(json_str)
    print(f"\nSaved report to reports/{base_name}_report.md and IOCs to reports/{base_name}_iocs.json")
