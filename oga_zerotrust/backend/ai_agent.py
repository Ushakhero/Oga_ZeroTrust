"""
Oga_ZeroTrust AI message analyzer.

Runs on Groq (same provider OGA_WATCHAFRI migrated to after GitHub Models'
retirement) - free tier, no ongoing cost. Analyzes pasted text (messages,
emails, DMs) for social engineering and phishing tactics, distinct from
url_checker.py which handles links.
"""

import os
import json
from openai import OpenAI

client = OpenAI(
    base_url=os.environ.get("GROQ_ENDPOINT", "https://api.groq.com/openai/v1"),
    api_key=os.environ.get("GROQ_API_KEY"),
)

MODEL = os.environ.get("GROQ_MODEL", "openai/gpt-oss-120b")

SYSTEM_PROMPT = """You are a social engineering and phishing detection expert focused on \
tactics used against individuals in Nigeria and Africa (SIM swap pretexting, BVN phishing, \
romance scams, fake job offers, impersonation of banks/telcos/government agencies, urgency \
and fear tactics, requests for OTPs/PINs/personal identifiers).

Analyze the given message and respond ONLY in this exact JSON format - no text outside the JSON:
{
  "is_threat": true or false,
  "threat_type": "specific tactic name, or 'None detected'",
  "severity": "CRITICAL" or "HIGH" or "MEDIUM" or "LOW" or "NONE",
  "confidence": "HIGH" or "MEDIUM" or "LOW",
  "red_flags": ["specific manipulative phrase or tactic 1", "..."],
  "recommended_action": "one clear, specific sentence telling the user what to do right now"
}"""


def analyze_message(message):
    """Returns a dict with threat analysis for a pasted message/email/DM."""
    try:
        response = client.chat.completions.create(
            model=MODEL,
            messages=[
                {"role": "system", "content": SYSTEM_PROMPT},
                {"role": "user", "content": message}
            ],
            temperature=0.3,
        )
        text = response.choices[0].message.content.strip()
        if text.startswith("```"):
            text = text.strip("`")
            if text.startswith("json"):
                text = text[4:]
        return json.loads(text)
    except json.JSONDecodeError:
        return {
            "is_threat": True,
            "threat_type": "Suspicious Activity",
            "severity": "MEDIUM",
            "confidence": "LOW",
            "red_flags": ["Could not fully parse the analysis"],
            "recommended_action": "Be cautious with this message and avoid sharing personal information."
        }
    except Exception as e:
        return {
            "is_threat": None,
            "threat_type": "Analysis unavailable",
            "severity": "UNKNOWN",
            "confidence": "NONE",
            "red_flags": [],
            "recommended_action": f"Analysis service error: {str(e)}"
        }
