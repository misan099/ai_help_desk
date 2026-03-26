import json
import requests


def detect_category_rules(ticket_text):
    text = ticket_text.lower()

    phishing_words = ["phishing", "suspicious email", "reset password link", "verify account", "strange link"]
    malware_words = ["virus", "malware", "pop-up", "popup", "slow computer", "random ads"]
    network_words = ["vpn", "wifi", "internet", "network", "cannot connect", "shared drive"]
    account_words = ["locked account", "password reset", "login failed", "mfa", "2fa", "sign in"]

    for word in phishing_words:
        if word in text:
            return "Phishing"

    for word in malware_words:
        if word in text:
            return "Malware"

    for word in network_words:
        if word in text:
            return "Network"

    for word in account_words:
        if word in text:
            return "Account Security"

    return "General IT"


def detect_priority_rules(ticket_text, category):
    text = ticket_text.lower()

    high_words = ["urgent", "immediately", "cannot access", "locked", "breach", "hacked", "suspicious"]
    medium_words = ["slow", "issue", "problem", "error"]

    if category in ["Phishing", "Malware"]:
        return "High"

    for word in high_words:
        if word in text:
            return "High"

    for word in medium_words:
        if word in text:
            return "Medium"

    return "Low"


def analyze_ticket(ticket_text):
    rule_category = detect_category_rules(ticket_text)
    rule_priority = detect_priority_rules(ticket_text, rule_category)

    url = "http://localhost:11434/api/generate"

    prompt = f"""
You are an IT help desk and security triage assistant.

A user submitted this issue:
{ticket_text}

The rule-based pre-check guessed:
Category: {rule_category}
Priority: {rule_priority}

Return only valid JSON in this format:
{{
  "category": "",
  "priority": "",
  "cause": "",
  "steps": ["", "", ""],
  "summary": ""
}}

Rules:
- Keep category as one of:
  Help Desk, Network, Account Security, Phishing, Malware, General IT
- Keep priority as one of:
  Low, Medium, High
- cause should be short
- steps should be simple and practical
- summary should be 2 short sentences
- Use the rule-based guess unless the ticket clearly suggests a better answer
"""

    data = {
        "model": "gemma3",
        "prompt": prompt,
        "format": "json",
        "stream": False
    }

    try:
        response = requests.post(url, json=data, timeout=30)
        result = response.json()
        answer = result["response"]
        final_result = json.loads(answer)

        if "category" not in final_result or final_result["category"] == "":
            final_result["category"] = rule_category

        if "priority" not in final_result or final_result["priority"] == "":
            final_result["priority"] = rule_priority

        return final_result

    except Exception as e:
        return {
            "category": rule_category,
            "priority": rule_priority,
            "cause": "The AI response could not be processed correctly.",
            "steps": [
                "Check if Ollama is running.",
                "Try the problem again with clearer wording.",
                "Check the terminal for errors."
            ],
            "summary": f"Fallback result used because of an error: {str(e)}"
        }