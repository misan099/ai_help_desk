import json
import os
from typing import Dict, List

import requests


CATEGORY_RULES = {
    "Account Security": [
        "password",
        "login",
        "sign in",
        "signin",
        "mfa",
        "2fa",
        "authenticator",
        "verification code",
        "account locked",
        "reset password",
        "cannot access account",
    ],
    "Network": [
        "wifi",
        "wi-fi",
        "internet",
        "vpn",
        "network",
        "latency",
        "dns",
        "shared drive",
        "server unavailable",
        "cannot connect",
        "connection timeout",
    ],
    "Phishing": [
        "phishing",
        "suspicious email",
        "verify your account",
        "reset password link",
        "strange link",
        "spoofed",
        "fraudulent",
        "fake email",
        "unexpected attachment",
    ],
    "Malware": [
        "virus",
        "malware",
        "ransomware",
        "popup",
        "pop-up",
        "random ads",
        "device is slow",
        "computer is slow",
        "unknown program",
        "antivirus alert",
        "trojan",
    ],
    "Help Desk": [
        "printer",
        "software install",
        "application error",
        "outlook issue",
        "teams issue",
        "monitor",
        "keyboard",
        "laptop",
        "update failed",
        "excel",
        "word",
    ],
}

HIGH_URGENCY_TERMS = [
    "urgent",
    "immediately",
    "asap",
    "breach",
    "hacked",
    "compromised",
    "ransomware",
    "locked out",
    "cannot work",
    "down for everyone",
    "critical",
]

MEDIUM_URGENCY_TERMS = [
    "error",
    "failed",
    "slow",
    "issue",
    "problem",
    "unable",
    "cannot",
    "disconnect",
    "warning",
]

SEVERITY_COLORS = {
    "Low": "#1f7a4d",
    "Medium": "#b7791f",
    "High": "#c53030",
}


def _normalize(text: str) -> str:
    return " ".join(text.lower().strip().split())


def get_model_name() -> str:
    return os.getenv("OLLAMA_MODEL", "gemma3")


def detect_category_rules(ticket_text: str) -> str:
    text = _normalize(ticket_text)
    scores = {category: 0 for category in CATEGORY_RULES}

    for category, phrases in CATEGORY_RULES.items():
        for phrase in phrases:
            if phrase in text:
                scores[category] += 2 if " " in phrase else 1

    if "email" in text and any(word in text for word in ["link", "verify", "attachment", "sender"]):
        scores["Phishing"] += 2

    if any(word in text for word in ["password", "login", "mfa", "account"]) and "email" not in text:
        scores["Account Security"] += 1

    best_category = max(scores, key=scores.get)
    return best_category if scores[best_category] > 0 else "General IT"


def detect_priority_rules(ticket_text: str, category: str) -> str:
    text = _normalize(ticket_text)

    if category in {"Phishing", "Malware"}:
        return "High"

    if any(term in text for term in HIGH_URGENCY_TERMS):
        return "High"

    if any(term in text for term in MEDIUM_URGENCY_TERMS):
        return "Medium"

    return "Low"


def infer_user_impact(ticket_text: str) -> str:
    text = _normalize(ticket_text)

    if any(term in text for term in ["everyone", "team", "office", "multiple users", "whole company"]):
        return "Multi-user impact"

    if any(term in text for term in ["cannot work", "blocked", "locked out", "down"]):
        return "Work blocked"

    if any(term in text for term in ["slow", "intermittent", "sometimes"]):
        return "Degraded service"

    return "Single-user issue"


def extract_signals(ticket_text: str, category: str, priority: str) -> List[str]:
    text = _normalize(ticket_text)
    signals: List[str] = []

    if category != "General IT":
        signals.append(f"Matched {category.lower()} indicators in the ticket text.")

    if "email" in text and category == "Phishing":
        signals.append("The report references an email-based attack vector.")

    if "vpn" in text or "wifi" in text or "internet" in text:
        signals.append("Connectivity keywords suggest a network path issue.")

    if "password" in text or "mfa" in text or "login" in text:
        signals.append("Authentication language points to identity or access friction.")

    if any(term in text for term in ["everyone", "team", "office"]):
        signals.append("Multiple-user wording suggests broader operational impact.")

    if priority == "High":
        signals.append("Urgency or security signals justify immediate attention.")

    return signals[:4] or ["The ticket needs more detail for stronger signal extraction."]


def build_follow_up_questions(category: str, priority: str) -> List[str]:
    question_map = {
        "Account Security": [
            "Is the user locked out everywhere or only on one device?",
            "Did MFA fail, or were the credentials rejected?",
            "Has the user seen any unexpected sign-in alerts?",
        ],
        "Network": [
            "Is the issue affecting one user or multiple users?",
            "Does the problem happen on Wi-Fi, VPN, or both?",
            "Can the user reach any internal tools or websites?",
        ],
        "Phishing": [
            "Did the user click the link or open the attachment?",
            "Was any password, MFA code, or payment information entered?",
            "Has the message already been reported to security?",
        ],
        "Malware": [
            "What suspicious behavior was observed on the device?",
            "Is endpoint protection showing a named detection?",
            "Has the device been isolated from the network?",
        ],
        "Help Desk": [
            "What exact error message appears, if any?",
            "When did the issue start and what changed recently?",
            "Is it isolated to one app, device, or workflow?",
        ],
        "General IT": [
            "What system or tool is affected?",
            "Can the user reproduce the issue consistently?",
            "What changed right before the problem started?",
        ],
    }

    questions = question_map.get(category, question_map["General IT"])
    if priority == "High":
        return questions[:2] + ["Is immediate escalation already needed to avoid wider impact?"]
    return questions


def build_escalation_path(category: str, priority: str, impact: str) -> str:
    if priority == "High" and category in {"Phishing", "Malware", "Account Security"}:
        return "Escalate immediately to security or a senior IT responder and begin containment."

    if priority == "High":
        return "Escalate immediately to senior IT support and track as a work-stopping issue."

    if impact == "Multi-user impact":
        return "Escalate to infrastructure or service owners because the issue may be broader than a single user."

    if priority == "Medium":
        return "Route through normal help desk triage but monitor for spread or repeat reports."

    return "Handle through the standard queue and collect more detail if symptoms change."


def build_rule_based_result(ticket_text: str) -> Dict[str, object]:
    category = detect_category_rules(ticket_text)
    priority = detect_priority_rules(ticket_text, category)
    impact = infer_user_impact(ticket_text)

    playbooks = {
        "Account Security": {
            "cause": "The user likely has an authentication, MFA, or account access issue.",
            "steps": [
                "Confirm the username, password, and MFA method being used.",
                "Try a password reset or account unlock through the approved workflow.",
                "Escalate quickly if the user reports suspicious sign-in activity.",
            ],
            "summary": "This looks like an account access or identity problem. Quick verification and account recovery steps should resolve most cases.",
        },
        "Network": {
            "cause": "The device may be disconnected, the VPN may be unstable, or an upstream service may be unavailable.",
            "steps": [
                "Check whether other sites or internal tools are reachable.",
                "Reconnect Wi-Fi or VPN and test the connection again.",
                "If multiple users are affected, escalate as a broader network outage.",
            ],
            "summary": "This appears to be a connectivity issue. Basic connection checks can confirm whether it is local or wider impact.",
        },
        "Phishing": {
            "cause": "The message may be a phishing attempt trying to steal credentials or deliver malware.",
            "steps": [
                "Do not click links, open attachments, or reply to the sender.",
                "Report the message to security or IT using the approved phishing process.",
                "If the user already interacted with it, reset credentials and review account activity immediately.",
            ],
            "summary": "This has signs of phishing and should be treated as a security incident. Fast reporting and containment matter here.",
        },
        "Malware": {
            "cause": "The device may be running unwanted or malicious software.",
            "steps": [
                "Disconnect the device from the network if suspicious behavior is active.",
                "Run the approved antivirus or endpoint protection scan.",
                "Escalate to security if encryption, repeated popups, or unknown apps are present.",
            ],
            "summary": "This may be a malware issue and should be handled cautiously. Containment and scanning are the immediate priorities.",
        },
        "Help Desk": {
            "cause": "The issue looks like a common device, application, or productivity-tool support request.",
            "steps": [
                "Capture the exact error message, affected app, and when the issue started.",
                "Restart the app or device and retry the action.",
                "Check for updates, permissions, or hardware connection issues.",
            ],
            "summary": "This appears to be a standard help desk request. A few targeted checks should narrow down the cause quickly.",
        },
        "General IT": {
            "cause": "The report does not clearly fit one technical category yet.",
            "steps": [
                "Ask for the exact error, affected system, and what changed recently.",
                "Try a simple restart or sign-out and sign-in cycle.",
                "Escalate with screenshots or logs if the issue continues.",
            ],
            "summary": "The issue needs a bit more detail for precise triage. A few clarifying checks should help identify the next step.",
        },
    }

    base = playbooks.get(category, playbooks["General IT"])
    return {
        "category": category,
        "priority": priority,
        "impact": impact,
        "confidence": "Rule-based",
        "model_used": "Rules only",
        "cause": base["cause"],
        "steps": base["steps"],
        "summary": base["summary"],
        "signals": extract_signals(ticket_text, category, priority),
        "follow_up_questions": build_follow_up_questions(category, priority),
        "escalation_path": build_escalation_path(category, priority, impact),
        "severity_color": SEVERITY_COLORS.get(priority, "#4a5568"),
    }


def _merge_with_defaults(candidate: Dict[str, object], fallback: Dict[str, object]) -> Dict[str, object]:
    merged = dict(fallback)

    for key in [
        "category",
        "priority",
        "impact",
        "confidence",
        "model_used",
        "cause",
        "summary",
        "escalation_path",
    ]:
        value = candidate.get(key)
        if isinstance(value, str) and value.strip():
            merged[key] = value.strip()

    for key in ["steps", "signals", "follow_up_questions"]:
        value = candidate.get(key)
        if isinstance(value, list):
            cleaned = [str(item).strip() for item in value if str(item).strip()]
            if cleaned:
                merged[key] = cleaned[:4]

    merged["severity_color"] = SEVERITY_COLORS.get(merged["priority"], "#4a5568")
    return merged


def analyze_ticket(ticket_text: str) -> Dict[str, object]:
    fallback = build_rule_based_result(ticket_text)
    url = "http://localhost:11434/api/generate"
    model_name = get_model_name()

    prompt = f"""
You are a senior IT help desk and cyber triage analyst.

Analyze the issue below and produce a concise, practical triage result for a support dashboard.

User issue:
\"\"\"{ticket_text}\"\"\"

Rule-based baseline:
- Category: {fallback["category"]}
- Priority: {fallback["priority"]}
- Impact: {fallback["impact"]}

Return only valid JSON with this exact structure:
{{
  "category": "Help Desk | Network | Account Security | Phishing | Malware | General IT",
  "priority": "Low | Medium | High",
  "impact": "short phrase",
  "confidence": "AI-assisted",
  "model_used": "{model_name}",
  "cause": "1 short sentence",
  "steps": ["step 1", "step 2", "step 3"],
  "summary": "2 short sentences max",
  "signals": ["short signal", "short signal"],
  "follow_up_questions": ["question", "question", "question"],
  "escalation_path": "1 short sentence"
}}

Instructions:
- Prefer the baseline unless the user text strongly supports a better category.
- Raise priority to High for clear security risk, account compromise, or work-stopping outages.
- Keep steps action-oriented and safe for a non-expert user.
- Keep signals short and evidence-based.
- Do not add markdown, explanations, or extra keys.
"""

    data = {
        "model": model_name,
        "prompt": prompt,
        "format": "json",
        "stream": False,
    }

    try:
        response = requests.post(url, json=data, timeout=30)
        response.raise_for_status()
        payload = response.json()
        answer = payload.get("response", "{}")
        parsed = json.loads(answer)
        return _merge_with_defaults(parsed, fallback)
    except Exception as exc:
        fallback["confidence"] = "Fallback"
        fallback["model_used"] = "Rules only"
        fallback["summary"] = (
            f"{fallback['summary']} Local AI was unavailable, so this result uses the built-in triage engine. "
            f"Error: {str(exc)}"
        )
        return fallback


def get_model_status() -> Dict[str, str]:
    model_name = get_model_name()
    try:
        response = requests.get("http://localhost:11434/api/tags", timeout=5)
        response.raise_for_status()
        models = response.json().get("models", [])
        installed = {model.get("name", "") for model in models}
        available = any(model_name in name for name in installed)

        if available:
            return {
                "status": "Connected",
                "detail": f"Ollama is reachable and {model_name} looks available.",
            }

        return {
            "status": "Partial",
            "detail": f"Ollama is reachable, but {model_name} was not found in the local model list.",
        }
    except Exception:
        return {
            "status": "Offline",
            "detail": "Ollama is not reachable right now, so the app will use rule-based triage.",
        }
