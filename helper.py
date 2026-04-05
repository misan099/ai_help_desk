import json
import os
from datetime import datetime
from typing import Dict, List, Optional

import requests


CATEGORY_RULES = {
    "Password/Login": [
        "password",
        "login",
        "log in",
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
    "Network/Wi-Fi": [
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
    "Email Issues": [
        "email",
        "outlook",
        "mailbox",
        "inbox",
        "attachment",
        "calendar",
    ],
    "Device Problems": [
        "laptop",
        "device",
        "computer",
        "monitor",
        "keyboard",
        "screen",
        "battery",
        "startup",
    ],
    "Software Installation": [
        "install",
        "installation",
        "application error",
        "update failed",
        "permission denied",
        "software",
        "excel",
        "word",
        "teams",
    ],
    "Security/Phishing": [
        "phishing",
        "suspicious email",
        "verify your account",
        "reset password link",
        "strange link",
        "spoofed",
        "fraudulent",
        "fake email",
        "unexpected attachment",
        "malware",
        "virus",
        "ransomware",
        "trojan",
        "popup",
        "pop-up",
    ],
    "Printer Problems": [
        "printer",
        "printing",
        "print queue",
        "paper jam",
        "offline printer",
        "scanner",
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

KNOWLEDGE_BASE = {
    "Password/Login": [
        {
            "title": "Password Reset Guide",
            "summary": "Use the approved password reset portal and confirm the user can complete MFA after reset.",
        },
        {
            "title": "Account Lockout Handling",
            "summary": "Check failed sign-in attempts, recent password changes, and device-specific cached credentials.",
        },
    ],
    "Network/Wi-Fi": [
        {
            "title": "VPN Connectivity Checklist",
            "summary": "Validate internet access first, then confirm VPN credentials, gateway reachability, and certificate status.",
        },
        {
            "title": "Wi-Fi Troubleshooting Guide",
            "summary": "Compare one-device versus multi-user impact, SSID availability, and whether wired access still works.",
        },
    ],
    "Email Issues": [
        {
            "title": "Email Client Recovery",
            "summary": "Confirm mailbox access in webmail, then isolate whether the problem is client-side sync or service-side.",
        },
        {
            "title": "Attachment and Delivery Issues",
            "summary": "Check mailbox quota, blocked file types, and mail security rules before escalating.",
        },
    ],
    "Device Problems": [
        {
            "title": "Device Health Triage",
            "summary": "Collect symptoms, recent changes, and whether the issue survives a restart or safe mode check.",
        },
        {
            "title": "Performance Troubleshooting",
            "summary": "Review startup load, disk space, background apps, and any recent updates or alerts.",
        },
    ],
    "Software Installation": [
        {
            "title": "Approved Software Install Process",
            "summary": "Verify licensing, admin rights, endpoint policy, and whether the install source is trusted.",
        },
        {
            "title": "App Crash and Update Recovery",
            "summary": "Capture the error, confirm version, and test if the issue started right after an update.",
        },
    ],
    "Security/Phishing": [
        {
            "title": "Suspicious Email Response",
            "summary": "Do not click links or open attachments, and report the message through the approved security workflow.",
        },
        {
            "title": "Malware Containment",
            "summary": "Isolate the device, preserve evidence, and escalate quickly if compromise or encryption is suspected.",
        },
    ],
    "Printer Problems": [
        {
            "title": "Printer Offline Workflow",
            "summary": "Check power, network path, queue state, and whether other users can reach the same printer.",
        },
        {
            "title": "Print Queue Recovery",
            "summary": "Clear stuck jobs, restart the spooler if available, and confirm the correct printer is selected.",
        },
    ],
    "General IT Support": [
        {
            "title": "General Intake Checklist",
            "summary": "Capture the affected system, exact error, recent changes, and whether the issue is reproducible.",
        }
    ],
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
        scores["Security/Phishing"] += 2

    if any(word in text for word in ["password", "login", "mfa", "account"]) and "email" not in text:
        scores["Password/Login"] += 1

    best_category = max(scores, key=scores.get)
    return best_category if scores[best_category] > 0 else "General IT Support"


def detect_priority_rules(ticket_text: str, category: str) -> str:
    text = _normalize(ticket_text)

    if category == "Security/Phishing":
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


def infer_confidence(ticket_text: str, category: str) -> str:
    text = _normalize(ticket_text)
    matched = 0
    for phrase in CATEGORY_RULES.get(category, []):
        if phrase in text:
            matched += 1

    if category == "General IT Support":
        return "Low"
    if matched >= 2:
        return "High"
    return "Medium"


def extract_signals(ticket_text: str, category: str, priority: str, context: Optional[Dict[str, str]] = None) -> List[str]:
    text = _normalize(ticket_text)
    signals: List[str] = []

    if category != "General IT Support":
        signals.append(f"Matched {category.lower()} patterns in the issue description.")

    if "email" in text and category == "Security/Phishing":
        signals.append("The report includes an email-based threat indicator.")

    if "vpn" in text or "wifi" in text or "internet" in text:
        signals.append("Connectivity terms suggest a network path or access problem.")

    if "password" in text or "mfa" in text or "login" in text:
        signals.append("Authentication language points to identity or access friction.")

    if any(term in text for term in ["everyone", "team", "office"]):
        signals.append("The wording suggests the issue may affect multiple users.")

    if context and context.get("platform") and context["platform"] != "Not specified":
        signals.append(f"Platform context provided: {context['platform']}.")

    if context and context.get("screenshot_attached") == "Yes":
        signals.append("A screenshot was attached for additional troubleshooting context.")

    if priority == "High":
        signals.append("Severity indicators justify immediate attention or escalation.")

    return signals[:5] or ["The ticket needs more detail for stronger signal extraction."]


def build_follow_up_questions(category: str, priority: str, context: Optional[Dict[str, str]] = None) -> List[str]:
    question_map = {
        "Password/Login": [
            "Are you locked out everywhere or only on one device?",
            "Did the password fail, or is MFA the step that broke?",
            "Have you received any unexpected sign-in alerts?",
        ],
        "Network/Wi-Fi": [
            "Is the issue affecting one user or multiple users?",
            "Does the problem happen on Wi-Fi, VPN, or both?",
            "Can you reach any internal tools or public websites?",
        ],
        "Email Issues": [
            "Can you access the mailbox through webmail?",
            "Is the issue sending, receiving, syncing, or opening attachments?",
            "Did this start after a password change or update?",
        ],
        "Device Problems": [
            "What exact behavior is the device showing right now?",
            "Did the problem start after an update, restart, or new app install?",
            "Is the device usable at all, or is work fully blocked?",
        ],
        "Software Installation": [
            "What app are you trying to install or open?",
            "Do you see a permission or compatibility error message?",
            "Is this software company-approved and previously working?",
        ],
        "Security/Phishing": [
            "Did you click the link or open the attachment?",
            "Did you enter a password, MFA code, or payment information?",
            "Has the message already been reported to security?",
        ],
        "Printer Problems": [
            "Is the printer offline for just you or for other users too?",
            "Do you see a queue error, paper jam, or connection error?",
            "Can you print to a different printer successfully?",
        ],
        "General IT Support": [
            "What system or tool is affected?",
            "Can you reproduce the issue consistently?",
            "What changed right before the problem started?",
        ],
    }

    questions = list(question_map.get(category, question_map["General IT Support"]))
    if context and context.get("platform", "Not specified") == "Not specified":
        questions.insert(0, "Are you using Windows, Mac, or another device?")
    if priority == "High":
        questions = questions[:2] + ["Does this require immediate human escalation to reduce risk or downtime?"]
    return questions[:3]


def build_escalation_path(category: str, priority: str, impact: str, confidence: str) -> str:
    if priority == "High" and category == "Security/Phishing":
        return "Escalate immediately to security or senior IT support and begin containment."
    if priority == "High":
        return "Escalate immediately to senior IT support and track it as a work-stopping issue."
    if impact == "Multi-user impact":
        return "Escalate to infrastructure or service owners because the issue may be broader than one user."
    if confidence == "Low":
        return "Collect more detail first, then route to a human analyst if the issue remains unclear."
    if priority == "Medium":
        return "Handle through normal triage, but watch for repeat reports or spread."
    return "Handle through the standard queue and escalate only if symptoms grow or recovery fails."


def get_knowledge_articles(category: str) -> List[Dict[str, str]]:
    return KNOWLEDGE_BASE.get(category, KNOWLEDGE_BASE["General IT Support"])[:2]


def build_playbook(category: str) -> Dict[str, object]:
    playbooks = {
        "Password/Login": {
            "cause": "The issue likely involves credentials, account lockout, or MFA validation.",
            "steps": [
                "Confirm the username, password, and MFA method being used.",
                "Use the approved password reset or account unlock workflow.",
                "Escalate quickly if there are suspicious sign-in alerts or repeated failures.",
            ],
            "summary": "This looks like an identity or account access issue. Verification and recovery steps should resolve most routine cases.",
        },
        "Network/Wi-Fi": {
            "cause": "The device may be disconnected, the VPN may be unstable, or an upstream network service may be unavailable.",
            "steps": [
                "Check whether public websites or internal tools are reachable.",
                "Reconnect Wi-Fi or VPN and test again.",
                "If more than one user is affected, treat it as a broader service issue.",
            ],
            "summary": "This appears to be a network or connectivity issue. A few checks can determine whether it is local or wider impact.",
        },
        "Email Issues": {
            "cause": "The issue may be caused by client sync problems, mailbox access issues, or mail security policies.",
            "steps": [
                "Check whether the mailbox works in webmail.",
                "Capture the exact error and whether the problem is sending, receiving, or syncing.",
                "Review recent password changes, storage limits, or blocked attachments.",
            ],
            "summary": "This looks like an email service or client issue. Isolating webmail access is the fastest first check.",
        },
        "Device Problems": {
            "cause": "The device may be affected by performance issues, hardware faults, or a recent system change.",
            "steps": [
                "Restart the device if that can be done safely.",
                "Capture the exact symptoms, including any alerts or errors.",
                "Check whether the issue began after an update, install, or hardware change.",
            ],
            "summary": "This appears to be a device-level issue. Symptoms and recent changes will help narrow the cause quickly.",
        },
        "Software Installation": {
            "cause": "The issue may involve application permissions, policy restrictions, or a failed update or install.",
            "steps": [
                "Confirm the app name, version, and exact error.",
                "Check if the software is approved and whether admin rights are required.",
                "Retry after verifying compatibility and install source.",
            ],
            "summary": "This looks like an application or installation problem. Approval, permissions, and version details matter here.",
        },
        "Security/Phishing": {
            "cause": "The report contains indicators of phishing, compromise, or malicious software activity.",
            "steps": [
                "Do not click links, open attachments, or continue interacting with the suspicious content.",
                "Report the message or incident through the approved security process immediately.",
                "If interaction already happened, reset credentials and contain the affected device or account.",
            ],
            "summary": "This should be treated as a security issue. Quick containment and escalation are the safest next steps.",
        },
        "Printer Problems": {
            "cause": "The problem may be caused by offline status, queue blockage, driver issues, or printer connectivity.",
            "steps": [
                "Check whether the printer is powered on and reachable.",
                "Clear stuck jobs and confirm the correct printer is selected.",
                "If others are affected too, escalate it as a shared device problem.",
            ],
            "summary": "This appears to be a printer or queue issue. Connectivity and queue checks usually reveal the next step.",
        },
        "General IT Support": {
            "cause": "The issue does not clearly fit one category yet and needs a little more intake detail.",
            "steps": [
                "Capture the exact error, affected tool, and what changed recently.",
                "Try a basic restart or sign-out and sign-in cycle if appropriate.",
                "Escalate with screenshots or logs if the issue continues.",
            ],
            "summary": "The issue needs more detail for precise triage. A few clarifying checks should identify the right path.",
        },
    }
    return playbooks.get(category, playbooks["General IT Support"])


def generate_response_message(result: Dict[str, object], detail_mode: str = "Detailed") -> str:
    intro = f"I understand the issue. It appears to be a {str(result['priority']).lower()} priority {str(result['category']).lower()} case."
    explanation = str(result["cause"])
    steps = [f"{index}. {step}" for index, step in enumerate(result["steps"], start=1)]
    follow_up = str(result["follow_up_questions"][0]) if result["follow_up_questions"] else "Can you share one more detail about what you see on screen?"

    if detail_mode == "Quick Fix":
        return f"{intro} Try these steps first: {' '.join(steps[:2])} Follow-up: {follow_up}"

    if detail_mode == "Advanced":
        signals = "; ".join(result["signals"][:3])
        return (
            f"{intro} {explanation} Evidence: {signals}. "
            f"Recommended actions: {' '.join(steps)} "
            f"Escalation path: {result['escalation_path']} Follow-up: {follow_up}"
        )

    return (
        f"{intro} {explanation} Recommended actions: {' '.join(steps)} "
        f"Follow-up: {follow_up}"
    )


def create_ticket_record(ticket_text: str, result: Dict[str, object], context: Optional[Dict[str, str]] = None) -> Dict[str, str]:
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M")
    platform = context.get("platform", "Not specified") if context else "Not specified"
    issue_age = context.get("issue_age", "Not specified") if context else "Not specified"

    return {
        "ticket_id": f"HD-{datetime.now().strftime('%m%d%H%M%S')}",
        "created_at": timestamp,
        "category": str(result["category"]),
        "priority": str(result["priority"]),
        "summary": str(result["summary"]),
        "escalation": str(result["escalation_path"]),
        "platform": platform,
        "issue_age": issue_age,
        "description": ticket_text.strip(),
    }


def build_rule_based_result(
    ticket_text: str,
    context: Optional[Dict[str, str]] = None,
    detail_mode: str = "Detailed",
) -> Dict[str, object]:
    category = detect_category_rules(ticket_text)
    priority = detect_priority_rules(ticket_text, category)
    impact = infer_user_impact(ticket_text)
    confidence = infer_confidence(ticket_text, category)
    playbook = build_playbook(category)
    articles = get_knowledge_articles(category)

    result = {
        "category": category,
        "priority": priority,
        "impact": impact,
        "confidence": confidence,
        "model_used": "Rules only",
        "cause": playbook["cause"],
        "steps": playbook["steps"],
        "summary": playbook["summary"],
        "signals": extract_signals(ticket_text, category, priority, context),
        "follow_up_questions": build_follow_up_questions(category, priority, context),
        "escalation_path": build_escalation_path(category, priority, impact, confidence),
        "knowledge_articles": articles,
        "severity_color": SEVERITY_COLORS.get(priority, "#4a5568"),
    }
    result["response_message"] = generate_response_message(result, detail_mode)
    return result


def _merge_with_defaults(candidate: Dict[str, object], fallback: Dict[str, object], detail_mode: str) -> Dict[str, object]:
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
        "response_message",
    ]:
        value = candidate.get(key)
        if isinstance(value, str) and value.strip():
            merged[key] = value.strip()

    for key in ["steps", "signals", "follow_up_questions"]:
        value = candidate.get(key)
        if isinstance(value, list):
            cleaned = [str(item).strip() for item in value if str(item).strip()]
            if cleaned:
                merged[key] = cleaned[:5]

    merged["severity_color"] = SEVERITY_COLORS.get(str(merged["priority"]), "#4a5568")
    merged["response_message"] = generate_response_message(merged, detail_mode)
    return merged


def analyze_ticket(
    ticket_text: str,
    context: Optional[Dict[str, str]] = None,
    detail_mode: str = "Detailed",
) -> Dict[str, object]:
    fallback = build_rule_based_result(ticket_text, context=context, detail_mode=detail_mode)
    url = "http://localhost:11434/api/generate"
    model_name = get_model_name()

    context_lines = []
    if context:
        for key, value in context.items():
            if value and value != "Not specified":
                context_lines.append(f"- {key.replace('_', ' ').title()}: {value}")

    prompt = f"""
You are a professional, friendly IT support assistant.

Analyze the user issue and respond for a help desk system. Be calm, clear, step-by-step, and safe.

User issue:
\"\"\"{ticket_text}\"\"\"

Known context:
{chr(10).join(context_lines) if context_lines else "- No extra context provided"}

Rule-based baseline:
- Category: {fallback["category"]}
- Priority: {fallback["priority"]}
- Impact: {fallback["impact"]}
- Confidence: {fallback["confidence"]}

Return only valid JSON with this exact structure:
{{
  "category": "Password/Login | Network/Wi-Fi | Email Issues | Device Problems | Software Installation | Security/Phishing | Printer Problems | General IT Support",
  "priority": "Low | Medium | High",
  "impact": "short phrase",
  "confidence": "Low | Medium | High",
  "model_used": "{model_name}",
  "cause": "1 short sentence",
  "steps": ["step 1", "step 2", "step 3"],
  "summary": "2 short sentences max",
  "signals": ["short signal", "short signal"],
  "follow_up_questions": ["question", "question", "question"],
  "escalation_path": "1 short sentence"
}}

Instructions:
- Prefer the baseline unless the issue strongly supports a better category.
- High priority is required for security risk, compromise, or work-stopping outages.
- Keep answers practical for non-expert users.
- Ask useful follow-up questions instead of guessing.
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
        return _merge_with_defaults(parsed, fallback, detail_mode)
    except Exception as exc:
        fallback["confidence"] = "Low"
        fallback["model_used"] = "Rules only"
        fallback["summary"] = (
            f"{fallback['summary']} Local AI was unavailable, so the built-in help desk logic handled this request. "
            f"Error: {str(exc)}"
        )
        fallback["response_message"] = generate_response_message(fallback, detail_mode)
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
            "detail": "Ollama is not reachable right now, so the app will use rule-based help desk logic.",
        }
