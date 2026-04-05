import os
from typing import Dict, Optional

from flask import Flask, jsonify, render_template, request, session

from helper import (
    analyze_ticket,
    build_rule_based_result,
    create_ticket_record,
    get_model_name,
    get_model_status,
)


EXAMPLE_PROMPTS = {
    "Suspicious email": "I got an email asking me to verify my Microsoft 365 password through a link, and it looks suspicious.",
    "VPN problem": "I cannot connect to the VPN from home, and shared drives are unavailable.",
    "Locked account": "My password was changed yesterday and now I cannot sign in because MFA keeps failing.",
    "Printer offline": "The office printer shows offline and my print jobs are stuck in the queue.",
}

DETAIL_OPTIONS = ["Quick Fix", "Detailed", "Advanced"]
PLATFORM_OPTIONS = ["Not specified", "Windows", "Mac", "Linux", "Mobile"]
ISSUE_AGE_OPTIONS = ["Not specified", "Started today", "1-3 days", "About a week", "Longer than a week"]


app = Flask(__name__)
app.secret_key = os.getenv("FLASK_SECRET_KEY", "local-help-desk-secret")
app.config["MAX_CONTENT_LENGTH"] = 8 * 1024 * 1024


def _default_state() -> Dict[str, object]:
    return {
        "conversation": [],
        "analysis_history": [],
        "created_tickets": [],
        "feedback_log": [],
        "latest_result": None,
    }


def _ensure_state() -> Dict[str, object]:
    for key, value in _default_state().items():
        session.setdefault(key, value)
    return {
        "conversation": session["conversation"],
        "analysis_history": session["analysis_history"],
        "created_tickets": session["created_tickets"],
        "feedback_log": session["feedback_log"],
        "latest_result": session["latest_result"],
    }


def _build_context(form_data: Dict[str, str], file_storage: Optional[object]) -> Dict[str, str]:
    context = {
        "platform": form_data.get("platform", "Not specified"),
        "issue_age": form_data.get("issue_age", "Not specified"),
        "preferred_view": form_data.get("detail_mode", "Detailed"),
        "screenshot_attached": "Yes" if file_storage and getattr(file_storage, "filename", "") else "No",
    }

    if file_storage and getattr(file_storage, "filename", ""):
        file_storage.stream.seek(0, os.SEEK_END)
        size_kb = round(file_storage.stream.tell() / 1024, 1)
        file_storage.stream.seek(0)
        context["attachment_name"] = file_storage.filename
        context["attachment_type"] = file_storage.mimetype or "unknown"
        context["attachment_size"] = f"{size_kb} KB"

    return context


def _serialize_dashboard() -> Dict[str, object]:
    state = _ensure_state()
    return {
        "conversation": state["conversation"][-8:],
        "analysis_history": state["analysis_history"][:8],
        "created_tickets": state["created_tickets"][:6],
        "feedback_log": state["feedback_log"][:10],
        "latest_result": state["latest_result"],
        "model_name": get_model_name(),
        "model_status": get_model_status(),
        "examples": EXAMPLE_PROMPTS,
        "detail_options": DETAIL_OPTIONS,
        "platform_options": PLATFORM_OPTIONS,
        "issue_age_options": ISSUE_AGE_OPTIONS,
    }


@app.get("/")
def index():
    preview = None
    return render_template(
        "index.html",
        dashboard=_serialize_dashboard(),
        preview=preview,
    )


@app.post("/api/preview")
def preview():
    form_data = request.form.to_dict()
    issue_text = form_data.get("issue", "").strip()
    if not issue_text:
        return jsonify({"ok": False, "error": "Describe the issue first."}), 400

    file_storage = request.files.get("attachment")
    context = _build_context(form_data, file_storage)
    result = build_rule_based_result(issue_text, context=context, detail_mode=form_data.get("detail_mode", "Detailed"))
    return jsonify({"ok": True, "preview": result})


@app.post("/api/analyze")
def analyze():
    state = _ensure_state()
    form_data = request.form.to_dict()
    issue_text = form_data.get("issue", "").strip()
    if not issue_text:
        return jsonify({"ok": False, "error": "Describe the issue first."}), 400

    file_storage = request.files.get("attachment")
    context = _build_context(form_data, file_storage)
    detail_mode = form_data.get("detail_mode", "Detailed")
    result = analyze_ticket(issue_text, context=context, detail_mode=detail_mode)

    state["conversation"].append({"role": "user", "message": issue_text})
    state["conversation"].append({"role": "assistant", "message": str(result["response_message"])})
    state["analysis_history"].insert(
        0,
        {
            "category": result["category"],
            "priority": result["priority"],
            "summary": result["summary"],
        },
    )
    state["analysis_history"] = state["analysis_history"][:8]
    session["conversation"] = state["conversation"]
    session["analysis_history"] = state["analysis_history"]
    session["latest_result"] = result
    session.modified = True

    return jsonify({"ok": True, "dashboard": _serialize_dashboard()})


@app.post("/api/ticket")
def create_ticket():
    state = _ensure_state()
    latest_result = state["latest_result"]
    issue_text = request.form.get("issue", "").strip()

    if not latest_result or not issue_text:
        return jsonify({"ok": False, "error": "Analyze an issue before creating a ticket."}), 400

    ticket = create_ticket_record(
        issue_text,
        latest_result,
        {
            "platform": request.form.get("platform", "Not specified"),
            "issue_age": request.form.get("issue_age", "Not specified"),
        },
    )
    state["created_tickets"].insert(0, ticket)
    state["created_tickets"] = state["created_tickets"][:6]
    session["created_tickets"] = state["created_tickets"]
    session.modified = True

    return jsonify({"ok": True, "ticket": ticket, "dashboard": _serialize_dashboard()})


@app.post("/api/feedback")
def feedback():
    state = _ensure_state()
    latest_result = state["latest_result"]
    feedback_value = request.form.get("feedback", "").strip()
    if not latest_result or not feedback_value:
        return jsonify({"ok": False, "error": "Analyze an issue before leaving feedback."}), 400

    item = {
        "category": latest_result["category"],
        "priority": latest_result["priority"],
        "feedback": feedback_value,
    }
    state["feedback_log"].insert(0, item)
    state["feedback_log"] = state["feedback_log"][:10]
    session["feedback_log"] = state["feedback_log"]
    session.modified = True

    return jsonify({"ok": True, "dashboard": _serialize_dashboard()})


@app.post("/api/reset")
def reset():
    for key in _default_state():
        session.pop(key, None)
    session.modified = True
    return jsonify({"ok": True, "dashboard": _serialize_dashboard()})


if __name__ == "__main__":
    app.run(debug=True)
