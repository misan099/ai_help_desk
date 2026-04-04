import streamlit as st

from helper import analyze_ticket, build_rule_based_result, get_model_name, get_model_status


EXAMPLE_PROMPTS = {
    "Phishing email": "I received an email saying my Microsoft 365 password expires today and it asked me to verify through a link. I already clicked it on my work laptop.",
    "VPN outage": "Our sales team cannot connect to the VPN this morning and shared drives are unavailable for multiple users.",
    "Locked account": "I cannot sign in after changing my password yesterday, and the authenticator code is not working either.",
    "Slow device": "My computer is extremely slow, random popups keep appearing, and antivirus showed a warning.",
}


st.set_page_config(
    page_title="AI Help Desk Assistant",
    page_icon="IT",
    layout="wide",
)

if "ticket_input" not in st.session_state:
    st.session_state.ticket_input = ""

if "history" not in st.session_state:
    st.session_state.history = []


st.markdown(
    """
    <style>
    :root {
        --panel: rgba(255, 252, 247, 0.92);
        --panel-strong: #fffaf2;
        --ink: #1e2430;
        --muted: #5f6777;
        --border: rgba(45, 55, 72, 0.12);
        --accent: #14532d;
        --shadow: 0 22px 70px rgba(22, 28, 45, 0.10);
        --rose: #9f1239;
        --amber: #b7791f;
    }

    .stApp {
        background:
            radial-gradient(circle at top left, rgba(20, 83, 45, 0.15), transparent 28%),
            radial-gradient(circle at top right, rgba(159, 18, 57, 0.11), transparent 24%),
            linear-gradient(180deg, #f7f1e8 0%, #efe6d8 100%);
        color: var(--ink);
    }

    .block-container {
        padding-top: 1.8rem;
        padding-bottom: 2rem;
        max-width: 1220px;
    }

    .hero {
        background: linear-gradient(135deg, rgba(255,255,255,0.88), rgba(255,248,238,0.78));
        border: 1px solid var(--border);
        box-shadow: var(--shadow);
        border-radius: 28px;
        padding: 2rem;
        margin-bottom: 1.25rem;
        backdrop-filter: blur(8px);
    }

    .eyebrow {
        color: #166534;
        font-size: 0.8rem;
        font-weight: 700;
        letter-spacing: 0.14em;
        text-transform: uppercase;
        margin-bottom: 0.8rem;
    }

    .hero h1 {
        font-size: 3rem;
        line-height: 1.02;
        margin: 0 0 0.6rem 0;
        color: var(--ink);
    }

    .hero p, .body-copy {
        font-size: 1rem;
        line-height: 1.7;
        color: var(--muted);
    }

    .glass-card {
        background: var(--panel);
        border: 1px solid var(--border);
        box-shadow: var(--shadow);
        border-radius: 24px;
        padding: 1.15rem 1.2rem;
    }

    .metric-card {
        background: var(--panel-strong);
        border: 1px solid var(--border);
        border-radius: 20px;
        padding: 1rem 1.05rem;
        min-height: 112px;
    }

    .metric-label {
        font-size: 0.76rem;
        text-transform: uppercase;
        letter-spacing: 0.08em;
        color: var(--muted);
        margin-bottom: 0.35rem;
    }

    .metric-value {
        font-size: 1.4rem;
        font-weight: 700;
        color: var(--ink);
        line-height: 1.2;
    }

    .section-title {
        font-size: 1.02rem;
        font-weight: 700;
        color: var(--ink);
        margin-bottom: 0.55rem;
    }

    .step, .signal, .question, .history-card {
        background: rgba(255,255,255,0.68);
        border: 1px solid var(--border);
        border-radius: 16px;
        padding: 0.9rem 1rem;
        margin-bottom: 0.7rem;
    }

    .step strong, .signal strong, .question strong {
        color: var(--accent);
    }

    .priority-pill {
        display: inline-block;
        border-radius: 999px;
        padding: 0.45rem 0.9rem;
        font-size: 0.85rem;
        font-weight: 700;
        letter-spacing: 0.04em;
        text-transform: uppercase;
        margin-top: 0.55rem;
    }

    .preview-box {
        background: linear-gradient(180deg, rgba(20, 83, 45, 0.08), rgba(255,255,255,0.55));
        border: 1px solid var(--border);
        border-radius: 20px;
        padding: 1rem 1.1rem;
        color: var(--muted);
        min-height: 190px;
    }

    .status-box {
        border-radius: 18px;
        padding: 0.95rem 1rem;
        margin-bottom: 0.9rem;
        border: 1px solid var(--border);
        background: rgba(255,255,255,0.72);
    }

    .stTextArea textarea {
        min-height: 240px;
        border-radius: 18px;
        background: rgba(255, 252, 247, 0.95);
        border: 1px solid rgba(30, 36, 48, 0.14);
        color: var(--ink);
        font-size: 1rem;
        line-height: 1.65;
    }

    .stButton button {
        width: 100%;
        border-radius: 16px;
        border: none;
        padding: 0.85rem 1rem;
        font-weight: 700;
        background: linear-gradient(135deg, #166534, #0f3d27);
        color: white;
        box-shadow: 0 14px 30px rgba(15, 61, 39, 0.25);
    }

    @media (max-width: 900px) {
        .hero h1 {
            font-size: 2.25rem;
        }
    }
    </style>
    """,
    unsafe_allow_html=True,
)


def render_metric(label: str, value: str) -> None:
    st.markdown(
        f"""
        <div class="metric-card">
            <div class="metric-label">{label}</div>
            <div class="metric-value">{value}</div>
        </div>
        """,
        unsafe_allow_html=True,
    )


def render_cards(title: str, items: list[str], card_class: str, label: str) -> None:
    st.markdown(f'<div class="section-title">{title}</div>', unsafe_allow_html=True)
    for index, item in enumerate(items, start=1):
        st.markdown(
            f"""
            <div class="{card_class}">
                <strong>{label} {index}</strong><br>{item}
            </div>
            """,
            unsafe_allow_html=True,
        )


def load_example(prompt: str) -> None:
    st.session_state.ticket_input = prompt


status = get_model_status()
model_name = get_model_name()

with st.sidebar:
    st.markdown("### Control Center")
    st.markdown(
        f"""
        <div class="status-box">
            <div class="metric-label">AI model</div>
            <div class="metric-value" style="font-size:1.1rem;">{model_name}</div>
            <div class="body-copy" style="font-size:0.92rem;">{status['status']}: {status['detail']}</div>
        </div>
        """,
        unsafe_allow_html=True,
    )

    st.markdown("### Example tickets")
    for label, prompt in EXAMPLE_PROMPTS.items():
        st.button(label, on_click=load_example, args=(prompt,), use_container_width=True)

    if st.session_state.history:
        st.markdown("### Recent analyses")
        for item in st.session_state.history[:4]:
            st.markdown(
                f"""
                <div class="history-card">
                    <strong>{item['category']}</strong><br>
                    {item['summary']}
                </div>
                """,
                unsafe_allow_html=True,
            )


st.markdown(
    """
    <div class="hero">
        <div class="eyebrow">AI-Enhanced IT Triage</div>
        <h1>Make support tickets smarter, faster, and easier to act on.</h1>
        <p>
            This upgraded workspace gives you a live triage preview, stronger signal detection,
            follow-up questions for the help desk, and a cleaner dashboard for escalating the right
            incidents quickly.
        </p>
    </div>
    """,
    unsafe_allow_html=True,
)

top_cols = st.columns([1.2, 0.8], gap="large")

with top_cols[0]:
    st.markdown('<div class="glass-card">', unsafe_allow_html=True)
    st.markdown('<div class="section-title">Describe the issue</div>', unsafe_allow_html=True)
    user_input = st.text_area(
        "Issue description",
        key="ticket_input",
        placeholder=(
            "Example: Several employees cannot access the VPN, one user clicked a suspicious link, "
            "or Outlook keeps crashing with an error after this morning's update."
        ),
        label_visibility="collapsed",
    )
    analyze = st.button("Analyze Ticket")
    st.markdown("</div>", unsafe_allow_html=True)

with top_cols[1]:
    preview = build_rule_based_result(user_input) if user_input.strip() else None
    st.markdown('<div class="glass-card">', unsafe_allow_html=True)
    st.markdown('<div class="section-title">Live triage preview</div>', unsafe_allow_html=True)
    if preview:
        pill_style = (
            f"background:{preview['severity_color']}15; color:{preview['severity_color']}; "
            f"border:1px solid {preview['severity_color']}35;"
        )
        st.markdown(
            f"""
            <div class="preview-box">
                <div class="metric-label">Likely category</div>
                <div class="metric-value" style="font-size:1.2rem;">{preview['category']}</div>
                <div class="priority-pill" style="{pill_style}">{preview['priority']} priority</div>
                <div style="margin-top:0.8rem;"><strong>Impact:</strong> {preview['impact']}</div>
                <div style="margin-top:0.8rem;"><strong>Escalation:</strong> {preview['escalation_path']}</div>
            </div>
            """,
            unsafe_allow_html=True,
        )
    else:
        st.markdown(
            """
            <div class="preview-box">
                Start typing an issue to preview category, urgency, and likely escalation path
                before running the full analysis.
            </div>
            """,
            unsafe_allow_html=True,
        )
    st.markdown("</div>", unsafe_allow_html=True)


if analyze:
    if not user_input.strip():
        st.warning("Enter an issue first so the assistant has something to analyze.")
    else:
        result = analyze_ticket(user_input)
        st.session_state.history.insert(
            0,
            {
                "category": result["category"],
                "summary": result["summary"],
            },
        )
        st.session_state.history = st.session_state.history[:6]

        pill_style = (
            f"background:{result['severity_color']}15; color:{result['severity_color']}; "
            f"border:1px solid {result['severity_color']}35;"
        )

        st.markdown("### Triage Result")
        metric_cols = st.columns(5, gap="medium")
        with metric_cols[0]:
            render_metric("Category", str(result["category"]))
        with metric_cols[1]:
            render_metric("Priority", str(result["priority"]))
        with metric_cols[2]:
            render_metric("Impact", str(result["impact"]))
        with metric_cols[3]:
            render_metric("Confidence", str(result["confidence"]))
        with metric_cols[4]:
            render_metric("Model", str(result["model_used"]))

        main_cols = st.columns([1.1, 0.9], gap="large")

        with main_cols[0]:
            st.markdown('<div class="glass-card">', unsafe_allow_html=True)
            st.markdown('<div class="section-title">Likely cause</div>', unsafe_allow_html=True)
            st.markdown(f'<div class="body-copy">{result["cause"]}</div>', unsafe_allow_html=True)
            st.markdown(
                f'<div class="priority-pill" style="{pill_style}">{result["priority"]} priority ticket</div>',
                unsafe_allow_html=True,
            )
            st.markdown("</div>", unsafe_allow_html=True)

            st.markdown('<div class="glass-card" style="margin-top:1rem;">', unsafe_allow_html=True)
            render_cards("Recommended next steps", result["steps"], "step", "Step")
            st.markdown("</div>", unsafe_allow_html=True)

            st.markdown('<div class="glass-card" style="margin-top:1rem;">', unsafe_allow_html=True)
            render_cards("Signals detected", result["signals"], "signal", "Signal")
            st.markdown("</div>", unsafe_allow_html=True)

        with main_cols[1]:
            st.markdown('<div class="glass-card">', unsafe_allow_html=True)
            st.markdown('<div class="section-title">Executive summary</div>', unsafe_allow_html=True)
            st.markdown(f'<div class="body-copy">{result["summary"]}</div>', unsafe_allow_html=True)
            st.markdown("</div>", unsafe_allow_html=True)

            st.markdown('<div class="glass-card" style="margin-top:1rem;">', unsafe_allow_html=True)
            st.markdown('<div class="section-title">Escalation path</div>', unsafe_allow_html=True)
            st.markdown(f'<div class="body-copy">{result["escalation_path"]}</div>', unsafe_allow_html=True)
            st.markdown("</div>", unsafe_allow_html=True)

            st.markdown('<div class="glass-card" style="margin-top:1rem;">', unsafe_allow_html=True)
            render_cards(
                "Follow-up questions for the analyst",
                result["follow_up_questions"],
                "question",
                "Question",
            )
            st.markdown("</div>", unsafe_allow_html=True)
