const state = {
  dashboard: window.__INITIAL_DASHBOARD__ || {},
};

const issueInput = document.getElementById("issue-input");
const attachmentInput = document.getElementById("attachment");
const detailModeSelect = document.getElementById("detail-mode");
const platformSelect = document.getElementById("platform");
const issueAgeSelect = document.getElementById("issue-age");
const previewButton = document.getElementById("preview-button");
const analyzeButton = document.getElementById("analyze-button");
const ticketButton = document.getElementById("ticket-button");
const helpfulButton = document.getElementById("helpful-button");
const needsWorkButton = document.getElementById("needs-work-button");
const resetButton = document.getElementById("reset-button");
const previewCard = document.getElementById("preview-card");
const conversationList = document.getElementById("conversation-list");
const resultRoot = document.getElementById("result-root");
const historyList = document.getElementById("history-list");
const ticketList = document.getElementById("ticket-list");
const feedbackList = document.getElementById("feedback-list");
const attachmentMeta = document.getElementById("attachment-meta");
const messageBanner = document.getElementById("message-banner");

function setBanner(message, level = "info") {
  messageBanner.textContent = message;
  messageBanner.className = `message-banner ${level}`;
}

function clearBanner() {
  messageBanner.textContent = "";
  messageBanner.className = "message-banner hidden";
}

function getFormData() {
  const formData = new FormData();
  formData.append("issue", issueInput.value.trim());
  formData.append("detail_mode", detailModeSelect.value);
  formData.append("platform", platformSelect.value);
  formData.append("issue_age", issueAgeSelect.value);
  if (attachmentInput.files[0]) {
    formData.append("attachment", attachmentInput.files[0]);
  }
  return formData;
}

function severityStyle(color) {
  return `background:${color}15; color:${color}; border:1px solid ${color}35;`;
}

function renderStackList(element, items, renderer, emptyText) {
  if (!items || items.length === 0) {
    element.innerHTML = `<div class="empty-state small">${emptyText}</div>`;
    return;
  }
  element.innerHTML = items.map(renderer).join("");
}

function renderPreview(preview) {
  if (!preview) {
    previewCard.innerHTML = "Start typing to preview the likely category, urgency, and escalation path.";
    previewCard.className = "empty-state";
    return;
  }

  previewCard.className = "item-card";
  previewCard.innerHTML = `
    <div class="item-label">Likely category</div>
    <div class="metric-value">${preview.category}</div>
    <div class="priority-pill" style="${severityStyle(preview.severity_color)}">${preview.priority} priority</div>
    <div class="item-body" style="margin-top:0.75rem;"><strong>Impact:</strong> ${preview.impact}</div>
    <div class="item-body" style="margin-top:0.45rem;"><strong>Confidence:</strong> ${preview.confidence}</div>
    <div class="item-body" style="margin-top:0.45rem;"><strong>Escalation:</strong> ${preview.escalation_path}</div>
  `;
}

function renderConversation(conversation) {
  renderStackList(
    conversationList,
    conversation,
    (entry) => `
      <div class="bubble ${entry.role}">
        <div class="bubble-label">${entry.role === "user" ? "User" : "Assistant"}</div>
        <div class="bubble-body">${entry.message}</div>
      </div>
    `,
    "Your session conversation will appear here after analysis."
  );
}

function renderHistory(history) {
  renderStackList(
    historyList,
    history,
    (item) => `
      <div class="record-card">
        <strong>${item.category}</strong> | ${item.priority}<br>
        <span class="item-body">${item.summary}</span>
      </div>
    `,
    "No analyses yet."
  );
}

function renderTickets(tickets) {
  renderStackList(
    ticketList,
    tickets,
    (ticket) => `
      <div class="record-card">
        <strong>${ticket.ticket_id}</strong><br>
        ${ticket.category} | ${ticket.priority}<br>
        <span class="item-body">${ticket.summary}</span>
      </div>
    `,
    "No tickets created yet."
  );
}

function renderFeedback(feedback) {
  renderStackList(
    feedbackList,
    feedback,
    (item) => `
      <div class="record-card">
        <strong>${item.feedback}</strong><br>
        ${item.category} | ${item.priority}
      </div>
    `,
    "No feedback yet."
  );
}

function renderListSection(title, items, label) {
  if (!items || items.length === 0) {
    return "";
  }
  return `
    <div class="analysis-section">
      <div class="section-title">${title}</div>
      ${items
        .map(
          (item, index) => `
            <div class="item-card">
              <strong>${label} ${index + 1}</strong><br>${item}
            </div>
          `
        )
        .join("")}
    </div>
  `;
}

function renderKnowledge(articles) {
  if (!articles || articles.length === 0) {
    return "";
  }
  return `
    <div class="analysis-section">
      <div class="section-title">Knowledge base guidance</div>
      <div class="knowledge-list">
        ${articles
          .map(
            (article) => `
              <div class="item-card">
                <strong>${article.title}</strong><br>${article.summary}
              </div>
            `
          )
          .join("")}
      </div>
    </div>
  `;
}

function renderResult(result) {
  if (!result) {
    resultRoot.innerHTML = `<div class="empty-state">Run an analysis to see the full help desk response.</div>`;
    return;
  }

  resultRoot.innerHTML = `
    <div class="metrics-row">
      <div class="metric-card"><div class="item-label">Category</div><div class="metric-value">${result.category}</div></div>
      <div class="metric-card"><div class="item-label">Priority</div><div class="metric-value">${result.priority}</div></div>
      <div class="metric-card"><div class="item-label">Impact</div><div class="metric-value">${result.impact}</div></div>
      <div class="metric-card"><div class="item-label">Confidence</div><div class="metric-value">${result.confidence}</div></div>
      <div class="metric-card"><div class="item-label">Model</div><div class="metric-value">${result.model_used}</div></div>
    </div>
    <div class="analysis-grid">
      <div class="analysis-section">
        <div class="item-card">
          <div class="section-title">Assistant response</div>
          <div class="item-body">${result.response_message}</div>
          <div class="priority-pill" style="${severityStyle(result.severity_color)}">${result.priority} priority</div>
        </div>
        ${renderListSection("Recommended steps", result.steps, "Step")}
        ${renderListSection("Follow-up questions", result.follow_up_questions, "Question")}
      </div>
      <div class="analysis-section">
        <div class="item-card">
          <div class="section-title">Likely cause</div>
          <div class="item-body">${result.cause}</div>
        </div>
        ${renderListSection("Detected signals", result.signals, "Signal")}
        <div class="item-card">
          <div class="section-title">Escalation path</div>
          <div class="item-body">${result.escalation_path}</div>
        </div>
        ${renderKnowledge(result.knowledge_articles)}
      </div>
    </div>
  `;
}

function applyDashboard(dashboard) {
  state.dashboard = dashboard;
  document.getElementById("model-name").textContent = dashboard.model_name;
  document.getElementById("model-status").textContent = `${dashboard.model_status.status}: ${dashboard.model_status.detail}`;
  renderConversation(dashboard.conversation);
  renderHistory(dashboard.analysis_history);
  renderTickets(dashboard.created_tickets);
  renderFeedback(dashboard.feedback_log);
  renderResult(dashboard.latest_result);
}

async function postForm(url, formData) {
  const response = await fetch(url, {
    method: "POST",
    body: formData,
  });
  const data = await response.json();
  if (!response.ok || !data.ok) {
    throw new Error(data.error || "Request failed");
  }
  return data;
}

previewButton.addEventListener("click", async () => {
  clearBanner();
  try {
    const data = await postForm("/api/preview", getFormData());
    renderPreview(data.preview);
  } catch (error) {
    setBanner(error.message, "error");
  }
});

analyzeButton.addEventListener("click", async () => {
  clearBanner();
  setBanner("Analyzing issue...", "info");
  try {
    const data = await postForm("/api/analyze", getFormData());
    applyDashboard(data.dashboard);
    renderPreview(data.dashboard.latest_result);
    setBanner("Analysis completed.", "success");
  } catch (error) {
    setBanner(error.message, "error");
  }
});

ticketButton.addEventListener("click", async () => {
  clearBanner();
  try {
    const data = await postForm("/api/ticket", getFormData());
    applyDashboard(data.dashboard);
    setBanner(`Ticket ${data.ticket.ticket_id} created.`, "success");
  } catch (error) {
    setBanner(error.message, "error");
  }
});

helpfulButton.addEventListener("click", async () => {
  clearBanner();
  try {
    const formData = new FormData();
    formData.append("feedback", "Helpful");
    const data = await postForm("/api/feedback", formData);
    applyDashboard(data.dashboard);
    setBanner("Feedback saved.", "success");
  } catch (error) {
    setBanner(error.message, "error");
  }
});

needsWorkButton.addEventListener("click", async () => {
  clearBanner();
  try {
    const formData = new FormData();
    formData.append("feedback", "Needs Work");
    const data = await postForm("/api/feedback", formData);
    applyDashboard(data.dashboard);
    setBanner("Feedback saved.", "success");
  } catch (error) {
    setBanner(error.message, "error");
  }
});

resetButton.addEventListener("click", async () => {
  clearBanner();
  try {
    const data = await postForm("/api/reset", new FormData());
    applyDashboard(data.dashboard);
    renderPreview(null);
    issueInput.value = "";
    attachmentInput.value = "";
    attachmentMeta.textContent = "No attachment selected.";
    setBanner("Session reset.", "success");
  } catch (error) {
    setBanner(error.message, "error");
  }
});

attachmentInput.addEventListener("change", () => {
  const file = attachmentInput.files[0];
  attachmentMeta.textContent = file
    ? `Attached: ${file.name} (${(file.size / 1024).toFixed(1)} KB)`
    : "No attachment selected.";
});

document.querySelectorAll(".example-button").forEach((button) => {
  button.addEventListener("click", () => {
    issueInput.value = button.dataset.prompt || "";
  });
});

applyDashboard(state.dashboard);
