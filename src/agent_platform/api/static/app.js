/* Zero-build CSP-compliant console: API key stays in closure memory; DOM uses textContent only. */
(function () {
  "use strict";

  let sessionApiKey = null;

  const authForm = document.getElementById("auth-form");
  const apiKeyInput = document.getElementById("api-key-input");
  const connectBtn = document.getElementById("connect-btn");
  const disconnectBtn = document.getElementById("disconnect-btn");
  const identityBar = document.getElementById("identity-bar");
  const identityBadge = document.getElementById("identity-badge");
  const statusMessage = document.getElementById("status-message");

  const runForm = document.getElementById("run-form");
  const agentSelect = document.getElementById("agent-select");
  const modelSelect = document.getElementById("model-select");
  const langSelect = document.getElementById("lang-select");
  const promptInput = document.getElementById("prompt-input");
  const runBtn = document.getElementById("run-btn");
  const refreshBtn = document.getElementById("refresh-btn");

  const timelineList = document.getElementById("timeline-list");
  const answerOutput = document.getElementById("answer-output");
  const citationsList = document.getElementById("citations-list");
  const approvalsList = document.getElementById("approvals-list");
  const costSummary = document.getElementById("cost-summary");

  function clearChildren(node) {
    while (node.firstChild) {
      node.removeChild(node.firstChild);
    }
  }

  function setStatus(message) {
    statusMessage.textContent = message;
  }

  function authHeaders() {
    const headers = { "Content-Type": "application/json" };
    if (sessionApiKey) {
      headers["X-API-Key"] = sessionApiKey;
    }
    return headers;
  }

  async function apiRequest(path, options) {
    const response = await fetch(path, {
      ...options,
      headers: {
        ...authHeaders(),
        ...(options && options.headers ? options.headers : {}),
      },
    });
    const text = await response.text();
    let payload = null;
    try {
      payload = text ? JSON.parse(text) : null;
    } catch (_err) {
      payload = { raw: text };
    }
    if (!response.ok) {
      const errMsg =
        payload && payload.error && payload.error.message
          ? payload.error.message
          : "HTTP " + response.status;
      throw new Error(errMsg);
    }
    return payload;
  }

  function appendTimeline(label, detail) {
    const li = document.createElement("li");
    li.textContent = detail ? label + " :: " + detail : label;
    timelineList.appendChild(li);
  }

  function renderCitations(evidenceItems) {
    clearChildren(citationsList);
    if (!Array.isArray(evidenceItems) || evidenceItems.length === 0) {
      const empty = document.createElement("p");
      empty.className = "muted";
      empty.textContent = "No evidence citations captured.";
      citationsList.appendChild(empty);
      return;
    }

    evidenceItems.forEach(function (item) {
      const card = document.createElement("div");
      card.className = "card";

      const title = document.createElement("div");
      title.className = "card-title";
      title.textContent = "[" + String(item.evidence_id || "E?") + "] " + String(item.source || "");

      const meta = document.createElement("div");
      meta.className = "card-meta";
      meta.textContent = "trust_level: " + String(item.trust_level || "unknown");

      const body = document.createElement("div");
      body.textContent = String(item.content || "").slice(0, 240);

      card.appendChild(title);
      card.appendChild(meta);
      card.appendChild(body);
      citationsList.appendChild(card);
    });
  }

  function renderApprovals(approvals) {
    clearChildren(approvalsList);
    if (!Array.isArray(approvals) || approvals.length === 0) {
      const empty = document.createElement("p");
      empty.className = "muted";
      empty.textContent = "No pending approvals.";
      approvalsList.appendChild(empty);
      return;
    }

    approvals.forEach(function (item) {
      const card = document.createElement("div");
      card.className = "card";

      const title = document.createElement("div");
      title.className = "card-title";
      title.textContent = String(item.tool_name) + " (" + String(item.approval_id) + ")";

      const meta = document.createElement("div");
      meta.className = "card-meta";
      meta.textContent = "run=" + String(item.run_id) + " | sha256=" + String(item.args_sha256).slice(0, 12);

      const argsBlock = document.createElement("div");
      argsBlock.textContent = JSON.stringify(item.arguments || {});

      const actions = document.createElement("div");
      actions.className = "card-actions";

      const approveBtn = document.createElement("button");
      approveBtn.type = "button";
      approveBtn.className = "btn-approve";
      approveBtn.textContent = "Approve";
      approveBtn.addEventListener("click", function () {
        decideApproval(item.approval_id, "approve");
      });

      const rejectBtn = document.createElement("button");
      rejectBtn.type = "button";
      rejectBtn.className = "btn-reject";
      rejectBtn.textContent = "Reject";
      rejectBtn.addEventListener("click", function () {
        decideApproval(item.approval_id, "reject");
      });

      actions.appendChild(approveBtn);
      actions.appendChild(rejectBtn);

      card.appendChild(title);
      card.appendChild(meta);
      card.appendChild(argsBlock);
      card.appendChild(actions);
      approvalsList.appendChild(card);
    });
  }

  function renderCostSummary(summary) {
    clearChildren(costSummary);
    const headline = document.createElement("div");
    headline.textContent =
      "Spend: $" +
      String(summary.total_cost_usd) +
      " USD / " +
      String(summary.total_cost_eur) +
      " EUR (" +
      String(summary.budget_consumed_pct) +
      "% of daily quota)";
    costSummary.appendChild(headline);

    const stats = document.createElement("div");
    stats.className = "card-meta";
    stats.textContent =
      "Calls: " +
      String(summary.total_calls) +
      " | Fallbacks: " +
      String(summary.fallback_calls) +
      " | Tokens in/out: " +
      String(summary.input_tokens) +
      "/" +
      String(summary.output_tokens);
    costSummary.appendChild(stats);

    const byModel = summary.by_model || {};
    const keys = Object.keys(byModel);
    if (keys.length === 0) {
      return;
    }

    const table = document.createElement("table");
    table.className = "cost-table";
    const thead = document.createElement("thead");
    const headRow = document.createElement("tr");
    ["Model", "Calls", "USD"].forEach(function (col) {
      const th = document.createElement("th");
      th.textContent = col;
      headRow.appendChild(th);
    });
    thead.appendChild(headRow);
    table.appendChild(thead);

    const tbody = document.createElement("tbody");
    keys.forEach(function (modelKey) {
      const bucket = byModel[modelKey];
      const tr = document.createElement("tr");
      [modelKey, String(bucket.calls), "$" + String(bucket.cost_usd)].forEach(function (cell) {
        const td = document.createElement("td");
        td.textContent = cell;
        tr.appendChild(td);
      });
      tbody.appendChild(tr);
    });
    table.appendChild(tbody);
    costSummary.appendChild(table);
  }

  async function refreshSidePanels() {
    if (!sessionApiKey) {
      return;
    }
    try {
      const approvalsResp = await apiRequest("/v1/approvals?status=pending", { method: "GET" });
      renderApprovals(approvalsResp.approvals || []);
    } catch (err) {
      setStatus("Approvals refresh warning: " + err.message);
    }

    try {
      const usageResp = await apiRequest("/v1/usage/summary?period=day", { method: "GET" });
      renderCostSummary(usageResp);
    } catch (_err) {
      clearChildren(costSummary);
      const msg = document.createElement("p");
      msg.className = "muted";
      msg.textContent = "Detailed usage requires tenant_admin role.";
      costSummary.appendChild(msg);
    }
  }

  async function decideApproval(approvalId, decision) {
    setStatus("Submitting HITL decision (" + decision + ")...");
    try {
      const res = await apiRequest("/v1/approvals/" + encodeURIComponent(approvalId) + "/decide", {
        method: "POST",
        body: JSON.stringify({
          decision: decision,
          reason: "Decided via Production Agent Platform console",
        }),
      });
      answerOutput.textContent = String(res.answer || "");
      renderCitations(res.evidence || []);
      appendTimeline("approval." + decision, approvalId + " -> " + String(res.status));
      setStatus("HITL decision applied: " + decision);
      await refreshSidePanels();
    } catch (err) {
      setStatus("Approval error: " + err.message);
    }
  }

  async function handleConnect(event) {
    event.preventDefault();
    const candidate = apiKeyInput.value.trim();
    if (!candidate) {
      return;
    }
    sessionApiKey = candidate;
    apiKeyInput.value = "";
    setStatus("Authenticating...");

    try {
      const me = await apiRequest("/v1/me", { method: "GET" });
      const catalog = await apiRequest("/v1/agents", { method: "GET" });

      identityBadge.textContent =
        "tenant=" + String(me.tenant_id) + " | role=" + String(me.role);
      identityBar.hidden = false;
      disconnectBtn.hidden = false;
      connectBtn.hidden = true;
      apiKeyInput.hidden = true;
      runBtn.disabled = false;
      refreshBtn.disabled = false;

      clearChildren(agentSelect);
      (catalog.agents || []).forEach(function (spec) {
        const opt = document.createElement("option");
        opt.value = String(spec.agent_id);
        opt.textContent = String(spec.name) + " (" + String(spec.agent_id) + ")";
        agentSelect.appendChild(opt);
      });

      clearChildren(modelSelect);
      (catalog.allowed_models || []).forEach(function (modelId) {
        const opt = document.createElement("option");
        opt.value = String(modelId);
        opt.textContent = String(modelId);
        modelSelect.appendChild(opt);
      });

      answerOutput.textContent = "Connected. Select an agent and run a prompt.";
      setStatus("Connected to tenant " + String(me.tenant_id));
      await refreshSidePanels();
    } catch (err) {
      sessionApiKey = null;
      identityBar.hidden = false;
      identityBadge.textContent = "unauthenticated";
      setStatus("Authentication failed: " + err.message);
    }
  }

  function handleDisconnect() {
    sessionApiKey = null;
    identityBar.hidden = true;
    disconnectBtn.hidden = true;
    connectBtn.hidden = false;
    apiKeyInput.hidden = false;
    runBtn.disabled = true;
    refreshBtn.disabled = true;
    clearChildren(timelineList);
    clearChildren(citationsList);
    clearChildren(approvalsList);
    answerOutput.textContent = "Disconnected. API key cleared from memory.";
  }

  async function handleStreamRun(event) {
    event.preventDefault();
    if (!sessionApiKey) {
      return;
    }

    const prompt = promptInput.value.trim();
    if (!prompt) {
      return;
    }

    clearChildren(timelineList);
    clearChildren(citationsList);
    answerOutput.textContent = "";
    runBtn.disabled = true;
    setStatus("Streaming agent execution...");

    try {
      const response = await fetch("/v1/runs/stream", {
        method: "POST",
        headers: authHeaders(),
        body: JSON.stringify({
          agent_id: agentSelect.value,
          prompt: prompt,
          model: modelSelect.value || null,
          lang: langSelect.value,
        }),
      });

      if (!response.ok || !response.body) {
        const errText = await response.text();
        throw new Error(errText || "HTTP " + response.status);
      }

      const reader = response.body.getReader();
      const decoder = new TextDecoder();
      let buffer = "";
      let currentEvent = "";

      while (true) {
        const chunk = await reader.read();
        if (chunk.done) {
          break;
        }
        buffer += decoder.decode(chunk.value, { stream: true });
        const lines = buffer.split("\n");
        buffer = lines.pop() || "";

        lines.forEach(function (rawLine) {
          const line = rawLine.trim();
          if (line.startsWith("event:")) {
            currentEvent = line.slice(6).trim();
          } else if (line.startsWith("data:")) {
            const payload = JSON.parse(line.slice(5).trim());
            const eventName = payload.event || currentEvent;
            const data = payload.data || {};
            if (eventName === "token.delta") {
              answerOutput.textContent += String(data.delta || "");
            } else if (eventName === "run.completed") {
              appendTimeline("run.completed", "status=" + String(data.status));
              if (data.answer) {
                answerOutput.textContent = String(data.answer);
              }
              renderCitations(data.evidence || []);
            } else if (eventName === "approval.requested") {
              appendTimeline(
                "approval.requested",
                String(data.tool_name) + " (" + String(data.approval_id) + ")"
              );
            } else {
              appendTimeline(eventName, JSON.stringify(data));
            }
          }
        });
      }

      setStatus("Stream completed.");
      await refreshSidePanels();
    } catch (err) {
      setStatus("Run error: " + err.message);
      answerOutput.textContent = "Error: " + err.message;
    } finally {
      runBtn.disabled = false;
    }
  }

  authForm.addEventListener("submit", handleConnect);
  disconnectBtn.addEventListener("click", handleDisconnect);
  runForm.addEventListener("submit", handleStreamRun);
  refreshBtn.addEventListener("click", refreshSidePanels);
})();
