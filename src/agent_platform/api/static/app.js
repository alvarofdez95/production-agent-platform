/* Zero-build strict-CSP console v2: credentials stay in closure memory; DOM uses textContent only. */
(function () {
  "use strict";

  let sessionApiKey = null;
  let lastRunId = null;

  const authForm = document.getElementById("auth-form");
  const apiKeyInput = document.getElementById("api-key-input");
  const connectBtn = document.getElementById("connect-btn");
  const disconnectBtn = document.getElementById("disconnect-btn");
  const identityBar = document.getElementById("identity-bar");
  const identityBadge = document.getElementById("identity-badge");
  const traceBadge = document.getElementById("trace-badge");
  const statusMessage = document.getElementById("status-message");

  const tabButtons = Array.prototype.slice.call(document.querySelectorAll(".tab-btn"));
  const tabPanels = {
    runner: document.getElementById("panel-runner"),
    runs: document.getElementById("panel-runs"),
    hitl: document.getElementById("panel-hitl"),
    kb: document.getElementById("panel-kb"),
    finops: document.getElementById("panel-finops"),
  };

  // Tab 1: Runner
  const runForm = document.getElementById("run-form");
  const agentSelect = document.getElementById("agent-select");
  const modelSelect = document.getElementById("model-select");
  const langSelect = document.getElementById("lang-select");
  const maxCostInput = document.getElementById("max-cost-input");
  const idempotencyInput = document.getElementById("idempotency-input");
  const promptInput = document.getElementById("prompt-input");
  const runBtn = document.getElementById("run-btn");
  const refreshBtn = document.getElementById("refresh-btn");
  const exportJsonBtn = document.getElementById("export-json-btn");
  const exportMdBtn = document.getElementById("export-md-btn");
  const runMetricsBar = document.getElementById("run-metrics-bar");
  const metricRunId = document.getElementById("metric-run-id");
  const metricStatus = document.getElementById("metric-status");
  const metricCost = document.getElementById("metric-cost");
  const metricLatency = document.getElementById("metric-latency");
  const timelineList = document.getElementById("timeline-list");
  const answerOutput = document.getElementById("answer-output");
  const citationsList = document.getElementById("citations-list");
  const costSummaryQuick = document.getElementById("cost-summary-quick");

  // Tab 2: Runs & Audit
  const refreshRunsBtn = document.getElementById("refresh-runs-btn");
  const verifyChainBtn = document.getElementById("verify-chain-btn");
  const auditChainBanner = document.getElementById("audit-chain-banner");
  const runsTbody = document.getElementById("runs-tbody");
  const runAuditDetail = document.getElementById("run-audit-detail");

  // Tab 3: HITL & Credit Notes
  const approvalsFilter = document.getElementById("approvals-filter");
  const refreshHitlBtn = document.getElementById("refresh-hitl-btn");
  const approvalsList = document.getElementById("approvals-list");
  const refreshCreditNotesBtn = document.getElementById("refresh-credit-notes-btn");
  const creditNotesList = document.getElementById("credit-notes-list");

  // Tab 4: KB & GDPR
  const kbIngestForm = document.getElementById("kb-ingest-form");
  const kbTitleInput = document.getElementById("kb-title-input");
  const kbSourceInput = document.getElementById("kb-source-input");
  const kbTrustSelect = document.getElementById("kb-trust-select");
  const kbSubjectInput = document.getElementById("kb-subject-input");
  const kbPiiModeSelect = document.getElementById("kb-pii-mode-select");
  const kbRedactCheckbox = document.getElementById("kb-redact-checkbox");
  const kbContentInput = document.getElementById("kb-content-input");
  const kbIngestBtn = document.getElementById("kb-ingest-btn");
  const refreshKbBtn = document.getElementById("refresh-kb-btn");
  const kbDocsList = document.getElementById("kb-docs-list");
  const gdprForm = document.getElementById("gdpr-form");
  const gdprSubjectInput = document.getElementById("gdpr-subject-input");
  const gdprEraseBtn = document.getElementById("gdpr-erase-btn");
  const gdprInspectBtn = document.getElementById("gdpr-inspect-btn");
  const gdprOutput = document.getElementById("gdpr-output");

  // Tab 5: FinOps, Health & Keys
  const usagePeriodSelect = document.getElementById("usage-period-select");
  const refreshFinopsBtn = document.getElementById("refresh-finops-btn");
  const costSummary = document.getElementById("cost-summary");
  const budgetForm = document.getElementById("budget-form");
  const budgetDailyInput = document.getElementById("budget-daily-input");
  const budgetMonthlyInput = document.getElementById("budget-monthly-input");
  const budgetRunInput = document.getElementById("budget-run-input");
  const budgetAlertInput = document.getElementById("budget-alert-input");
  const budgetSaveBtn = document.getElementById("budget-save-btn");
  const refreshHealthBtn = document.getElementById("refresh-health-btn");
  const healthBox = document.getElementById("health-box");
  const secretBanner = document.getElementById("secret-banner");
  const secretBannerText = document.getElementById("secret-banner-text");
  const clearSecretBtn = document.getElementById("clear-secret-btn");
  const createKeyForm = document.getElementById("create-key-form");
  const keyNameInput = document.getElementById("key-name-input");
  const keyRoleSelect = document.getElementById("key-role-select");
  const createKeyBtn = document.getElementById("create-key-btn");
  const jwtForm = document.getElementById("jwt-form");
  const jwtRoleSelect = document.getElementById("jwt-role-select");
  const jwtTtlInput = document.getElementById("jwt-ttl-input");
  const mintJwtBtn = document.getElementById("mint-jwt-btn");
  const refreshKeysBtn = document.getElementById("refresh-keys-btn");
  const keysList = document.getElementById("keys-list");

  const authBoundButtons = [
    runBtn,
    refreshBtn,
    refreshRunsBtn,
    verifyChainBtn,
    refreshHitlBtn,
    refreshCreditNotesBtn,
    kbIngestBtn,
    refreshKbBtn,
    gdprEraseBtn,
    gdprInspectBtn,
    refreshFinopsBtn,
    budgetSaveBtn,
    createKeyBtn,
    mintJwtBtn,
    refreshKeysBtn,
  ];

  function clearChildren(node) {
    while (node.firstChild) {
      node.removeChild(node.firstChild);
    }
  }

  function setStatus(message) {
    statusMessage.textContent = message;
  }

  function setAuthControlsEnabled(enabled) {
    authBoundButtons.forEach(function (btn) {
      if (btn) {
        btn.disabled = !enabled;
      }
    });
    if (!enabled) {
      exportJsonBtn.disabled = true;
      exportMdBtn.disabled = true;
    }
  }

  function activateTab(tabName) {
    tabButtons.forEach(function (btn) {
      const selected = btn.getAttribute("data-tab") === tabName;
      btn.classList.toggle("active", selected);
      btn.setAttribute("aria-selected", selected ? "true" : "false");
    });
    Object.keys(tabPanels).forEach(function (key) {
      if (tabPanels[key]) {
        tabPanels[key].hidden = key !== tabName;
      }
    });
  }

  function authHeaders(extra) {
    const headers = { "Content-Type": "application/json" };
    if (sessionApiKey) {
      headers["X-API-Key"] = sessionApiKey;
    }
    if (extra) {
      Object.keys(extra).forEach(function (k) {
        if (extra[k]) {
          headers[k] = extra[k];
        }
      });
    }
    return headers;
  }

  async function apiRequest(path, options) {
    const response = await fetch(path, {
      ...options,
      headers: authHeaders(options && options.headers ? options.headers : null),
    });
    const traceId = response.headers.get("X-Trace-ID");
    if (traceId) {
      traceBadge.textContent = "trace=" + traceId.slice(0, 12);
      traceBadge.hidden = false;
    }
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

  function triggerDownload(blob, filename) {
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = url;
    link.download = filename;
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
    URL.revokeObjectURL(url);
  }

  async function downloadRunExport(runId, fmt) {
    if (!sessionApiKey || !runId) {
      return;
    }
    setStatus("Exporting " + fmt.toUpperCase() + " evidence for " + runId + "...");
    try {
      const resp = await fetch(
        "/v1/runs/" + encodeURIComponent(runId) + "/export?format=" + encodeURIComponent(fmt),
        { method: "GET", headers: authHeaders() }
      );
      if (!resp.ok) {
        throw new Error("Export failed with HTTP " + resp.status);
      }
      const blob = await resp.blob();
      const ext = fmt === "markdown" ? "md" : "json";
      triggerDownload(blob, "run-" + runId + "-evidence." + ext);
      setStatus("Downloaded evidence package for " + runId);
    } catch (err) {
      setStatus("Export error: " + err.message);
    }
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
      meta.textContent = "trust_level=" + String(item.trust_level || "unknown");

      const body = document.createElement("div");
      body.textContent = String(item.content || "").slice(0, 260);

      card.appendChild(title);
      card.appendChild(meta);
      card.appendChild(body);
      citationsList.appendChild(card);
    });
  }

  function renderCostInto(targetEl, summary) {
    clearChildren(targetEl);
    const headline = document.createElement("div");
    headline.textContent =
      "Spend (" +
      String(summary.period || "day") +
      "): $" +
      String(summary.total_cost_usd) +
      " USD / " +
      String(summary.total_cost_eur) +
      " EUR (" +
      String(summary.budget_consumed_pct) +
      "% of quota)";
    targetEl.appendChild(headline);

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
    targetEl.appendChild(stats);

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
    targetEl.appendChild(table);
  }

  function renderRunsTable(runs) {
    clearChildren(runsTbody);
    if (!Array.isArray(runs) || runs.length === 0) {
      const tr = document.createElement("tr");
      const td = document.createElement("td");
      td.colSpan = 6;
      td.className = "muted";
      td.textContent = "No runs recorded yet.";
      tr.appendChild(td);
      runsTbody.appendChild(tr);
      return;
    }
    runs.forEach(function (run) {
      const tr = document.createElement("tr");
      [
        String(run.run_id),
        String(run.agent_id),
        String(run.status),
        String(run.model_used),
        String(run.total_cost_micro_usd),
      ].forEach(function (val) {
        const td = document.createElement("td");
        td.textContent = val;
        tr.appendChild(td);
      });

      const actionTd = document.createElement("td");
      const wrap = document.createElement("div");
      wrap.className = "actions";

      const auditBtn = document.createElement("button");
      auditBtn.type = "button";
      auditBtn.className = "btn-secondary";
      auditBtn.textContent = "Audit";
      auditBtn.addEventListener("click", function () {
        inspectRunAudit(run.run_id);
      });

      const jsonBtn = document.createElement("button");
      jsonBtn.type = "button";
      jsonBtn.className = "btn-secondary";
      jsonBtn.textContent = "JSON";
      jsonBtn.addEventListener("click", function () {
        downloadRunExport(run.run_id, "json");
      });

      const mdBtn = document.createElement("button");
      mdBtn.type = "button";
      mdBtn.className = "btn-secondary";
      mdBtn.textContent = "MD";
      mdBtn.addEventListener("click", function () {
        downloadRunExport(run.run_id, "markdown");
      });

      wrap.appendChild(auditBtn);
      wrap.appendChild(jsonBtn);
      wrap.appendChild(mdBtn);
      actionTd.appendChild(wrap);
      tr.appendChild(actionTd);
      runsTbody.appendChild(tr);
    });
  }

  async function inspectRunAudit(runId) {
    setStatus("Loading cryptographic audit events for " + runId + "...");
    try {
      const data = await apiRequest("/v1/runs/" + encodeURIComponent(runId) + "/audit", {
        method: "GET",
      });
      clearChildren(runAuditDetail);
      const chain = data.chain_verification || {};
      const summary = document.createElement("div");
      summary.className = "card";
      const title = document.createElement("div");
      title.className = "card-title";
      title.textContent =
        "Run " +
        String(runId) +
        " | Chain: " +
        (chain.valid ? "VALID" : "TAMPERED") +
        " (head=" +
        String(chain.head_hash || "").slice(0, 16) +
        ")";
      summary.appendChild(title);
      runAuditDetail.appendChild(summary);

      (data.events || []).forEach(function (ev) {
        const card = document.createElement("div");
        card.className = "card";
        const t = document.createElement("div");
        t.className = "card-title";
        t.textContent = String(ev.event_type) + " · " + String(ev.event_hash || "").slice(0, 16);
        const m = document.createElement("div");
        m.className = "card-meta";
        m.textContent = "actor=" + String(ev.actor_id) + " | at=" + String(ev.created_at);
        const p = document.createElement("div");
        p.textContent = String(ev.payload_json || "{}");
        card.appendChild(t);
        card.appendChild(m);
        card.appendChild(p);
        runAuditDetail.appendChild(card);
      });
      setStatus("Loaded " + String((data.events || []).length) + " audit events for " + runId);
    } catch (err) {
      setStatus("Audit inspection error: " + err.message);
    }
  }

  async function verifyTenantAuditChain() {
    setStatus("Verifying tenant SHA-256 audit chain...");
    try {
      const res = await apiRequest("/v1/admin/audit/verify", { method: "GET" });
      auditChainBanner.hidden = false;
      auditChainBanner.className = res.valid ? "banner banner-ok" : "banner banner-danger";
      auditChainBanner.textContent =
        (res.valid ? "VALID" : "TAMPERED") +
        " | tenant=" +
        String(res.tenant_id) +
        " | events=" +
        String(res.event_count) +
        " | head=" +
        String(res.head_hash || "").slice(0, 20) +
        (res.broken_at_event_id ? " | broken_at=" + String(res.broken_at_event_id) : "");
      setStatus("Audit chain verification complete.");
    } catch (err) {
      auditChainBanner.hidden = false;
      auditChainBanner.className = "banner banner-danger";
      auditChainBanner.textContent = "Verification failed: " + err.message;
      setStatus("Audit verification error: " + err.message);
    }
  }

  function renderApprovals(approvals) {
    clearChildren(approvalsList);
    if (!Array.isArray(approvals) || approvals.length === 0) {
      const empty = document.createElement("p");
      empty.className = "muted";
      empty.textContent = "No approvals matching filter.";
      approvalsList.appendChild(empty);
      return;
    }
    approvals.forEach(function (item) {
      const card = document.createElement("div");
      card.className = "card";

      const title = document.createElement("div");
      title.className = "card-title";
      title.textContent =
        String(item.tool_name) + " (" + String(item.approval_id) + ") [" + String(item.status) + "]";

      const meta = document.createElement("div");
      meta.className = "card-meta";
      meta.textContent =
        "run=" + String(item.run_id) + " | sha256=" + String(item.args_sha256 || "").slice(0, 12);

      const argsBlock = document.createElement("div");
      argsBlock.textContent = JSON.stringify(item.arguments || {});

      card.appendChild(title);
      card.appendChild(meta);
      card.appendChild(argsBlock);

      if (item.status === "pending") {
        const actions = document.createElement("div");
        actions.className = "card-actions";

        const reasonInput = document.createElement("input");
        reasonInput.type = "text";
        reasonInput.placeholder = "Decision reason (optional)";
        reasonInput.maxLength = 500;

        const approveBtn = document.createElement("button");
        approveBtn.type = "button";
        approveBtn.className = "btn-approve";
        approveBtn.textContent = "Approve";
        approveBtn.addEventListener("click", function () {
          decideApproval(item.approval_id, "approve", reasonInput.value.trim());
        });

        const rejectBtn = document.createElement("button");
        rejectBtn.type = "button";
        rejectBtn.className = "btn-reject";
        rejectBtn.textContent = "Reject";
        rejectBtn.addEventListener("click", function () {
          decideApproval(item.approval_id, "reject", reasonInput.value.trim());
        });

        actions.appendChild(reasonInput);
        actions.appendChild(approveBtn);
        actions.appendChild(rejectBtn);
        card.appendChild(actions);
      }

      approvalsList.appendChild(card);
    });
  }

  function renderCreditNotes(notes) {
    clearChildren(creditNotesList);
    if (!Array.isArray(notes) || notes.length === 0) {
      const empty = document.createElement("p");
      empty.className = "muted";
      empty.textContent = "No credit notes issued in this tenant.";
      creditNotesList.appendChild(empty);
      return;
    }
    notes.forEach(function (note) {
      const card = document.createElement("div");
      card.className = "card";

      const title = document.createElement("div");
      title.className = "card-title";
      title.textContent =
        String(note.credit_note_id) +
        " · " +
        String(note.amount_eur) +
        " EUR (" +
        String(note.status) +
        ")";

      const meta = document.createElement("div");
      meta.className = "card-meta";
      meta.textContent =
        "customer=" +
        String(note.customer_id) +
        " (" +
        String(note.company_name) +
        ") | token=" +
        String(note.approved_by_token || "n/a");

      const body = document.createElement("div");
      body.textContent = String(note.reason || "");

      card.appendChild(title);
      card.appendChild(meta);
      card.appendChild(body);
      creditNotesList.appendChild(card);
    });
  }

  function renderDocuments(docs) {
    clearChildren(kbDocsList);
    if (!Array.isArray(docs) || docs.length === 0) {
      const empty = document.createElement("p");
      empty.className = "muted";
      empty.textContent = "No documents indexed in this tenant.";
      kbDocsList.appendChild(empty);
      return;
    }
    docs.forEach(function (doc) {
      const card = document.createElement("div");
      card.className = "card";

      const title = document.createElement("div");
      title.className = "card-title";
      title.textContent = String(doc.title) + " (" + String(doc.doc_id) + ")";

      const meta = document.createElement("div");
      meta.className = "card-meta";
      meta.textContent =
        "source=" +
        String(doc.source) +
        " | trust=" +
        String(doc.trust_level) +
        " | chunks=" +
        String(doc.chunk_count) +
        (doc.data_subject_id ? " | subject=" + String(doc.data_subject_id) : "");

      const actions = document.createElement("div");
      actions.className = "card-actions";
      const delBtn = document.createElement("button");
      delBtn.type = "button";
      delBtn.className = "btn-reject";
      delBtn.textContent = "Delete";
      delBtn.addEventListener("click", function () {
        deleteDocument(doc.doc_id);
      });
      actions.appendChild(delBtn);

      card.appendChild(title);
      card.appendChild(meta);
      card.appendChild(actions);
      kbDocsList.appendChild(card);
    });
  }

  function showSecretOnce(label, value) {
    secretBannerText.textContent = label + ": " + value;
    secretBanner.hidden = false;
  }

  function renderKeys(keys) {
    clearChildren(keysList);
    if (!Array.isArray(keys) || keys.length === 0) {
      const empty = document.createElement("p");
      empty.className = "muted";
      empty.textContent = "No API keys found.";
      keysList.appendChild(empty);
      return;
    }
    keys.forEach(function (k) {
      const card = document.createElement("div");
      card.className = "card";

      const title = document.createElement("div");
      title.className = "card-title";
      title.textContent =
        String(k.name) + " (" + String(k.key_id) + ") [" + String(k.role) + "]";

      const meta = document.createElement("div");
      meta.className = "card-meta";
      meta.textContent =
        "prefix=" +
        String(k.prefix) +
        " | status=" +
        (k.revoked_at ? "REVOKED" : "ACTIVE");

      card.appendChild(title);
      card.appendChild(meta);

      if (!k.revoked_at) {
        const actions = document.createElement("div");
        actions.className = "card-actions";

        const rotateBtn = document.createElement("button");
        rotateBtn.type = "button";
        rotateBtn.className = "btn-secondary";
        rotateBtn.textContent = "Rotate";
        rotateBtn.addEventListener("click", function () {
          rotateKey(k.key_id);
        });

        const revokeBtn = document.createElement("button");
        revokeBtn.type = "button";
        revokeBtn.className = "btn-reject";
        revokeBtn.textContent = "Revoke";
        revokeBtn.addEventListener("click", function () {
          revokeKey(k.key_id);
        });

        actions.appendChild(rotateBtn);
        actions.appendChild(revokeBtn);
        card.appendChild(actions);
      }

      keysList.appendChild(card);
    });
  }

  async function refreshHealth() {
    try {
      const resp = await fetch("/ready", { method: "GET" });
      const data = await resp.json();
      clearChildren(healthBox);
      const line1 = document.createElement("div");
      line1.textContent =
        "Status: " +
        String(data.status) +
        " | DB: " +
        (data.database_ok ? "OK" : "DOWN") +
        " | Valkey/Redis: " +
        (data.redis_ok === null ? "in-memory" : data.redis_ok ? "OK" : "DOWN");
      const line2 = document.createElement("div");
      line2.className = "card-meta";
      line2.textContent =
        "Providers: " +
        (data.providers || []).join(", ") +
        " | Breakers: " +
        JSON.stringify(data.circuit_breakers || {});
      healthBox.appendChild(line1);
      healthBox.appendChild(line2);
    } catch (err) {
      clearChildren(healthBox);
      const msg = document.createElement("p");
      msg.className = "muted";
      msg.textContent = "Readiness probe error: " + err.message;
      healthBox.appendChild(msg);
    }
  }

  async function refreshRuns() {
    if (!sessionApiKey) {
      return;
    }
    try {
      const resp = await apiRequest("/v1/runs?limit=50", { method: "GET" });
      renderRunsTable(resp.runs || []);
    } catch (err) {
      setStatus("Runs load warning: " + err.message);
    }
  }

  async function refreshHitl() {
    if (!sessionApiKey) {
      return;
    }
    try {
      const st = approvalsFilter.value || "pending";
      const resp = await apiRequest("/v1/approvals?status=" + encodeURIComponent(st), {
        method: "GET",
      });
      renderApprovals(resp.approvals || []);
    } catch (err) {
      setStatus("Approvals refresh warning: " + err.message);
    }
    try {
      const cn = await apiRequest("/v1/tools/credit-notes", { method: "GET" });
      renderCreditNotes(cn.credit_notes || []);
    } catch (err) {
      setStatus("Credit notes warning: " + err.message);
    }
  }

  async function refreshKb() {
    if (!sessionApiKey) {
      return;
    }
    try {
      const resp = await apiRequest("/v1/kb/documents", { method: "GET" });
      renderDocuments(resp.documents || []);
    } catch (err) {
      setStatus("KB refresh warning: " + err.message);
    }
  }

  async function refreshFinopsAndKeys() {
    if (!sessionApiKey) {
      return;
    }
    const period = usagePeriodSelect.value || "day";
    try {
      const usageResp = await apiRequest("/v1/usage/summary?period=" + encodeURIComponent(period), {
        method: "GET",
      });
      renderCostInto(costSummary, usageResp);
      renderCostInto(costSummaryQuick, usageResp);
    } catch (_err) {
      [costSummary, costSummaryQuick].forEach(function (el) {
        clearChildren(el);
        const msg = document.createElement("p");
        msg.className = "muted";
        msg.textContent = "Detailed usage requires tenant_admin role.";
        el.appendChild(msg);
      });
    }

    try {
      const keysResp = await apiRequest("/v1/admin/api-keys", { method: "GET" });
      renderKeys(keysResp.keys || []);
    } catch (_err) {
      clearChildren(keysList);
      const msg = document.createElement("p");
      msg.className = "muted";
      msg.textContent = "API key management requires tenant_admin role.";
      keysList.appendChild(msg);
    }
  }

  async function refreshAllPanels() {
    await Promise.all([
      refreshRuns(),
      refreshHitl(),
      refreshKb(),
      refreshFinopsAndKeys(),
      refreshHealth(),
    ]);
  }

  async function decideApproval(approvalId, decision, customReason) {
    setStatus("Submitting HITL decision (" + decision + ")...");
    try {
      const res = await apiRequest("/v1/approvals/" + encodeURIComponent(approvalId) + "/decide", {
        method: "POST",
        body: JSON.stringify({
          decision: decision,
          reason: customReason || "Decided via Operations Console v2",
        }),
      });
      answerOutput.textContent = String(res.answer || "");
      renderCitations(res.evidence || []);
      appendTimeline("approval." + decision, approvalId + " -> " + String(res.status));
      setStatus("HITL decision applied: " + decision);
      await refreshAllPanels();
    } catch (err) {
      setStatus("Approval error: " + err.message);
    }
  }

  async function deleteDocument(docId) {
    setStatus("Deleting document " + docId + "...");
    try {
      await apiRequest("/v1/kb/documents/" + encodeURIComponent(docId), { method: "DELETE" });
      setStatus("Deleted document " + docId);
      await refreshKb();
    } catch (err) {
      setStatus("Delete error: " + err.message);
    }
  }

  async function rotateKey(keyId) {
    setStatus("Rotating API key " + keyId + "...");
    try {
      const res = await apiRequest(
        "/v1/admin/api-keys/" + encodeURIComponent(keyId) + "/rotate",
        { method: "POST", body: JSON.stringify({}) }
      );
      showSecretOnce("Rotated API Key (store once, old key revoked)", String(res.api_key));
      setStatus("Rotated key " + keyId + " -> " + String(res.key.key_id));
      await refreshFinopsAndKeys();
    } catch (err) {
      setStatus("Key rotation error: " + err.message);
    }
  }

  async function revokeKey(keyId) {
    setStatus("Revoking API key " + keyId + "...");
    try {
      await apiRequest("/v1/admin/api-keys/" + encodeURIComponent(keyId), { method: "DELETE" });
      setStatus("Revoked API key " + keyId);
      await refreshFinopsAndKeys();
    } catch (err) {
      setStatus("Key revoke error: " + err.message);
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
      setAuthControlsEnabled(true);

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

      answerOutput.textContent = "Connected. Select an agent and run a governed prompt.";
      setStatus("Connected to tenant " + String(me.tenant_id));
      await refreshAllPanels();
    } catch (err) {
      sessionApiKey = null;
      identityBar.hidden = false;
      identityBadge.textContent = "unauthenticated";
      setAuthControlsEnabled(false);
      setStatus("Authentication failed: " + err.message);
    }
  }

  function handleDisconnect() {
    sessionApiKey = null;
    lastRunId = null;
    identityBar.hidden = true;
    traceBadge.hidden = true;
    disconnectBtn.hidden = true;
    connectBtn.hidden = false;
    apiKeyInput.hidden = false;
    runMetricsBar.hidden = true;
    secretBanner.hidden = true;
    secretBannerText.textContent = "";
    auditChainBanner.hidden = true;
    setAuthControlsEnabled(false);
    clearChildren(timelineList);
    clearChildren(citationsList);
    clearChildren(approvalsList);
    clearChildren(creditNotesList);
    clearChildren(kbDocsList);
    clearChildren(keysList);
    clearChildren(runAuditDetail);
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
    exportJsonBtn.disabled = true;
    exportMdBtn.disabled = true;
    lastRunId = null;
    const startedMs = performance.now();
    setStatus("Streaming agent execution...");

    const payloadBody = {
      agent_id: agentSelect.value,
      prompt: prompt,
      model: modelSelect.value || null,
      lang: langSelect.value,
    };
    const maxCostVal = parseFloat(maxCostInput.value);
    if (!Number.isNaN(maxCostVal) && maxCostVal > 0) {
      payloadBody.max_cost_usd = maxCostVal;
    }
    const extraHeaders = {};
    const idemVal = idempotencyInput.value.trim();
    if (idemVal) {
      extraHeaders["Idempotency-Key"] = idemVal;
    }

    try {
      const response = await fetch("/v1/runs/stream", {
        method: "POST",
        headers: authHeaders(extraHeaders),
        body: JSON.stringify(payloadBody),
      });
      const traceId = response.headers.get("X-Trace-ID");
      if (traceId) {
        traceBadge.textContent = "trace=" + traceId.slice(0, 12);
        traceBadge.hidden = false;
      }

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
            if (payload.run_id) {
              lastRunId = String(payload.run_id);
            }
            if (eventName === "token.delta") {
              answerOutput.textContent += String(data.delta || "");
            } else if (eventName === "run.completed") {
              appendTimeline("run.completed", "status=" + String(data.status));
              if (data.answer) {
                answerOutput.textContent = String(data.answer);
              }
              renderCitations(data.evidence || []);
              const elapsed = Math.round(performance.now() - startedMs);
              metricRunId.textContent = "run=" + String(data.run_id || lastRunId || "");
              metricStatus.textContent = "status=" + String(data.status || "completed");
              metricCost.textContent =
                "cost=" + String(data.total_cost_micro_usd || 0) + " micro-USD";
              metricLatency.textContent = "latency=" + String(elapsed) + " ms";
              runMetricsBar.hidden = false;
              exportJsonBtn.disabled = !lastRunId;
              exportMdBtn.disabled = !lastRunId;
            } else if (eventName === "run.error") {
              appendTimeline("run.error", String(data.code || "error") + ": " + String(data.message || ""));
              answerOutput.textContent = "Stream Error: " + String(data.message || "unknown error");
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
      await refreshAllPanels();
    } catch (err) {
      setStatus("Run error: " + err.message);
      answerOutput.textContent = "Error: " + err.message;
    } finally {
      runBtn.disabled = false;
    }
  }

  async function handleKbIngest(event) {
    event.preventDefault();
    if (!sessionApiKey) {
      return;
    }
    setStatus("Ingesting document...");
    try {
      const doc = await apiRequest("/v1/kb/documents", {
        method: "POST",
        body: JSON.stringify({
          title: kbTitleInput.value.trim(),
          source: kbSourceInput.value.trim(),
          content: kbContentInput.value,
          trust_level: kbTrustSelect.value,
          data_subject_id: kbSubjectInput.value.trim() || null,
          redact_pii: Boolean(kbRedactCheckbox.checked),
          pii_mode: kbPiiModeSelect.value,
        }),
      });
      kbTitleInput.value = "";
      kbSourceInput.value = "";
      kbContentInput.value = "";
      setStatus("Indexed document " + String(doc.doc_id) + " (" + String(doc.chunk_count) + " chunks)");
      await refreshKb();
    } catch (err) {
      setStatus("Ingest error: " + err.message);
    }
  }

  async function handleGdprErase(event) {
    event.preventDefault();
    const subjectId = gdprSubjectInput.value.trim();
    if (!sessionApiKey || !subjectId) {
      return;
    }
    setStatus("Executing GDPR Art. 17 physical erasure...");
    try {
      const receipt = await apiRequest("/v1/gdpr/erasure", {
        method: "POST",
        body: JSON.stringify({ data_subject_id: subjectId }),
      });
      gdprOutput.textContent = JSON.stringify(receipt, null, 2);
      setStatus("GDPR erasure receipt signed: " + String(receipt.receipt_sha256 || "").slice(0, 16));
      await refreshKb();
    } catch (err) {
      gdprOutput.textContent = "Error: " + err.message;
      setStatus("GDPR erasure error: " + err.message);
    }
  }

  async function handleGdprInspect() {
    const subjectId = gdprSubjectInput.value.trim();
    if (!sessionApiKey || !subjectId) {
      return;
    }
    setStatus("Inspecting physical vectors for " + subjectId + "...");
    try {
      const report = await apiRequest(
        "/v1/gdpr/subjects/" + encodeURIComponent(subjectId),
        { method: "GET" }
      );
      gdprOutput.textContent = JSON.stringify(report, null, 2);
      setStatus("Vector inspection complete for " + subjectId);
    } catch (err) {
      gdprOutput.textContent = "Error: " + err.message;
      setStatus("Inspection error: " + err.message);
    }
  }

  async function handleBudgetUpdate(event) {
    event.preventDefault();
    if (!sessionApiKey) {
      return;
    }
    const body = {};
    [
      ["daily_budget_micro_usd", budgetDailyInput.value],
      ["monthly_budget_micro_usd", budgetMonthlyInput.value],
      ["max_run_cost_micro_usd", budgetRunInput.value],
      ["alert_threshold_pct", budgetAlertInput.value],
    ].forEach(function (pair) {
      const parsed = parseInt(pair[1], 10);
      if (!Number.isNaN(parsed) && parsed > 0) {
        body[pair[0]] = parsed;
      }
    });
    setStatus("Updating tenant budget policy...");
    try {
      await apiRequest("/v1/usage/budget", {
        method: "PUT",
        body: JSON.stringify(body),
      });
      setStatus("Tenant budget policy updated.");
      await refreshFinopsAndKeys();
    } catch (err) {
      setStatus("Budget update error: " + err.message);
    }
  }

  async function handleCreateKey(event) {
    event.preventDefault();
    if (!sessionApiKey) {
      return;
    }
    setStatus("Creating tenant API key...");
    try {
      const res = await apiRequest("/v1/admin/api-keys", {
        method: "POST",
        body: JSON.stringify({
          name: keyNameInput.value.trim(),
          role: keyRoleSelect.value,
          mode: "live",
        }),
      });
      keyNameInput.value = "";
      showSecretOnce("New API Key (shown once)", String(res.api_key));
      setStatus("Issued API key " + String(res.key.key_id));
      await refreshFinopsAndKeys();
    } catch (err) {
      setStatus("Create key error: " + err.message);
    }
  }

  async function handleMintJwt(event) {
    event.preventDefault();
    if (!sessionApiKey) {
      return;
    }
    setStatus("Minting short-lived HS256 JWT...");
    try {
      const body = { ttl_seconds: parseInt(jwtTtlInput.value, 10) || 900 };
      if (jwtRoleSelect.value) {
        body.role = jwtRoleSelect.value;
      }
      const res = await apiRequest("/v1/auth/token", {
        method: "POST",
        body: JSON.stringify(body),
      });
      showSecretOnce(
        "Bearer JWT (role=" + String(res.role) + ", expires_in=" + String(res.expires_in) + "s)",
        String(res.access_token)
      );
      setStatus("Minted short-lived JWT for role " + String(res.role));
    } catch (err) {
      setStatus("JWT exchange error: " + err.message);
    }
  }

  tabButtons.forEach(function (btn) {
    btn.addEventListener("click", function () {
      const target = btn.getAttribute("data-tab");
      if (target) {
        activateTab(target);
      }
    });
  });

  authForm.addEventListener("submit", handleConnect);
  disconnectBtn.addEventListener("click", handleDisconnect);
  runForm.addEventListener("submit", handleStreamRun);
  refreshBtn.addEventListener("click", refreshAllPanels);
  exportJsonBtn.addEventListener("click", function () {
    downloadRunExport(lastRunId, "json");
  });
  exportMdBtn.addEventListener("click", function () {
    downloadRunExport(lastRunId, "markdown");
  });

  refreshRunsBtn.addEventListener("click", refreshRuns);
  verifyChainBtn.addEventListener("click", verifyTenantAuditChain);
  approvalsFilter.addEventListener("change", refreshHitl);
  refreshHitlBtn.addEventListener("click", refreshHitl);
  refreshCreditNotesBtn.addEventListener("click", refreshHitl);
  kbIngestForm.addEventListener("submit", handleKbIngest);
  refreshKbBtn.addEventListener("click", refreshKb);
  gdprForm.addEventListener("submit", handleGdprErase);
  gdprInspectBtn.addEventListener("click", handleGdprInspect);
  usagePeriodSelect.addEventListener("change", refreshFinopsAndKeys);
  refreshFinopsBtn.addEventListener("click", refreshFinopsAndKeys);
  budgetForm.addEventListener("submit", handleBudgetUpdate);
  refreshHealthBtn.addEventListener("click", refreshHealth);
  createKeyForm.addEventListener("submit", handleCreateKey);
  jwtForm.addEventListener("submit", handleMintJwt);
  refreshKeysBtn.addEventListener("click", refreshFinopsAndKeys);
  clearSecretBtn.addEventListener("click", function () {
    secretBanner.hidden = true;
    secretBannerText.textContent = "";
  });

  refreshHealth();
})();
