/**
 * CYVERION Live Security Execution Center — Client Logic
 * Handles real-time WebSocket line-by-line streaming, terminal virtualization,
 * stage synchronization, AutoFix approval, command registry, and reports.
 */

(function () {
  "use strict";

  const API_BASE = "";
  let activeAssessmentId = null;
  let activeSocket = null;
  let currentSeq = 0;
  let isAutoScroll = true;
  let isPaused = false;
  let eventLogBuffer = [];
  let currentAssessmentData = { findings: [], patches: [], stages: {} };

  // Helper to read token
  function getAuthToken() {
    return sessionStorage.getItem("authToken") || localStorage.getItem("authToken") || "";
  }

  function getAuthHeaders() {
    const token = getAuthToken();
    return {
      "Authorization": `Bearer ${token}`,
      "Content-Type": "application/json"
    };
  }

  // DOM Elements - Platform Scan Observer
  const platformScanSelect = document.getElementById("platformScanSelect");
  const btnRefreshScans = document.getElementById("btnRefreshScans");
  const chkAutoFollow = document.getElementById("chkAutoFollow");
  const activeScansBadge = document.getElementById("activeScansBadge");
  const metaSource = document.getElementById("metaSource");
  const metaTarget = document.getElementById("metaTarget");
  const metaUser = document.getElementById("metaUser");
  const metaStatus = document.getElementById("metaStatus");
  const btnStopScan = document.getElementById("btnStopScan");
  const btnReplayScan = document.getElementById("btnReplayScan");

  // DOM Elements - Diagnostic Drawer & Terminal
  const btnStart = document.getElementById("btnStart");
  const btnCancel = document.getElementById("btnCancel");
  const targetInput = document.getElementById("targetInput");
  const scopeSelect = document.getElementById("scopeSelect");
  const workspaceSelect = document.getElementById("workspaceSelect");
  const termBody = document.getElementById("termBody");
  const liveDot = document.getElementById("liveDot");
  const assessmentIdLabel = document.getElementById("assessmentIdLabel");
  const elapsedLabel = document.getElementById("elapsedLabel");
  const eventsCountLabel = document.getElementById("eventsCountLabel");
  const wsStatusBadge = document.getElementById("wsStatusBadge");

  // Terminal Controls
  const btnAutoScroll = document.getElementById("btnAutoScroll");
  const btnPause = document.getElementById("btnPause");
  const btnJumpError = document.getElementById("btnJumpError");
  const btnClearTerm = document.getElementById("btnClearTerm");
  const btnCopyLogs = document.getElementById("btnCopyLogs");
  const btnExportLogs = document.getElementById("btnExportLogs");
  const filterStream = document.getElementById("filterStream");
  const filterModule = document.getElementById("filterModule");
  const termSearch = document.getElementById("termSearch");

  // Detail Drawer
  const detailDrawer = document.getElementById("detailDrawer");
  const btnDrawerClose = document.getElementById("btnDrawerClose");
  const drawerTitle = document.getElementById("drawerTitle");
  const drawerSubtitle = document.getElementById("drawerSubtitle");
  const drawerPayload = document.getElementById("drawerPayload");

  // ==========================================
  // TAB NAVIGATION
  // ==========================================
  const tabButtons = document.querySelectorAll(".tab-btn");
  const tabPages = document.querySelectorAll(".tab-page");

  tabButtons.forEach(btn => {
    btn.addEventListener("click", () => {
      tabButtons.forEach(b => b.classList.remove("active"));
      tabPages.forEach(p => p.classList.remove("active"));
      btn.classList.add("active");
      const targetId = btn.getAttribute("data-tab");
      const targetPage = document.getElementById(targetId);
      if (targetPage) targetPage.classList.add("active");

      // Auto-refresh tabs when clicked
      if (targetId === "tab-registry") loadCommandRegistry();
      if (targetId === "tab-history") loadExecutionHistory();
      if (targetId === "tab-mod1") renderModule1Steps();
      if (targetId === "tab-mod2") renderModule2Findings();
      if (targetId === "tab-aiml") renderAimlInferences();
      if (targetId === "tab-autofix") renderAutoFixPatches();
    });
  });

  // ==========================================
  // WEBSOCKET REAL-TIME CONNECTION
  // ==========================================
  let pingInterval = null;

  function connectWebSocket(assessmentId, reconnectLastSeq = 0) {
    if (activeSocket) {
      try { activeSocket.close(); } catch (e) {}
      activeSocket = null;
    }
    if (pingInterval) {
      clearInterval(pingInterval);
      pingInterval = null;
    }

    const token = getAuthToken();
    const protocol = window.location.protocol === "https:" ? "wss:" : "ws:";
    const wsUrl = `${protocol}//${window.location.host}/api/admin/workflow/ws/${assessmentId}?token=${encodeURIComponent(token)}`;

    wsStatusBadge.textContent = "CONNECTING...";
    wsStatusBadge.style.color = "var(--amber)";
    wsStatusBadge.style.borderColor = "rgba(255, 171, 0, 0.4)";

    try {
      activeSocket = new WebSocket(wsUrl);

      activeSocket.onopen = () => {
        wsStatusBadge.textContent = "CONNECTED (LIVE)";
        wsStatusBadge.style.color = "var(--green)";
        wsStatusBadge.style.borderColor = "rgba(0, 255, 132, 0.4)";
        liveDot.style.background = "var(--green)";
        liveDot.style.boxShadow = "0 0 8px var(--green)";

        if (reconnectLastSeq > 0) {
          activeSocket.send(JSON.stringify({ type: "RECONNECT", last_seq: reconnectLastSeq }));
        }

        // Keep-alive heartbeat
        pingInterval = setInterval(() => {
          if (activeSocket && activeSocket.readyState === WebSocket.OPEN) {
            activeSocket.send(JSON.stringify({ type: "PING" }));
          }
        }, 20000);
      };

      activeSocket.onmessage = (event) => {
        try {
          const packet = JSON.parse(event.data);
          if (packet.type === "EVENT" && packet.data) {
            handleIncomingEvent(packet.data);
          } else if (packet.type === "INIT") {
            if (packet.status === "COMPLETED" || packet.status === "FAILED" || packet.status === "CANCELLED") {
              onAssessmentFinished(packet.status);
            }
          }
        } catch (err) {
          console.warn("[WebSocket] Error parsing event packet:", err);
        }
      };

      activeSocket.onclose = (e) => {
        wsStatusBadge.textContent = "DISCONNECTED";
        wsStatusBadge.style.color = "#78909c";
        wsStatusBadge.style.borderColor = "var(--border-color)";
        liveDot.style.background = "#78909c";
        liveDot.style.boxShadow = "none";
        if (pingInterval) clearInterval(pingInterval);
      };

      activeSocket.onerror = (e) => {
        wsStatusBadge.textContent = "WS ERROR";
        wsStatusBadge.style.color = "var(--crimson)";
        wsStatusBadge.style.borderColor = "var(--crimson)";
      };
    } catch (err) {
      console.error("[WebSocket] Connection attempt failed:", err);
    }
  }

  // ==========================================
  // EVENT INGESTION & TERMINAL RENDERING
  // ==========================================
  function handleIncomingEvent(ev) {
    if (ev.seq > currentSeq) {
      currentSeq = ev.seq;
    }
    eventLogBuffer.push(ev);
    eventsCountLabel.textContent = `Events: ${currentSeq}`;

    // Update Stage status pills
    if (ev.stage) {
      updateStagePill(ev.stage, ev.level === "ERROR" ? "FAILED" : (ev.message.includes("completed") ? "COMPLETED" : "RUNNING"));
    }

    // Collect findings and patches
    if (ev.data && ev.data.finding_id && !currentAssessmentData.findings.some(f => f.id === ev.data.finding_id)) {
      currentAssessmentData.findings.push({
        id: ev.data.finding_id,
        title: ev.data.title || ev.message,
        file_path: ev.data.file_path || "Target Endpoint",
        line: ev.data.line || 1,
        cwe: ev.data.cwe || "CWE-General",
        severity: ev.data.severity || "Medium",
        evidence: ev.data.snippet || ev.message
      });
    }

    if (ev.data && ev.data.patch_id && !currentAssessmentData.patches.some(p => p.patch_id === ev.data.patch_id)) {
      currentAssessmentData.patches.push(ev.data);
    }

    // Check completion
    if (ev.module === "SYSTEM" && ev.stage === "FINALIZATION") {
      onAssessmentFinished(ev.level === "SUCCESS" ? "COMPLETED" : "FAILED");
    }

    // Filter check before appending to visible terminal
    if (!filterEventMatches(ev)) return;
    if (isPaused) return;

    appendTerminalLine(ev);
  }

  function appendTerminalLine(ev) {
    const lineDiv = document.createElement("div");
    lineDiv.className = "term-line";
    lineDiv.setAttribute("data-seq", ev.seq);
    lineDiv.setAttribute("data-level", ev.level);

    // Click line to inspect full payload
    lineDiv.addEventListener("click", () => {
      openDetailDrawer(ev);
    });

    // Millisecond Timestamp
    const tsStr = ev.timestamp ? ev.timestamp.substring(11, 23) : "";
    const tsSpan = document.createElement("span");
    tsSpan.className = "term-ts";
    tsSpan.textContent = `[${tsStr}]`;

    // Stream Badge
    const streamSpan = document.createElement("span");
    streamSpan.className = `term-badge badge-${ev.stream.toLowerCase()}`;
    streamSpan.textContent = `[${ev.stream}]`;

    // Tool Badge
    const toolSpan = document.createElement("span");
    toolSpan.className = "term-badge badge-tool";
    toolSpan.textContent = `[${ev.tool}]`;

    // Message Content
    const msgSpan = document.createElement("span");
    msgSpan.className = "term-msg";
    msgSpan.textContent = ev.message;

    // Search query highlight
    const searchVal = termSearch.value.trim().toLowerCase();
    if (searchVal && ev.message.toLowerCase().includes(searchVal)) {
      msgSpan.classList.add("highlight");
    }

    lineDiv.appendChild(tsSpan);
    lineDiv.appendChild(streamSpan);
    lineDiv.appendChild(toolSpan);
    lineDiv.appendChild(msgSpan);

    termBody.appendChild(lineDiv);

    // Limit visible DOM lines to 2,000 to keep UI ultra-smooth
    if (termBody.children.length > 2000) {
      termBody.removeChild(termBody.firstChild);
    }

    if (isAutoScroll) {
      termBody.scrollTop = termBody.scrollHeight;
    }
  }

  function filterEventMatches(ev) {
    const sFilter = filterStream.value;
    if (sFilter !== "ALL" && ev.stream !== sFilter) return false;

    const mFilter = filterModule.value;
    if (mFilter !== "ALL" && ev.module !== mFilter) return false;

    const searchVal = termSearch.value.trim().toLowerCase();
    if (searchVal && !ev.message.toLowerCase().includes(searchVal)) return false;

    return true;
  }

  function reapplyFilters() {
    termBody.innerHTML = "";
    eventLogBuffer.forEach(ev => {
      if (filterEventMatches(ev)) {
        appendTerminalLine(ev);
      }
    });
  }

  filterStream.addEventListener("change", reapplyFilters);
  filterModule.addEventListener("change", reapplyFilters);
  termSearch.addEventListener("input", reapplyFilters);

  // Terminal Controls Listeners
  btnAutoScroll.addEventListener("click", () => {
    isAutoScroll = !isAutoScroll;
    btnAutoScroll.classList.toggle("active", isAutoScroll);
    if (isAutoScroll) termBody.scrollTop = termBody.scrollHeight;
  });

  btnPause.addEventListener("click", () => {
    isPaused = !isPaused;
    btnPause.classList.toggle("active", isPaused);
    btnPause.innerHTML = isPaused ? '<i class="fa-solid fa-play"></i> Resume' : '<i class="fa-solid fa-pause"></i> Pause';
    if (!isPaused) reapplyFilters();
  });

  btnJumpError.addEventListener("click", () => {
    const errLine = termBody.querySelector('.term-line[data-level="ERROR"], .term-line[data-level="WARN"]');
    if (errLine) {
      errLine.scrollIntoView({ behavior: "smooth", block: "center" });
      errLine.style.background = "rgba(255, 23, 68, 0.25)";
      setTimeout(() => { errLine.style.background = ""; }, 1800);
    } else {
      alert("No error lines found in the current buffer.");
    }
  });

  btnClearTerm.addEventListener("click", () => {
    termBody.innerHTML = '<div class="term-line" style="color:#546e7a;font-style:italic;">[VIEW CLEARED] Persisted logs remain in database.</div>';
  });

  btnCopyLogs.addEventListener("click", () => {
    const lines = eventLogBuffer.map(ev => `[${ev.timestamp}] [${ev.module}] [${ev.tool}] [${ev.stream}] ${ev.message}`);
    navigator.clipboard.writeText(lines.join("\n")).then(() => {
      alert("✔ Copied complete execution trace to clipboard.");
    });
  });

  btnExportLogs.addEventListener("click", () => {
    if (!activeAssessmentId) {
      alert("No active or loaded assessment to export.");
      return;
    }
    window.open(`${API_BASE}/api/admin/workflow/export/${activeAssessmentId}?format=txt`, "_blank");
  });

  // Stage Ribbon Update
  function updateStagePill(stage, status) {
    const stageUpper = (stage || "").toUpperCase();
    const stageMap = {
      "VALIDATION": "pill-validation",
      "TOOL_DISCOVERY": "pill-tools",
      "TOOLS": "pill-tools",
      "DNS": "pill-dns",
      "WHOIS": "pill-dns",
      "DNS_WHOIS": "pill-dns",
      "SUBDOMAINS": "pill-network",
      "NETWORK": "pill-network",
      "NETWORK_SCAN": "pill-network",
      "WEB_RECON": "pill-web",
      "WEB": "pill-web",
      "ENDPOINTS": "pill-web",
      "OSINT": "pill-web",
      "SAST": "pill-sast",
      "SAST_SCAN": "pill-sast",
      "ANALYSIS": "pill-sast",
      "AST": "pill-sast",
      "SEMGREP": "pill-sast",
      "AI": "pill-aiml",
      "AIML": "pill-aiml",
      "AI_ML_INFERENCE": "pill-aiml",
      "HEURISTIC": "pill-aiml",
      "AUTOFIX": "pill-autofix",
      "AUTOFIX_VALIDATION": "pill-autofix",
      "PATCH": "pill-autofix"
    };

    const pillId = stageMap[stageUpper];
    if (pillId) {
      const pill = document.getElementById(pillId);
      if (pill) {
        pill.classList.remove("running", "completed", "failed");
        const stLower = (status || "").toLowerCase();
        if (stLower === "running") pill.classList.add("running");
        if (stLower === "completed" || stLower === "success") pill.classList.add("completed");
        if (stLower === "failed" || stLower === "error") pill.classList.add("failed");
        const stElem = pill.querySelector(".stage-status");
        if (stElem) stElem.textContent = (status || "WAITING").toUpperCase();
      }
    }
  }

  function resetStagePills() {
    document.querySelectorAll(".stage-pill").forEach(p => {
      p.classList.remove("running", "completed", "failed");
      const stElem = p.querySelector(".stage-status");
      if (stElem) stElem.textContent = "WAITING";
    });
  }

  // Timer Tick
  let timerInterval = null;
  let startTime = 0;

  function startElapsedTimer() {
    startTime = Date.now();
    if (timerInterval) clearInterval(timerInterval);
    timerInterval = setInterval(() => {
      const elapsed = ((Date.now() - startTime) / 1000).toFixed(1);
      if (elapsedLabel) elapsedLabel.textContent = `Elapsed: ${elapsed}s`;
    }, 200);
  }

  function stopElapsedTimer() {
    if (timerInterval) clearInterval(timerInterval);
  }

  function onAssessmentFinished(status) {
    stopElapsedTimer();
    if (btnStart) {
      btnStart.disabled = false;
      btnStart.innerHTML = '<i class="fa-solid fa-play"></i> LAUNCH DIRECT ASSESSMENT';
    }
    if (btnCancel) btnCancel.disabled = true;
    if (btnStopScan) btnStopScan.disabled = true;

    updateStatusBadge(status);
    if (liveDot) {
      liveDot.style.background = status === "COMPLETED" ? "var(--green)" : "var(--crimson)";
      liveDot.style.boxShadow = "none";
    }
    fetchActivePlatformScans();
  }

  // ==========================================
  // PLATFORM SCANS OBSERVER LOGIC
  // ==========================================
  let platformScansList = [];
  let scansPollInterval = null;

  function updateStatusBadge(status) {
    if (!metaStatus) return;
    const st = (status || "WAITING").toUpperCase();
    metaStatus.textContent = st;
    metaStatus.className = "meta-val status-pill-badge";
    if (st === "RUNNING" || st === "QUEUED") {
      metaStatus.classList.add("status-running");
    } else if (st === "COMPLETED") {
      metaStatus.classList.add("status-completed");
    } else if (st === "FAILED" || st === "CANCELLED" || st === "ERROR") {
      metaStatus.classList.add("status-failed");
    } else {
      metaStatus.classList.add("status-waiting");
    }
  }

  async function fetchActivePlatformScans() {
    try {
      const res = await fetch(`${API_BASE}/api/admin/workflow/active-scans`, {
        headers: getAuthHeaders()
      });
      if (!res.ok) return;
      const data = await res.json();
      const scans = data.scans || [];
      platformScansList = scans;

      if (activeScansBadge) {
        activeScansBadge.textContent = scans.length;
      }

      if (!platformScanSelect) return;

      const currentVal = platformScanSelect.value;
      platformScanSelect.innerHTML = "";

      if (scans.length === 0) {
        const opt = document.createElement("option");
        opt.value = "";
        opt.textContent = "-- No platform scans detected yet --";
        platformScanSelect.appendChild(opt);
        return;
      }

      let runningScanToAutoSelect = null;

      scans.forEach((scan) => {
        const opt = document.createElement("option");
        opt.value = scan.job_id;
        const st = (scan.status || "UNKNOWN").toUpperCase();
        const icon = st === "RUNNING" || st === "QUEUED" ? "⚡" : (st === "COMPLETED" ? "✓" : "✗");
        opt.textContent = `${icon} [${st}] ${scan.type} — ${scan.target} (${scan.user_email || 'User'}) • ${scan.events_count || 0} events`;
        platformScanSelect.appendChild(opt);

        if ((st === "RUNNING" || st === "QUEUED") && !runningScanToAutoSelect) {
          runningScanToAutoSelect = scan;
        }
      });

      // Selection handling
      if (currentVal && scans.some(s => s.job_id === currentVal)) {
        platformScanSelect.value = currentVal;
      } else if (chkAutoFollow && chkAutoFollow.checked && runningScanToAutoSelect) {
        platformScanSelect.value = runningScanToAutoSelect.job_id;
        if (activeAssessmentId !== runningScanToAutoSelect.job_id) {
          selectPlatformScan(runningScanToAutoSelect.job_id);
        }
      } else if (!activeAssessmentId && scans.length > 0) {
        platformScanSelect.value = scans[0].job_id;
        selectPlatformScan(scans[0].job_id);
      }
    } catch (err) {
      console.warn("[workflow] Error fetching active platform scans:", err);
    }
  }

  function selectPlatformScan(jobId) {
    if (!jobId) return;
    const scan = platformScansList.find(s => s.job_id === jobId);
    activeAssessmentId = jobId;
    if (assessmentIdLabel) assessmentIdLabel.textContent = jobId;

    // Reset sequence & buffer for the new scan view
    currentSeq = 0;
    eventLogBuffer = [];
    currentAssessmentData = { findings: [], patches: [], stages: {} };
    termBody.innerHTML = "";

    const readyLine = document.createElement("div");
    readyLine.className = "term-line";
    readyLine.style.color = "#546e7a";
    readyLine.style.fontStyle = "italic";
    readyLine.textContent = `[OBSERVER] Attached to execution trace for ${jobId}. Streaming live lines...`;
    termBody.appendChild(readyLine);

    // Update metadata card
    if (scan) {
      if (metaSource) metaSource.textContent = scan.type || scan.source_page || "Platform Module";
      if (metaTarget) metaTarget.textContent = scan.target || "Target";
      if (metaUser) metaUser.textContent = scan.user_email || "User";
      updateStatusBadge(scan.status || "RUNNING");
      if (btnStopScan) {
        const isRun = (scan.status || "").toLowerCase() === "running" || (scan.status || "").toLowerCase() === "queued";
        btnStopScan.disabled = !isRun;
      }
    }

    resetStagePills();
    startElapsedTimer();

    // Connect WebSocket: replays events from seq 0 and streams live lines
    connectWebSocket(jobId, 0);

    // Fetch snapshot to fill findings & stage pills
    fetchScanSnapshot(jobId);
  }

  async function fetchScanSnapshot(jobId) {
    try {
      const res = await fetch(`${API_BASE}/api/admin/workflow/status/${jobId}`, {
        headers: getAuthHeaders()
      });
      if (!res.ok) return;
      const data = await res.json();
      const asmt = data.assessment || data;

      if (asmt.status) {
        updateStatusBadge(asmt.status);
        if (btnStopScan) {
          const isRun = asmt.status.toUpperCase() === "RUNNING" || asmt.status.toUpperCase() === "QUEUED";
          btnStopScan.disabled = !isRun;
        }
      }
      if (asmt.stages) {
        Object.entries(asmt.stages).forEach(([stageName, stageData]) => {
          const st = typeof stageData === "object" ? stageData.status : stageData;
          updateStagePill(stageName, st);
        });
      }
      if (asmt.findings && Array.isArray(asmt.findings)) {
        asmt.findings.forEach(f => {
          if (!currentAssessmentData.findings.some(cf => cf.id === f.id)) {
            currentAssessmentData.findings.push(f);
          }
        });
      }
      if (asmt.patches && Array.isArray(asmt.patches)) {
        asmt.patches.forEach(p => {
          if (!currentAssessmentData.patches.some(cp => cp.patch_id === p.patch_id)) {
            currentAssessmentData.patches.push(p);
          }
        });
      }
    } catch (e) {
      console.warn("[workflow] Error fetching snapshot for", jobId, e);
    }
  }

  if (platformScanSelect) {
    platformScanSelect.addEventListener("change", (e) => {
      const selectedJobId = e.target.value;
      if (selectedJobId) {
        selectPlatformScan(selectedJobId);
      }
    });
  }

  if (btnRefreshScans) {
    btnRefreshScans.addEventListener("click", () => {
      const icon = btnRefreshScans.querySelector("i");
      if (icon) icon.classList.add("fa-spin");
      fetchActivePlatformScans().finally(() => {
        setTimeout(() => { if (icon) icon.classList.remove("fa-spin"); }, 600);
      });
    });
  }

  if (btnStopScan) {
    btnStopScan.addEventListener("click", async () => {
      if (!activeAssessmentId) return;
      if (!confirm(`Terminate active scan ${activeAssessmentId}? Subprocesses will be terminated immediately.`)) return;

      try {
        const res = await fetch(`${API_BASE}/api/admin/workflow/cancel/${activeAssessmentId}`, {
          method: "POST",
          headers: getAuthHeaders()
        });
        if (res.ok) {
          onAssessmentFinished("CANCELLED");
          updateStatusBadge("CANCELLED");
          btnStopScan.disabled = true;
          fetchActivePlatformScans();
        }
      } catch (err) {
        alert(`Error cancelling scan: ${err.message}`);
      }
    });
  }

  if (btnReplayScan) {
    btnReplayScan.addEventListener("click", () => {
      if (!eventLogBuffer.length) {
        alert("No events buffered yet for this scan.");
        return;
      }
      termBody.innerHTML = "";
      const replayBanner = document.createElement("div");
      replayBanner.className = "term-line";
      replayBanner.style.color = "var(--cyan)";
      replayBanner.textContent = `=== REPLAYING ${eventLogBuffer.length} EVENTS FOR ${activeAssessmentId} ===`;
      termBody.appendChild(replayBanner);

      eventLogBuffer.forEach(ev => appendTerminalLine(ev));
      if (isAutoScroll) termBody.scrollTop = termBody.scrollHeight;
    });
  }

  // ==========================================
  // DIRECT ADMIN ASSESSMENT LAUNCH (OPTIONAL)
  // ==========================================
  if (btnStart) {
    btnStart.addEventListener("click", async () => {
      const target = targetInput.value.trim();
      const scope = scopeSelect.value;
      const workspace = workspaceSelect.value;

      if (!target) {
        alert("Please enter a valid target host or URL.");
        return;
      }

      btnStart.disabled = true;
      btnStart.innerHTML = '<i class="fa-solid fa-spinner fa-spin"></i> STARTING...';
      if (btnCancel) btnCancel.disabled = false;

      resetStagePills();

      try {
        const res = await fetch(`${API_BASE}/api/admin/workflow/start`, {
          method: "POST",
          headers: getAuthHeaders(),
          body: JSON.stringify({
            target: target,
            module_scope: scope,
            root_dir: workspace === "backend" ? "backend" : "sample_vulnerable_app",
            aggressive: false,
            run_osint: true
          })
        });

        if (!res.ok) {
          const err = await res.json();
          throw new Error(err.detail || "Failed to start assessment");
        }

        const data = await res.json();
        activeAssessmentId = data.assessment_id;
        if (assessmentIdLabel) assessmentIdLabel.textContent = activeAssessmentId;

        btnStart.innerHTML = '<i class="fa-solid fa-gear fa-spin"></i> RUNNING...';
        await fetchActivePlatformScans();
        selectPlatformScan(activeAssessmentId);

      } catch (err) {
        alert(`❌ Error launching assessment: ${err.message}`);
        btnStart.disabled = false;
        btnStart.innerHTML = '<i class="fa-solid fa-play"></i> LAUNCH DIRECT ASSESSMENT';
        if (btnCancel) btnCancel.disabled = true;
      }
    });
  }

  if (btnCancel) {
    btnCancel.addEventListener("click", async () => {
      if (!activeAssessmentId) return;
      if (!confirm(`Cancel running assessment ${activeAssessmentId}? Active subprocesses will be terminated.`)) return;

      try {
        const res = await fetch(`${API_BASE}/api/admin/workflow/cancel/${activeAssessmentId}`, {
          method: "POST",
          headers: getAuthHeaders()
        });
        if (res.ok) {
          onAssessmentFinished("CANCELLED");
        }
      } catch (err) {
        alert(`Error cancelling assessment: ${err.message}`);
      }
    });
  }

  // ==========================================
  // DETAIL DRAWER
  // ==========================================
  function openDetailDrawer(ev) {
    drawerTitle.textContent = `[${ev.stage}] ${ev.tool}`;
    drawerSubtitle.textContent = `${ev.event_id} | Seq #${ev.seq} | Stream: ${ev.stream}`;
    drawerPayload.textContent = JSON.stringify(ev, null, 2);
    detailDrawer.classList.add("open");
  }

  btnDrawerClose.addEventListener("click", () => {
    detailDrawer.classList.remove("open");
  });

  // ==========================================
  // TAB 2: MODULE 1 STEPS
  // ==========================================
  function renderModule1Steps() {
    const list = document.getElementById("mod1StepList");
    list.innerHTML = "";

    const mod1Events = eventLogBuffer.filter(ev => ev.module === "MODULE-1");
    if (mod1Events.length === 0) {
      list.innerHTML = '<div style="color:#78909c;font-family:var(--font-mono);font-size:12px;">No Module 1 reconnaissance events recorded yet.</div>';
      return;
    }

    const stagesGroup = {};
    mod1Events.forEach(ev => {
      if (!stagesGroup[ev.stage]) stagesGroup[ev.stage] = [];
      stagesGroup[ev.stage].push(ev);
    });

    Object.entries(stagesGroup).forEach(([stName, evList], idx) => {
      const card = document.createElement("div");
      card.style.background = "rgba(0,0,0,0.3)";
      card.style.border = "1px solid var(--border-color)";
      card.style.borderRadius = "8px";
      card.style.padding = "14px 18px";

      const header = document.createElement("div");
      header.style.display = "flex";
      header.style.justifyContent = "space-between";
      header.style.alignItems = "center";
      header.style.cursor = "pointer";

      header.innerHTML = `
        <div style="font-family:var(--font-mono);font-size:13px;font-weight:700;color:var(--cyan);">
          STEP 00${idx + 1} — ${stName} (${evList.length} events)
        </div>
        <span class="badge-system brand-badge">INSPECT</span>
      `;

      const detailsDiv = document.createElement("div");
      detailsDiv.style.marginTop = "10px";
      detailsDiv.style.fontFamily = "var(--font-mono)";
      detailsDiv.style.fontSize = "11px";
      detailsDiv.style.color = "#cfd8dc";
      detailsDiv.style.lineHeight = "1.6";

      const logsSnippet = evList.slice(0, 10).map(e => `[${e.tool}] ${e.message}`).join("\n");
      detailsDiv.innerHTML = `<pre style="background:#02050c;padding:8px;border-radius:4px;overflow-x:auto;">${logsSnippet}</pre>`;

      card.appendChild(header);
      card.appendChild(detailsDiv);
      list.appendChild(card);
    });
  }

  // ==========================================
  // TAB 3: MODULE 2 VULNERABILITIES
  // ==========================================
  function renderModule2Findings() {
    const tbody = document.getElementById("vulnTableBody");
    tbody.innerHTML = "";

    if (currentAssessmentData.findings.length === 0) {
      tbody.innerHTML = '<tr><td colspan="6" style="text-align:center;color:#78909c;">No vulnerabilities discovered yet.</td></tr>';
      return;
    }

    currentAssessmentData.findings.forEach(f => {
      const tr = document.createElement("tr");
      const sevClass = `sev-${(f.severity || "medium").toLowerCase()}`;
      tr.innerHTML = `
        <td style="color:var(--cyan);font-weight:700;">${f.id}</td>
        <td><b>${f.title}</b></td>
        <td><code>${f.file_path}:${f.line}</code></td>
        <td>${f.cwe}</td>
        <td><span class="sev-badge ${sevClass}">${f.severity}</span></td>
        <td><button class="term-ctrl-btn" style="font-size:10px;">Inspect Diff</button></td>
      `;
      tbody.appendChild(tr);
    });
  }

  // ==========================================
  // TAB 4: AI/ML REMEDIATION
  // ==========================================
  function renderAimlInferences() {
    const list = document.getElementById("aimlRunsList");
    list.innerHTML = "";

    const aimlEvents = eventLogBuffer.filter(ev => ev.module === "AIML");
    if (aimlEvents.length === 0) {
      list.innerHTML = '<div style="color:#78909c;font-family:var(--font-mono);font-size:12px;">No AI/ML inference records yet.</div>';
      return;
    }

    aimlEvents.forEach(ev => {
      const item = document.createElement("div");
      item.style.background = "rgba(0,0,0,0.3)";
      item.style.border = "1px solid var(--border-color)";
      item.style.borderRadius = "6px";
      item.style.padding = "10px 14px";
      item.style.fontSize = "12px";
      item.style.fontFamily = "var(--font-mono)";

      item.innerHTML = `
        <div style="color:var(--cyan);font-weight:700;">[${ev.stage}] ${ev.tool}</div>
        <div style="margin-top:4px;color:#cfd8dc;">${ev.message}</div>
      `;
      list.appendChild(item);
    });
  }

  // ==========================================
  // TAB 5: AUTOFIX PATCHES
  // ==========================================
  function renderAutoFixPatches() {
    const list = document.getElementById("patchCardsList");
    list.innerHTML = "";

    if (currentAssessmentData.patches.length === 0) {
      list.innerHTML = '<div style="color:#78909c;font-family:var(--font-mono);font-size:12px;">No patches proposed yet.</div>';
      return;
    }

    currentAssessmentData.patches.forEach(p => {
      const card = document.createElement("div");
      card.style.background = "rgba(0,0,0,0.35)";
      card.style.border = "1px solid var(--border-color)";
      card.style.borderRadius = "8px";
      card.style.padding = "16px";

      card.innerHTML = `
        <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:10px;">
          <div>
            <span style="color:var(--green);font-weight:700;font-family:var(--font-mono);">${p.patch_id}</span>
            <span style="margin-left:10px;color:#fff;font-weight:600;">${p.title}</span>
            <span style="margin-left:10px;font-size:11px;color:#90a4ae;">(${p.file_path})</span>
          </div>
          <span class="badge-stdout brand-badge">${p.status}</span>
        </div>
        <div class="diff-container">${formatUnifiedDiff(p.diff || "")}</div>
        <div style="display:flex;gap:10px;margin-top:12px;">
          <button class="btn-cyber btn-cyber-primary" style="font-size:11px;padding:6px 14px;" onclick="approvePatch('${p.patch_id}')"><i class="fa-solid fa-check"></i> Approve & Apply Patch</button>
          <button class="btn-cyber btn-cyber-danger" style="font-size:11px;padding:6px 14px;" onclick="rejectPatch('${p.patch_id}')"><i class="fa-solid fa-xmark"></i> Reject</button>
        </div>
      `;
      list.appendChild(card);
    });
  }

  function formatUnifiedDiff(diff) {
    if (!diff) return '<span style="color:#78909c;">No diff generated</span>';
    return diff.split("\n").map(line => {
      if (line.startsWith("+")) return `<div class="diff-add">${escapeHtml(line)}</div>`;
      if (line.startsWith("-")) return `<div class="diff-del">${escapeHtml(line)}</div>`;
      if (line.startsWith("@@")) return `<div class="diff-hdr">${escapeHtml(line)}</div>`;
      return `<div>${escapeHtml(line)}</div>`;
    }).join("");
  }

  function escapeHtml(text) {
    return text.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
  }

  window.approvePatch = async function(patchId) {
    if (!confirm(`Apply and verify patch ${patchId}?`)) return;
    try {
      const res = await fetch(`${API_BASE}/api/admin/workflow/autofix/approve`, {
        method: "POST",
        headers: getAuthHeaders(),
        body: JSON.stringify({ assessment_id: activeAssessmentId, patch_id: patchId, action: "APPROVE" })
      });
      if (res.ok) {
        alert("✔ Patch approved and marked applied.");
        const p = currentAssessmentData.patches.find(x => x.patch_id === patchId);
        if (p) p.status = "APPLIED";
        renderAutoFixPatches();
      }
    } catch (e) {
      alert("Error approving patch: " + e.message);
    }
  };

  window.rejectPatch = async function(patchId) {
    try {
      const res = await fetch(`${API_BASE}/api/admin/workflow/autofix/approve`, {
        method: "POST",
        headers: getAuthHeaders(),
        body: JSON.stringify({ assessment_id: activeAssessmentId, patch_id: patchId, action: "REJECT" })
      });
      if (res.ok) {
        alert("Patch rejected.");
        const p = currentAssessmentData.patches.find(x => x.patch_id === patchId);
        if (p) p.status = "REJECTED";
        renderAutoFixPatches();
      }
    } catch (e) {
      alert("Error rejecting patch: " + e.message);
    }
  };

  // ==========================================
  // TAB 6: COMMAND REGISTRY
  // ==========================================
  async function loadCommandRegistry() {
    const tbody = document.getElementById("registryTableBody");
    tbody.innerHTML = '<tr><td colspan="6" style="text-align:center;color:#78909c;">Diagnosing system security binaries and libraries...</td></tr>';

    try {
      const res = await fetch(`${API_BASE}/api/admin/workflow/command-registry`, {
        headers: getAuthHeaders()
      });
      if (!res.ok) throw new Error("Failed to load command registry");
      const data = await res.json();
      tbody.innerHTML = "";

      (data.tools || []).forEach(t => {
        const tr = document.createElement("tr");
        const isAvail = t.status.includes("AVAILABLE");
        const statusBadge = isAvail
          ? '<span class="badge-stdout brand-badge">AVAILABLE</span>'
          : '<span class="badge-stderr brand-badge">FALLBACK READY</span>';

        tr.innerHTML = `
          <td><b>${t.name}</b></td>
          <td><span style="color:#90a4ae;">${t.category}</span></td>
          <td><code>${t.path}</code></td>
          <td>${t.version}</td>
          <td>${statusBadge}</td>
          <td style="font-size:10px;color:#78909c;">${t.exit_code_semantics}</td>
        `;
        tbody.appendChild(tr);
      });
    } catch (e) {
      tbody.innerHTML = `<tr><td colspan="6" style="color:var(--crimson);text-align:center;">Error loading registry: ${e.message}</td></tr>`;
    }
  }

  document.getElementById("btnRefreshRegistry").addEventListener("click", loadCommandRegistry);

  // ==========================================
  // TAB 7: EXECUTION HISTORY
  // ==========================================
  async function loadExecutionHistory() {
    const tbody = document.getElementById("historyTableBody");
    tbody.innerHTML = '<tr><td colspan="9" style="text-align:center;color:#78909c;">Loading preserved assessments from database...</td></tr>';

    try {
      const res = await fetch(`${API_BASE}/api/admin/workflow/history`, {
        headers: getAuthHeaders()
      });
      if (!res.ok) throw new Error("Failed to load history");
      const data = await res.json();
      tbody.innerHTML = "";

      if (!data.history || data.history.length === 0) {
        tbody.innerHTML = '<tr><td colspan="9" style="text-align:center;color:#78909c;">No historical assessments recorded in MongoDB yet.</td></tr>';
        return;
      }

      data.history.forEach(h => {
        const tr = document.createElement("tr");
        const dateStr = h.created_at ? h.created_at.substring(0, 19).replace("T", " ") : "N/A";
        tr.innerHTML = `
          <td style="color:var(--cyan);font-weight:700;">${h.assessment_id}</td>
          <td>${h.target || "127.0.0.1"}</td>
          <td>${h.module_scope || "both"}</td>
          <td><span class="badge-stdout brand-badge">${h.status}</span></td>
          <td>${h.duration_seconds || 0}s</td>
          <td>${h.total_events || 0}</td>
          <td>${h.findings_count || 0}</td>
          <td style="font-size:11px;color:#90a4ae;">${dateStr}</td>
          <td>
            <button class="term-ctrl-btn" style="font-size:10px;" onclick="loadHistoricalAssessment('${h.assessment_id}')">
              <i class="fa-solid fa-folder-open"></i> Load Trace
            </button>
          </td>
        `;
        tbody.appendChild(tr);
      });
    } catch (e) {
      tbody.innerHTML = `<tr><td colspan="9" style="color:var(--crimson);text-align:center;">Error loading history: ${e.message}</td></tr>`;
    }
  }

  document.getElementById("btnRefreshHistory").addEventListener("click", loadExecutionHistory);

  window.loadHistoricalAssessment = async function(assessmentId) {
    activeAssessmentId = assessmentId;
    assessmentIdLabel.textContent = assessmentId;
    termBody.innerHTML = '<div class="term-line" style="color:#546e7a;font-style:italic;">Loading historical logs from database...</div>';
    eventLogBuffer = [];
    currentSeq = 0;

    // Switch to live terminal tab
    document.querySelector('.tab-btn[data-tab="tab-live"]').click();

    try {
      const res = await fetch(`${API_BASE}/api/admin/workflow/logs/${assessmentId}?limit=1000`, {
        headers: getAuthHeaders()
      });
      if (!res.ok) throw new Error("Failed to load historical logs");
      const data = await res.json();
      termBody.innerHTML = "";
      (data.events || []).forEach(ev => {
        handleIncomingEvent(ev);
      });
    } catch (e) {
      alert("Error loading historical trace: " + e.message);
    }
  };

  // ==========================================
  // TAB 8: REPORT DOWNLOADS
  // ==========================================
  document.getElementById("btnDownloadMod1Pdf").addEventListener("click", () => {
    if (!activeAssessmentId) {
      alert("Please execute or select an assessment first to download its report.");
      return;
    }
    window.open(`${API_BASE}/api/admin/workflow/report/${activeAssessmentId}/1/pdf?token=${encodeURIComponent(getAuthToken())}`, "_blank");
  });

  document.getElementById("btnDownloadMod1Json").addEventListener("click", () => {
    if (!activeAssessmentId) {
      alert("Please execute or select an assessment first to download its report.");
      return;
    }
    window.open(`${API_BASE}/api/admin/workflow/report/${activeAssessmentId}/1/json?token=${encodeURIComponent(getAuthToken())}`, "_blank");
  });

  document.getElementById("btnDownloadMod2Pdf").addEventListener("click", () => {
    if (!activeAssessmentId) {
      alert("Please execute or select an assessment first to download its report.");
      return;
    }
    window.open(`${API_BASE}/api/admin/workflow/report/${activeAssessmentId}/2/pdf?token=${encodeURIComponent(getAuthToken())}`, "_blank");
  });

  document.getElementById("btnDownloadMod2Json").addEventListener("click", () => {
    if (!activeAssessmentId) {
      alert("Please execute or select an assessment first to download its report.");
      return;
    }
    window.open(`${API_BASE}/api/admin/workflow/report/${activeAssessmentId}/2/json?token=${encodeURIComponent(getAuthToken())}`, "_blank");
  });

  // Initial load
  loadCommandRegistry();
  fetchActivePlatformScans();
  scansPollInterval = setInterval(() => {
    fetchActivePlatformScans();
  }, 3500);
})();
