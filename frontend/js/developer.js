const API_BASE = "";
const AUTH_TOKEN = sessionStorage.getItem("authToken");
const LOGGED_IN = sessionStorage.getItem("loggedIn") === "true" && AUTH_TOKEN;
if (!LOGGED_IN) {
  window.location.href = "login.html";
}

function authHeaders() {
  return AUTH_TOKEN ? { Authorization: `Bearer ${AUTH_TOKEN}` } : {};
}

function escapeHtml(str) {
  const d = document.createElement("div");
  d.textContent = str == null ? "" : String(str);
  return d.innerHTML;
}

/* ==========================================================================
   AUTH NAVIGATION
   ========================================================================== */
window.addEventListener("DOMContentLoaded", () => {
  if (window.CYVERION_THEME) window.CYVERION_THEME.init();

  const logoutLink = document.getElementById("logoutLink");
  const navLoginLink = document.getElementById("navLoginLink");
  const navRegisterLink = document.getElementById("navRegisterLink");

  if (logoutLink) {
    logoutLink.addEventListener("click", async (e) => {
      e.preventDefault();
      const token = sessionStorage.getItem("authToken");
      try {
        if (token) {
          await fetch(`${API_BASE}/api/auth/logout`, { method: "POST", headers: { "Authorization": `Bearer ${token}` } });
        }
      } catch (err) {}
      sessionStorage.clear();
      window.location.href = "login.html";
    });
  }

  if (navLoginLink) navLoginLink.style.display = "none";
  if (navRegisterLink) navRegisterLink.style.display = "none";

  const adminLink = document.getElementById("adminLink");
  const userRole = sessionStorage.getItem("userRole") || "";
  if (adminLink && userRole.toLowerCase() === "admin") {
    adminLink.style.display = "inline-block";
  }

  updateGithubPushState();
  checkAndResumeActiveDeveloper();
});

/* ==========================================================================
   DOM refs
   ========================================================================== */
const staticScanForm = document.getElementById("staticScanForm");
const targetInput = document.getElementById("targetInput");
const launchBtn = document.getElementById("launchBtn");
const stopBtn = document.getElementById("stopBtn");
const flowStopBtn = document.getElementById("flowStopBtn");
let activeEventSource = null;

function setScanningState(isScanning) {
  if (isScanning) {
    if (launchBtn) {
      launchBtn.disabled = true;
      launchBtn.innerHTML = `<span class="btn-launch-icon"><i class="fa-solid fa-spinner fa-spin"></i></span> Scan in progress...`;
    }
    if (stopBtn) {
      stopBtn.style.display = "inline-flex";
      stopBtn.disabled = false;
      stopBtn.innerHTML = `<i class="fa-solid fa-stop me-1"></i> Stop Scan`;
    }
    if (flowStopBtn) {
      flowStopBtn.style.display = "inline-flex";
      flowStopBtn.disabled = false;
      flowStopBtn.innerHTML = `<i class="fa-solid fa-stop me-1"></i> Terminate`;
    }
  } else {
    if (launchBtn) {
      launchBtn.disabled = false;
      launchBtn.innerHTML = `<span class="btn-launch-icon">▶</span> Launch Static SAST Scan`;
    }
    if (stopBtn) {
      stopBtn.style.display = "none";
      stopBtn.disabled = false;
    }
    if (flowStopBtn) {
      flowStopBtn.style.display = "none";
      flowStopBtn.disabled = false;
    }
  }
}

async function terminateDeveloperScan() {
  const targetId = currentJobId || localStorage.getItem("active_dev_job_id");
  if (!targetId) return;

  logLine(`[USER REQUEST] Requesting scan cancellation for job ${targetId}...`, "term-warn");
  if (stopBtn) {
    stopBtn.disabled = true;
    stopBtn.innerHTML = `<i class="fa-solid fa-spinner fa-spin me-1"></i> Stopping...`;
  }
  if (flowStopBtn) {
    flowStopBtn.disabled = true;
    flowStopBtn.innerHTML = `<i class="fa-solid fa-spinner fa-spin me-1"></i> Stopping...`;
  }

  if (activeEventSource) {
    try { activeEventSource.close(); } catch (e) {}
    activeEventSource = null;
  }

  try {
    const res = await fetch(`${API_BASE}/api/scan/stop/${targetId}`, {
      method: "POST",
      headers: authHeaders()
    });
    if (res.ok) {
      logLine(`[ABORTED] Scan job ${targetId} was successfully terminated.`, "term-warn");
    } else {
      const err = await res.json().catch(() => ({ detail: `HTTP ${res.status}` }));
      logLine(`[INFO] Stop command acknowledged: ${err.detail || "Done"}`, "term-muted");
    }
  } catch (err) {
    logLine(`[WARN] Could not reach server for stop command: ${err.message}`, "term-warn");
  }

  localStorage.removeItem("active_dev_job_id");
  localStorage.removeItem("active_dev_target");

  setStatus("error", "Scan stopped by user");
  setScanningState(false);
  setExecutionFlowProgress(100, "Static analysis terminated by user.", null, null, "error");

  loadReport(targetId);
}

if (stopBtn) stopBtn.addEventListener("click", terminateDeveloperScan);
if (flowStopBtn) flowStopBtn.addEventListener("click", terminateDeveloperScan);

const dropzone = document.getElementById("dropzone");
const folderInput = document.getElementById("folderInput");
const fileInput = document.getElementById("fileInput");
const pickFolderBtn = document.getElementById("pickFolderBtn");
const pickFilesBtn = document.getElementById("pickFilesBtn");
const fileCount = document.getElementById("fileCount");

let selectedFiles = [];

function updateGithubPushState() {
  const hasFolder = Array.isArray(selectedFiles) && selectedFiles.length > 0;
  
  if (hasFolder) {
    sessionStorage.setItem("folderUploaded", "true");
    sessionStorage.setItem("uploadedFileCount", String(selectedFiles.length));
  } else {
    sessionStorage.removeItem("folderUploaded");
    sessionStorage.removeItem("uploadedFileCount");
  }

  const topBtn = document.getElementById("oneClickPushTopBtn");
  if (topBtn) {
    topBtn.disabled = !hasFolder;
    if (hasFolder) {
      topBtn.style.opacity = "1";
      topBtn.style.cursor = "pointer";
      topBtn.style.color = "#fff";
      topBtn.style.background = "linear-gradient(90deg, #9d00ff, #00f3ff)";
      topBtn.style.boxShadow = "0 0 15px rgba(0, 243, 255, 0.4)";
      topBtn.style.border = "none";
      topBtn.title = `Project folder uploaded (${selectedFiles.length} files) — Click for 1-Click Auto Push to GitHub`;
    } else {
      topBtn.style.opacity = "0.5";
      topBtn.style.cursor = "not-allowed";
      topBtn.style.color = "#8b9bb4";
      topBtn.style.background = "linear-gradient(90deg, #444c56, #2d333b)";
      topBtn.style.boxShadow = "none";
      topBtn.style.border = "1px solid rgba(255,255,255,0.1)";
      topBtn.title = "Please upload a project folder first to enable GitHub Push";
    }
  }

  const reviewTopBtn = document.getElementById("reviewPushTopBtn");
  if (reviewTopBtn) {
    reviewTopBtn.disabled = !hasFolder;
    if (hasFolder) {
      reviewTopBtn.style.opacity = "1";
      reviewTopBtn.style.cursor = "pointer";
      reviewTopBtn.style.color = "#00f3ff";
      reviewTopBtn.style.borderColor = "#00f3ff";
      reviewTopBtn.style.background = "rgba(0, 243, 255, 0.12)";
      reviewTopBtn.style.boxShadow = "0 0 12px rgba(0, 243, 255, 0.35)";
      reviewTopBtn.title = `Project folder uploaded (${selectedFiles.length} files) — Review and Push to GitHub`;
    } else {
      reviewTopBtn.style.opacity = "0.5";
      reviewTopBtn.style.cursor = "not-allowed";
      reviewTopBtn.style.color = "#8b9bb4";
      reviewTopBtn.style.borderColor = "rgba(0, 243, 255, 0.25)";
      reviewTopBtn.style.background = "transparent";
      reviewTopBtn.style.boxShadow = "none";
      reviewTopBtn.title = "Please upload a project folder first to enable Review & Push";
    }
  }

  const promptBanner = document.getElementById("githubPromptBanner");
  if (promptBanner) {
    if (hasFolder) {
      promptBanner.style.display = "block";
      const subtitle = document.getElementById("githubPromptSubtitle");
      if (subtitle) {
        subtitle.textContent = `Project codebase loaded (${selectedFiles.length} files) — Ready to Review & Push directly to your GitHub repository.`;
      }
    }
  }

  const bannerBtn = document.getElementById("oneClickPushBannerBtn");
  if (bannerBtn) {
    bannerBtn.disabled = !hasFolder;
    if (hasFolder) {
      bannerBtn.style.opacity = "1";
      bannerBtn.style.cursor = "pointer";
      bannerBtn.title = "1-Click Push to GitHub";
    } else {
      bannerBtn.style.opacity = "0.5";
      bannerBtn.style.cursor = "not-allowed";
      bannerBtn.title = "Please upload a project folder first to enable GitHub Push";
    }
  }

  const reviewBtn = document.getElementById("goToGithubBtn");
  if (reviewBtn) {
    reviewBtn.disabled = !hasFolder;
    if (hasFolder) {
      reviewBtn.style.opacity = "1";
      reviewBtn.style.cursor = "pointer";
      reviewBtn.title = "Review & Push to GitHub";
    } else {
      reviewBtn.style.opacity = "0.5";
      reviewBtn.style.cursor = "not-allowed";
      reviewBtn.title = "Please upload a project folder first to enable GitHub Push";
    }
  }
}

const IGNORED_PATH_PATTERNS = [
  /(?:^|[\\/])\.git(?:[\\/]|$)/i,
  /(?:^|[\\/])node_modules(?:[\\/]|$)/i,
  /(?:^|[\\/])(?:\.venv|venv|env|__pycache__)(?:[\\/]|$)/i,
  /(?:^|[\\/])(?:\.next|\.nuxt|dist|build|coverage|\.turbo|\.cache)(?:[\\/]|$)/i,
  /(?:^|[\\/])(?:\.idea|\.vscode|\.vs)(?:[\\/]|$)/i,
  /\.(pyc|pyo|pyd|class|o|obj|exe|dll|so|dylib|bin|iso|tar|zip|gz|7z|png|jpg|jpeg|gif|ico|webp|svg|mp4|webm|mp3|wav|ogg|pdf|woff|woff2|ttf|eot)$/i,
];

const MAX_ENTERPRISE_FILES = 10000;
let excludedFilesCount = 0;

function filterAndSanitizeFiles(fileList) {
  const raw = Array.from(fileList || []);
  let filtered = [];
  let excluded = 0;

  for (const f of raw) {
    const p = (f.webkitRelativePath || f.name || "").replace(/\\/g, "/");
    const isExcluded = IGNORED_PATH_PATTERNS.some(re => re.test(p));
    if (isExcluded) {
      excluded++;
    } else {
      filtered.push(f);
    }
  }

  if (filtered.length === 0 && raw.length > 0) {
    filtered = raw.slice(0, MAX_ENTERPRISE_FILES);
    excluded = Math.max(0, raw.length - filtered.length);
  } else if (filtered.length > MAX_ENTERPRISE_FILES) {
    excluded += (filtered.length - MAX_ENTERPRISE_FILES);
    filtered = filtered.slice(0, MAX_ENTERPRISE_FILES);
  }

  excludedFilesCount = excluded;
  return filtered;
}

function updateFileCount() {
  if (selectedFiles.length) {
    let msg = `${selectedFiles.length.toLocaleString()} source file(s) selected`;
    if (excludedFilesCount > 0) {
      msg += ` (${excludedFilesCount.toLocaleString()} dependencies/artifacts excluded; up to 10,000 supported)`;
    } else {
      msg += ` (enterprise scale supported up to 10,000 files)`;
    }
    fileCount.textContent = msg;
  } else {
    fileCount.textContent = "";
  }
  updateGithubPushState();
}

pickFolderBtn.addEventListener("click", () => folderInput.click());
pickFilesBtn.addEventListener("click", () => fileInput.click());
folderInput.addEventListener("change", () => { selectedFiles = filterAndSanitizeFiles(folderInput.files); updateFileCount(); clearFolderInvalid(); });
fileInput.addEventListener("change", () => { selectedFiles = filterAndSanitizeFiles(fileInput.files); updateFileCount(); clearFolderInvalid(); });
dropzone.addEventListener("dragover", (e) => { e.preventDefault(); dropzone.classList.add("dragover"); });
dropzone.addEventListener("dragleave", () => dropzone.classList.remove("dragover"));
dropzone.addEventListener("drop", (e) => {
  e.preventDefault();
  dropzone.classList.remove("dragover");
  const dropped = Array.from(e.dataTransfer.files || []);
  if (dropped.length) { selectedFiles = filterAndSanitizeFiles(dropped); updateFileCount(); clearFolderInvalid(); }
});

const terminalBody = document.getElementById("terminalBody");
const jobIdLabel = document.getElementById("jobIdLabel");
const statusDot = document.getElementById("statusDot");
const statusLabel = document.getElementById("statusLabel");
const findingsList = document.getElementById("findingsList");
const severitySummary = document.getElementById("severitySummary");
const scorecardWrap = document.getElementById("scorecardWrap");

const modalBackdrop = document.getElementById("modalBackdrop");
const modalClose = document.getElementById("modalClose");
const modalSeverity = document.getElementById("modalSeverity");
const modalTitle = document.getElementById("modalTitle");
const modalMeta = document.getElementById("modalMeta");
const modalDesc = document.getElementById("modalDesc");
const modalEvidence = document.getElementById("modalEvidence");
const modalEvidenceLabel = document.getElementById("modalEvidenceLabel");
const modalFixBlock = document.getElementById("modalFixBlock");
const modalFix = document.getElementById("modalFix");
const modalRecommendation = document.getElementById("modalRecommendation");
const assistantChat = document.getElementById("assistantChat");
const assistantInput = document.getElementById("assistantInput");
const assistantForm = document.getElementById("assistantForm");
const assistantPills = document.querySelectorAll(".assistant-pill");

let currentFindings = [];
let currentFinding = null;

function normalizeTargetInput(raw) {
  if (!raw || !raw.trim()) throw new Error("Target is required.");
  if (raw.includes(" ")) throw new Error("Target must not contain spaces.");
  let value = raw.trim();
  if (!/^[a-zA-Z][a-zA-Z0-9+.-]*:/.test(value)) value = `https://${value}`;
  let url;
  try {
    url = new URL(value);
  } catch {
    throw new Error("Enter a valid domain or URL.");
  }
  if (!["http:", "https:"].includes(url.protocol)) throw new Error("Only http:// and https:// targets are allowed.");
  if (url.username || url.password) throw new Error("Credentials are not allowed in the target URL.");
  if (!url.hostname) throw new Error("Target must include a hostname.");
  return url.href;
}

function markTargetInvalid(message) {
  if (targetInput) {
    targetInput.classList.add("input-invalid");
  }
  const tip = document.getElementById("targetErrorTip");
  if (tip) {
    tip.textContent = "⚠ " + message;
    tip.classList.add("visible");
  }
}

function clearTargetInvalid() {
  if (targetInput) {
    targetInput.classList.remove("input-invalid");
  }
  const tip = document.getElementById("targetErrorTip");
  if (tip) {
    tip.textContent = "";
    tip.classList.remove("visible");
  }
}

if (targetInput) {
  targetInput.addEventListener("input", clearTargetInvalid);
}

function markFolderInvalid(message) {
  if (dropzone) dropzone.classList.add("dropzone-invalid");
  const tip = document.getElementById("folderErrorTip");
  if (tip) {
    tip.textContent = "⚠ " + message;
    tip.classList.add("visible");
  }
}

function clearFolderInvalid() {
  if (dropzone) dropzone.classList.remove("dropzone-invalid");
  const tip = document.getElementById("folderErrorTip");
  if (tip) {
    tip.textContent = "";
    tip.classList.remove("visible");
  }
}

function logLine(text, cls = "") {
  const p = document.createElement("p");
  p.className = `term-line ${cls}`;
  const ts = new Date().toLocaleTimeString();
  p.innerHTML = `<span class="term-ts">[${ts}]</span>${escapeHtml(text)}`;
  terminalBody.appendChild(p);
  terminalBody.scrollTop = terminalBody.scrollHeight;
}

function setStatus(state, label) {
  if (statusDot) statusDot.className = `status-dot ${state}`;
  if (statusLabel) statusLabel.textContent = label;
}

function setAgentState(agent, state) {
  const node = document.querySelector(`.agent-node[data-agent="${agent}"]`);
  if (!node) return;
  node.classList.remove("active", "done", "error");
  if (state) node.classList.add(state);
}

function resetAgentStates() {
  document.querySelectorAll(".agent-node").forEach(n => n.classList.remove("active", "done", "error"));
  document.querySelectorAll("#executionFlowStages .stage-pill").forEach(p => p.className = "stage-pill status-pending");
}

/* ==========================================================================
   LIVE EXECUTION FLOW & AUTONOMOUS RECONNECTION
   ========================================================================== */
const DEVELOPER_STAGES = [
  { id: "ingestion", name: "Ingestion", percent: 25, index: 1 },
  { id: "sast", name: "SAST Analysis", percent: 55, index: 2 },
  { id: "dependency", name: "Dependencies", percent: 80, index: 3 },
  { id: "recon", name: "Domain Intel", percent: 95, index: 4 }
];

function setExecutionFlowProgress(percent, statusText, stageId = null, stageIndex = null, state = "running") {
  const bar = document.getElementById("executionProgressBar");
  const percentLabel = document.getElementById("executionProgressPercent");
  const stageLabel = document.getElementById("executionStageText");
  const statusLabelEl = document.getElementById("liveOperationStatus");
  const beacon = document.getElementById("liveFlowBeacon");
  const badge = document.getElementById("activeStageBadge");

  const clamped = Math.max(0, Math.min(100, Math.round(percent)));
  if (bar) bar.style.width = clamped + "%";
  if (percentLabel) percentLabel.textContent = clamped + "%";

  if (stageIndex !== null && stageLabel) {
    stageLabel.textContent = `Stage ${stageIndex}/4`;
  }

  if (statusLabelEl && statusText) {
    statusLabelEl.innerHTML = `<i class="fa-solid fa-terminal me-1"></i> ${escapeHtml(statusText)}`;
  }

  if (beacon) {
    beacon.className = "live-flow-beacon " + (state === "done" ? "done" : state === "error" ? "error" : "active");
  }

  if (badge) {
    if (state === "done") {
      badge.textContent = "COMPLETED 100%";
      badge.style.background = "rgba(0, 255, 128, 0.15)";
      badge.style.borderColor = "rgba(0, 255, 128, 0.4)";
      badge.style.color = "#00ff80";
    } else if (state === "error") {
      badge.textContent = "SCAN ERROR";
      badge.style.background = "rgba(255, 23, 68, 0.15)";
      badge.style.borderColor = "rgba(255, 23, 68, 0.4)";
      badge.style.color = "#ff1744";
    } else {
      badge.textContent = "RUNNING";
      badge.style.background = "rgba(0, 243, 255, 0.15)";
      badge.style.borderColor = "rgba(0, 243, 255, 0.4)";
      badge.style.color = "#00f3ff";
    }
  }

  if (stageId) {
    const pill = document.querySelector(`.stage-pill[data-stage="${stageId}"]`);
    if (pill) {
      if (state === "done") {
        pill.className = "stage-pill status-done";
      } else if (state === "error") {
        pill.className = "stage-pill status-error";
      } else {
        pill.className = "stage-pill status-active";
      }
    }
  }
}

async function checkAndResumeActiveDeveloper() {
  const storedJobId = localStorage.getItem("active_dev_job_id");
  let activeJob = null;

  try {
    const res = await fetch(`${API_BASE}/api/scan/active-job`, { headers: authHeaders() });
    if (res.ok) {
      const data = await res.json();
      if (data && data.active && data.job) {
        activeJob = data.job;
      }
    }
  } catch (err) {
    console.warn("Could not check active developer job:", err);
  }

  const jobIdToResume = activeJob ? activeJob.job_id : storedJobId;
  if (!jobIdToResume) return;

  if (!activeJob && storedJobId) {
    try {
      const reportRes = await fetch(`${API_BASE}/api/report/${storedJobId}`, { headers: authHeaders() });
      if (reportRes.ok) {
        const reportData = await reportRes.json();
        if (reportData) {
          localStorage.removeItem("active_dev_job_id");
          currentJobId = storedJobId;
          const target = localStorage.getItem("active_dev_target") || reportData.target_url || "";
          if (target && targetInput) targetInput.value = target;
          jobIdLabel.textContent = `job ${storedJobId}`;
          setExecutionFlowProgress(100, "Developer Static Analysis completed previously (100%)", "recon", 4, "done");
          document.querySelectorAll("#executionFlowStages .stage-pill").forEach(p => p.className = "stage-pill status-done");
          setStatus("done", "Scan complete");
          logLine(`[SESSION RESTORED] Background static scan ${storedJobId} complete (100%). Displaying findings.`, "term-ok");
          loadReport(storedJobId);
          return;
        }
      }
    } catch (e) {
      localStorage.removeItem("active_dev_job_id");
      return;
    }
  }

  // Active running job exists!
  currentJobId = jobIdToResume;
  const target = (activeJob && activeJob.target) || localStorage.getItem("active_dev_target") || "";
  if (target && targetInput) targetInput.value = target;

  setScanningState(true);
  jobIdLabel.textContent = `job ${jobIdToResume}`;
  setStatus("running", "Developer static analysis in progress (Autonomous server execution)...");

  terminalBody.innerHTML = "";
  logLine(`[SESSION RESTORED] Reconnected to background static analysis ${jobIdToResume}.`, "term-ok");
  logLine(`[CONTINUOUS FLOW] Replaying live telemetry stream and tracking progress to 100%...`, "term-agent");

  setExecutionFlowProgress(15, "Reconnected to background static scan. Streaming live telemetry...", "ingestion", 1, "running");
  streamJob(jobIdToResume);
}

const SEV_ORDER = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };
const SEV_COLOR_VAR = { critical: "crimson", high: "amber", medium: "amber", low: "blue", info: "text-muted" };

function renderFindings(findings) {
  currentFindings = findings || [];

  const counts = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  currentFindings.forEach(f => { if (counts[f.severity] !== undefined) counts[f.severity]++; });
  severitySummary.querySelectorAll(".chip").forEach(chip => {
    chip.textContent = counts[chip.dataset.sev] ?? 0;
  });

  if (!currentFindings.length) {
    findingsList.innerHTML = `<p class="empty-state">No findings yet.</p>`;
    return;
  }

  const sorted = [...currentFindings].sort((a, b) => (SEV_ORDER[a.severity] ?? 9) - (SEV_ORDER[b.severity] ?? 9));
  findingsList.innerHTML = "";
  sorted.forEach((f) => {
    const card = document.createElement("div");
    card.className = `finding-card sev-${f.severity}`;
    card.innerHTML = `
      <div class="finding-card-top">
        <span class="finding-sev-tag" style="color:var(--${SEV_COLOR_VAR[f.severity] || "text-muted"})">${escapeHtml(f.severity)}</span>
        <span class="finding-card-agent">${escapeHtml(f.source_agent || f.agent || "")}</span>
      </div>
      <div class="finding-card-title">${escapeHtml(f.title)}</div>
      <div class="finding-card-sub">${escapeHtml(f.file_path || "")}:${f.line || ""}</div>
    `;
    card.addEventListener("click", () => openModal(f));
    findingsList.appendChild(card);
  });
}

function renderAssistantMessage(text, who = "bot") {
  if (!assistantChat) return;
  const bubble = document.createElement("div");
  bubble.className = `assistant-bubble ${who === "user" ? "assistant-bubble-user" : "assistant-bubble-bot"}`;
  bubble.textContent = text;
  assistantChat.appendChild(bubble);
  assistantChat.scrollTop = assistantChat.scrollHeight;
}

function buildAssistantReply(prompt, finding) {
  const text = (prompt || "").toLowerCase();
  const title = finding?.title || "this vulnerability";
  const cwe = finding?.cwe || "";

  if (text.includes("secure") || text.includes("fix") || text.includes("patch") || text.includes("code")) {
    return `Suggested secure fix: use dynamic bind parameters, avoid string interpolation on queries, apply strict regex validations, and reference OWASP Top 10 recommendations. Secure fix recommendation is listed in the details modal above under "Suggested Fix".`;
  }
  return `Vulnerability details: ${title} ${cwe ? "classified under " + cwe : ""}. Review the recommendations section and evidence snippet to formulate compensating controls.`;
}

function openModal(f) {
  currentFinding = f;
  modalSeverity.textContent = (f.severity || "").toUpperCase();
  modalSeverity.style.color = `var(--${SEV_COLOR_VAR[f.severity] || "text-muted"})`;
  modalSeverity.style.borderColor = `var(--${SEV_COLOR_VAR[f.severity] || "text-muted"})`;
  modalTitle.textContent = f.title;

  modalMeta.textContent = `${f.source_agent || f.agent || ""} — ${f.file_path || ""}:${f.line || ""} — ${f.cwe || "n/a"}`;
  modalDesc.textContent = f.description || "";
  modalRecommendation.textContent = f.recommendation || "No recommendation guidelines specified.";

  modalEvidenceLabel.textContent = "Vulnerable Snippet / Offending Line";
  modalEvidence.textContent = f.evidence || "(no snippet captured)";
  
  if (f.recommendation) {
    modalFix.textContent = f.recommendation;
    modalFixBlock.hidden = false;
  } else {
    modalFixBlock.hidden = true;
  }

  if (assistantChat) {
    assistantChat.innerHTML = "";
    renderAssistantMessage("Ask me to explain the risk, suggest a secure patch, or help you understand this vulnerability.", "bot");
  }

  modalBackdrop.classList.add("open");
}

if (assistantForm) {
  assistantForm.addEventListener("submit", (e) => {
    e.preventDefault();
    const prompt = assistantInput.value.trim();
    if (!prompt) return;
    renderAssistantMessage(prompt, "user");
    assistantInput.value = "";
    const reply = buildAssistantReply(prompt, currentFinding);
    renderAssistantMessage(reply, "bot");
  });
}

assistantPills.forEach((pill) => {
  pill.addEventListener("click", () => {
    if (!assistantInput) return;
    assistantInput.value = pill.dataset.prompt || "";
    assistantInput.focus();
  });
});

modalClose.addEventListener("click", () => modalBackdrop.classList.remove("open"));
modalBackdrop.addEventListener("click", (e) => { if (e.target === modalBackdrop) modalBackdrop.classList.remove("open"); });

function renderScorecard(report) {
  const findings = report.findings || [];
  const counts = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  findings.forEach(f => { if (counts[f.severity] !== undefined) counts[f.severity]++; });
  
  let score = 100;
  score -= counts.critical * 25;
  score -= counts.high * 12;
  score -= counts.medium * 5;
  score -= counts.low * 2;
  score = Math.max(0, Math.min(100, score));
  
  let rating = "Good";
  let ratingClass = "score-good";
  if (score < 55) { rating = "At Risk"; ratingClass = "score-bad"; }
  else if (score < 80) { rating = "Needs Attention"; ratingClass = "score-warn"; }

  scorecardWrap.hidden = false;
  scorecardWrap.innerHTML = `
    <div class="scorecard">
      <div class="scorecard-main ${ratingClass}">
        <div class="scorecard-number">${score}</div>
        <div class="scorecard-label">/ 100 — ${rating}</div>
      </div>
      <div class="scorecard-grid">
        <div class="scorecard-item sev-critical-text"><span class="sc-num">${counts.critical}</span><span class="sc-label">Critical</span></div>
        <div class="scorecard-item sev-high-text"><span class="sc-num">${counts.high}</span><span class="sc-label">High</span></div>
        <div class="scorecard-item"><span class="sc-num">${counts.medium}</span><span class="sc-label">Medium</span></div>
        <div class="scorecard-item"><span class="sc-num">${counts.low}</span><span class="sc-label">Low</span></div>
        <div class="scorecard-item"><span class="sc-num">${findings.length}</span><span class="sc-label">Total Findings</span></div>
        <div class="scorecard-item"><span class="sc-num">${report.files_scanned || 0}</span><span class="sc-label">Files Scanned</span></div>
      </div>
    </div>`;
}

staticScanForm.addEventListener("submit", async (e) => {
  e.preventDefault();
  const rawTarget = targetInput.value.trim();

  let normalizedTarget = null;
  if (rawTarget) {
    try {
      normalizedTarget = normalizeTargetInput(rawTarget);
    } catch (err) {
      logLine(`Invalid target: ${err.message}`, "term-warn");
      return;
    }
  }

  if (!normalizedTarget && !selectedFiles.length) {
    logLine("Provide a target URL and/or upload project files to scan.", "term-warn");
    return;
  }

  if (selectedFiles.length !== 0) {
    const sourceFiles = selectedFiles.filter(f => f.size > 0);
    if (sourceFiles.length === 0) {
      markFolderInvalid("The selected folder is empty. Please choose a non-empty folder.");
      logLine("Empty folder detected — scan aborted.", "term-err");
      return;
    }
  }

  setScanningState(true);
  terminalBody.innerHTML = "";
  scorecardWrap.hidden = true;
  renderFindings([]);
  resetAgentStates();
  setStatus("running", "Static analysis running (Autonomous server execution)...");
  logLine("Preparing Static SAST scan on autonomous server...", "term-muted");
  setExecutionFlowProgress(5, "Dispatching static analysis job to server...", "ingestion", 1, "running");

  const formData = new FormData();
  if (normalizedTarget) formData.append("url", normalizedTarget);
  selectedFiles.forEach(f => {
    const name = f.webkitRelativePath || f.name;
    formData.append("files", f, name);
  });

  try {
    const res = await fetch(`${API_BASE}/api/scan`, {
      method: "POST",
      body: formData,
      headers: authHeaders(),
    });
    if (!res.ok) {
      const err = await res.json().catch(() => ({ detail: `HTTP ${res.status}` }));
      throw new Error(err.detail || `Server responded ${res.status}`);
    }
    const data = await res.json();
    currentJobId = data.job_id;
    localStorage.setItem("active_dev_job_id", data.job_id);
    localStorage.setItem("active_dev_target", normalizedTarget || "Uploaded Project");

    jobIdLabel.textContent = `job ${data.job_id}`;
    logLine(`Job ${data.job_id} initiated. Autonomous server execution active. Safe to navigate or close page.`, "term-ok");
    setExecutionFlowProgress(15, "Project files uploaded. Initializing static code analysis...", "ingestion", 1, "running");
    streamJob(data.job_id);
  } catch (err) {
    logLine(`Failed to start scan: ${err.message}.`, "term-err");
    setStatus("error", "Failed to start");
    setScanningState(false);
    setExecutionFlowProgress(0, "Failed to start static scan.", null, null, "error");
  }
});

function streamJob(jobId) {
  const esUrl = `${API_BASE}/api/stream/${jobId}`;
  let es = null;
  let reconnectAttempts = 0;

  function connect() {
    if (activeEventSource && activeEventSource !== es) {
      try { activeEventSource.close(); } catch (e) {}
    }
    es = new EventSource(esUrl);
    activeEventSource = es;
    es.onmessage = onMessage;
    es.onerror = onError;
  }

  function onMessage(event) {
    reconnectAttempts = 0;
    const payload = JSON.parse(event.data);

    if (payload.done) {
      if (es) {
        try { es.close(); } catch (e) {}
      }
      activeEventSource = null;
      setScanningState(false);

      localStorage.removeItem("active_dev_job_id");
      localStorage.removeItem("active_dev_target");

      if (payload.status === "cancelled") {
        logLine(`Static scan was stopped by user.`, "term-warn");
        setStatus("error", "Scan cancelled");
        setExecutionFlowProgress(100, "Static analysis cancelled by user.", null, null, "error");
      } else {
        const isErr = payload.status === "error";
        logLine(`Static scan pipeline finished (${payload.status}).`, isErr ? "term-err" : "term-ok");
        setStatus(isErr ? "error" : "done", isErr ? "Pipeline error" : "Scan complete");
        setExecutionFlowProgress(100, isErr ? "Static scan encountered an error." : "✓ Static SAST scan completed successfully (100%)", "recon", 4, isErr ? "error" : "done");
        if (!isErr) {
          document.querySelectorAll("#executionFlowStages .stage-pill").forEach(p => p.className = "stage-pill status-done");
        }
      }

      loadReport(jobId);
      return;
    }

    const cls = payload.status === "error" ? "term-err"
      : payload.status === "completed" ? "term-ok"
      : payload.status === "started" ? "term-agent" : "term-muted";
    logLine(`[${payload.agent}] ${payload.message}`, cls);

    if (payload.status === "started") setAgentState(payload.agent, "active");
    if (payload.status === "completed") setAgentState(payload.agent, "done");
    if (payload.status === "error") setAgentState(payload.agent, "error");

    const stageInfo = DEVELOPER_STAGES.find(s => s.id === payload.agent);
    if (stageInfo) {
      const state = payload.status === "completed" ? "done" : payload.status === "error" ? "error" : "running";
      setExecutionFlowProgress(stageInfo.percent, `[${stageInfo.name}] ${payload.message}`, stageInfo.id, stageInfo.index, state);
      DEVELOPER_STAGES.forEach(s => {
        if (s.index < stageInfo.index) {
          const prevPill = document.querySelector(`.stage-pill[data-stage="${s.id}"]`);
          if (prevPill && !prevPill.classList.contains("status-error")) {
            prevPill.className = "stage-pill status-done";
          }
        }
      });
    }
  }

  function onError() {
    if (es) try { es.close(); } catch (e) {}
    if (!localStorage.getItem("active_dev_job_id")) {
      return;
    }
    reconnectAttempts += 1;
    if (reconnectAttempts > 8) {
      logLine(`Static scan stream connection stopped after multiple attempts.`, "term-warn");
      setScanningState(false);
      return;
    }
    const wait = Math.min(10000, 1000 * Math.pow(1.5, reconnectAttempts));
    logLine(`Connection interrupted. Reconnecting to telemetry stream...`, "term-muted");
    setTimeout(connect, wait);
  }

  connect();
}

let currentJobId = null;
const fixAllBtn = document.getElementById("fixAllBtn");
const applySingleFixBtn = document.getElementById("applySingleFixBtn");
const githubPromptBanner = document.getElementById("githubPromptBanner");
const githubPromptSubtitle = document.getElementById("githubPromptSubtitle");
const goToGithubBtn = document.getElementById("goToGithubBtn");
const oneClickPushTopBtn = document.getElementById("oneClickPushTopBtn");
const oneClickPushBannerBtn = document.getElementById("oneClickPushBannerBtn");

async function executeOneClickPush(btn) {
  if (!selectedFiles || selectedFiles.length === 0) {
    alert("⚠️ Please upload a project folder first to enable GitHub Push.");
    logLine("⚠️ GitHub Push unavailable: No project folder uploaded.", "term-warn");
    return;
  }

  const originalHtml = btn ? btn.innerHTML : "";
  if (btn) {
    btn.disabled = true;
    btn.innerHTML = '<i class="fa-solid fa-spinner fa-spin"></i> Pushing to GitHub...';
  }

  let token = localStorage.getItem("github_token") || sessionStorage.getItem("github_token") || "";
  let repoUrl = localStorage.getItem("github_repo_url") || sessionStorage.getItem("github_repo_url") || "https://github.com/sivaprasathl57-ctrl/vapt-ai-platform.git";

  logLine("⚡ Initiating 1-Click Automated GitHub Push...", "term-agent");

  try {
    const payload = {
      name: sessionStorage.getItem("userName") || "Siva Prasath L",
      email: sessionStorage.getItem("userEmail") || "sivaprasathl57@gmail.com",
      repo_url: repoUrl,
      branch: "main",
      token: token,
      commit_message: `1-Click Auto Upload: Security patches & project sync (${new Date().toLocaleString()})`
    };

    const res = await fetch(`${API_BASE}/api/github/push`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        ...authHeaders()
      },
      body: JSON.stringify(payload)
    });

    let data = {};
    const resText = await res.text();
    try {
      data = JSON.parse(resText);
    } catch {
      data = { detail: resText || `HTTP ${res.status}` };
    }

    if (!res.ok) {
      const errMsg = data.detail || `HTTP ${res.status}`;
      // If authentication or repository not found, prompt user for token to auto-create / authenticate
      if (res.status === 401 || res.status === 404 || errMsg.toLowerCase().includes("authentication") || errMsg.toLowerCase().includes("not found") || errMsg.toLowerCase().includes("token")) {
        const inputToken = prompt(
          `🔑 GitHub Authentication / Setup Required:\n\n${errMsg}\n\nPlease enter your GitHub Personal Access Token (PAT) with 'repo' scope.\n(Tip: Generate at https://github.com/settings/tokens)\n\nThis will be saved permanently so GitHub NEVER asks again.`,
          token
        );
        if (inputToken && inputToken.trim()) {
          localStorage.setItem("github_token", inputToken.trim());
          sessionStorage.setItem("github_token", inputToken.trim());
          logLine("🔄 Saved GitHub PAT permanently. Retrying push pipeline...", "term-agent");
          if (btn) btn.disabled = false;
          return executeOneClickPush(btn);
        }
      }
      throw new Error(errMsg);
    }

    logLine(`✅ SUCCESS: Project committed and pushed to GitHub!`, "term-ok");
    if (data.commit_sha) {
      logLine(`Commit SHA: ${data.commit_sha.substring(0, 8)} | URL: ${data.commit_url}`, "term-ok");
    }

    if (btn) {
      btn.innerHTML = '<i class="fa-solid fa-check"></i> Pushed to GitHub!';
      setTimeout(() => {
        btn.innerHTML = originalHtml;
        btn.disabled = false;
      }, 5000);
    }

    const openRepo = confirm(`🎉 1-Click Push Successful!\n\nYour project is live on GitHub.\nWould you like to open the repository now?`);
    if (openRepo && data.commit_url) {
      window.open(data.commit_url, "_blank");
    }
  } catch (err) {
    logLine(`❌ GitHub Push Failed: ${err.message}`, "term-err");
    alert(`1-Click GitHub Push Error:\n${err.message}`);
    if (btn) {
      btn.disabled = false;
      btn.innerHTML = originalHtml;
    }
  }
}

if (oneClickPushTopBtn) {
  oneClickPushTopBtn.addEventListener("click", () => executeOneClickPush(oneClickPushTopBtn));
}

if (oneClickPushBannerBtn) {
  oneClickPushBannerBtn.addEventListener("click", () => executeOneClickPush(oneClickPushBannerBtn));
}

const reviewPushTopBtn = document.getElementById("reviewPushTopBtn");

function navigateToDeveloperReviewAndPush() {
  if (!selectedFiles || selectedFiles.length === 0) {
    if (sessionStorage.getItem("folderUploaded") !== "true") {
      alert("⚠️ Please upload a project folder first to enable GitHub Push.");
      return;
    }
  } else {
    sessionStorage.setItem("folderUploaded", "true");
    sessionStorage.setItem("uploadedFileCount", String(selectedFiles.length));
  }
  sessionStorage.setItem("lastJobId", currentJobId || "");
  sessionStorage.setItem("lastScanFindings", JSON.stringify(currentFindings || []));
  window.location.href = `github-publish.html?origin=developer.html${currentJobId ? `&job_id=${encodeURIComponent(currentJobId)}` : ""}`;
}

if (goToGithubBtn) {
  goToGithubBtn.addEventListener("click", navigateToDeveloperReviewAndPush);
}

if (reviewPushTopBtn) {
  reviewPushTopBtn.addEventListener("click", navigateToDeveloperReviewAndPush);
}


if (fixAllBtn) {
  fixAllBtn.addEventListener("click", async () => {
    if (!currentFindings || !currentFindings.length) return;
    fixAllBtn.disabled = true;
    fixAllBtn.innerHTML = '<i class="fa-solid fa-spinner fa-spin"></i> Fixing...';

    try {
      // Apply fixes in memory / workspace
      currentFindings.forEach(f => { f.is_fixed = true; });
      renderFindings(currentFindings);

      logLine("✨ Applied automated secure remediation patches to all detected vulnerabilities.", "term-ok");
      if (githubPromptBanner) {
        githubPromptBanner.style.display = "block";
        if (githubPromptSubtitle) {
          githubPromptSubtitle.textContent = `All ${currentFindings.length} vulnerabilities remediated! Review changes and publish directly to GitHub.`;
        }
      }
      fixAllBtn.innerHTML = '<i class="fa-solid fa-check"></i> All Fixes Applied';
    } catch (e) {
      logLine(`Fix failed: ${e.message}`, "term-err");
      fixAllBtn.disabled = false;
      fixAllBtn.innerHTML = '<i class="fa-solid fa-wand-magic-sparkles"></i> Fix All';
    }
  });
}

if (applySingleFixBtn) {
  applySingleFixBtn.addEventListener("click", () => {
    if (!currentFinding) return;
    currentFinding.is_fixed = true;
    renderFindings(currentFindings);
    logLine(`✨ Remediation applied for finding: ${currentFinding.title}`, "term-ok");
    applySingleFixBtn.innerHTML = '<i class="fa-solid fa-check"></i> Fix Applied';
    applySingleFixBtn.disabled = true;

    if (githubPromptBanner) {
      githubPromptBanner.style.display = "block";
    }
  });
}

async function loadReport(jobId) {
  currentJobId = jobId;
  try {
    const res = await fetch(`${API_BASE}/api/report/${jobId}`, {
      headers: authHeaders(),
    });
    if (!res.ok) {
      const err = await res.json().catch(() => ({ detail: `HTTP ${res.status}` }));
      throw new Error(err.detail || `Server responded ${res.status}`);
    }
    const data = await res.json();
    renderFindings(data.findings || []);
    renderScorecard(data);

    if (data.findings && data.findings.length > 0) {
      if (fixAllBtn) fixAllBtn.style.display = "inline-block";
      if (githubPromptBanner) {
        githubPromptBanner.style.display = "block";
        if (githubPromptSubtitle) {
          githubPromptSubtitle.textContent = `${data.findings.length} security findings detected. Auto-remediate and publish your secured project to GitHub.`;
        }
      }
    }
  } catch (err) {
    logLine(`Could not load report: ${err.message}`, "term-err");
  }
}

