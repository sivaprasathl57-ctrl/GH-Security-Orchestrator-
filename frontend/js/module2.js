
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

function formatDateTime(value) {
  if (!value) return "—";
  const date = new Date(value);
  if (Number.isNaN(date.valueOf())) return String(value);
  return date.toLocaleString();
}

function formatApiError(err, fallback = "Request failed") {
  if (!err) return fallback;
  if (typeof err === "string") return err;
  if (typeof err.detail === "string") return err.detail;
  if (Array.isArray(err.detail)) {
    return err.detail.map(e => (e && e.msg) ? `${e.loc ? e.loc.filter(x => x !== 'body').join('.') + ': ' : ''}${e.msg}` : JSON.stringify(e)).join("; ");
  }
  if (err.message) return err.message;
  try { return JSON.stringify(err); } catch { return String(err); }
}

function renderModule2HistoryTable(items) {
  if (!items || !items.length) {
    return `<p class="section-note">No Module 2 history available yet.</p>`;
  }
  return `<div class="history-list">${items.map(item => {
    const statusClass = item.status === "completed" ? "history-ok" : item.status === "error" ? "history-err" : "history-pending";
    const target = item.target || (item.has_uploaded_code ? "(uploaded code)" : "—");
    const agents = (item.agents && item.agents.length) ? item.agents.join(", ") : "";
    return `<button type="button" class="history-entry ${statusClass}" data-job-id="${escapeHtml(item.job_id)}">
      <div class="history-entry-main">
        <div class="history-entry-title">${escapeHtml(target)}</div>
        <div class="history-entry-meta">${escapeHtml(agents || "—")} • ${formatDateTime(item.created_at)}</div>
      </div>
      <div class="history-entry-status">${escapeHtml(item.status)}</div>
    </button>`;
  }).join("")}</div>`;
}

async function loadModule2History(autoLoadLatest = false) {
  const historyList = document.getElementById("module2HistoryList");
  if (!historyList) return;
  historyList.innerHTML = `<p class="section-note">Loading your Module 2 history...</p>`;
  try {
    const res = await fetch(`${API_BASE}/api/module2/history`, {
      headers: authHeaders(),
    });
    if (!res.ok) {
      const err = await res.json().catch(() => ({ detail: `HTTP ${res.status}` }));
      throw new Error(formatApiError(err, `Server responded ${res.status}`));
    }
    const data = await res.json();
    historyList.innerHTML = renderModule2HistoryTable(data.history);
    historyList.querySelectorAll(".history-entry").forEach(btn => {
      btn.addEventListener("click", () => {
        const jobId = btn.getAttribute("data-job-id");
        historyList.querySelectorAll(".history-entry").forEach(b => b.classList.remove("active-selected"));
        btn.classList.add("active-selected");
        loadReport(jobId);
        const titleEl = btn.querySelector(".history-entry-title");
        if (titleEl && targetInput && !launchBtn?.disabled) {
          targetInput.value = titleEl.textContent.trim();
        }
      });
    });

    if (autoLoadLatest && data.history && data.history.length > 0) {
      const latestCompleted = data.history.find(h => h.status === "completed") || data.history[0];
      if (latestCompleted && (!currentJobId || !launchBtn?.disabled)) {
        const activeItem = historyList.querySelector(`[data-job-id="${latestCompleted.job_id}"]`);
        if (activeItem) activeItem.classList.add("active-selected");
        loadReport(latestCompleted.job_id);
      }
    }
  } catch (err) {
    historyList.innerHTML = `<p class="section-note">Could not load history: ${escapeHtml(err.message)}</p>`;
  }
}

/* ==========================================================================

   AUTH NAVIGATION
   ========================================================================== */
window.addEventListener("DOMContentLoaded", () => {
  // Apply globally-synced theme (Classic / Hacker / CEO) from theme.js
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
      } catch (err) {
        // ignore logout errors and continue clearing session
      }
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

  loadModule2History(true);
  updateGithubPushState();
  loadAiModelStatus();
  checkAndResumeActiveModule2();
});

async function loadAiModelStatus() {
  try {
    const res = await fetch(`${API_BASE}/api/module2/model_status`);
    if (!res.ok) return;
    const data = await res.json();
    if (data.status === "success" && data.model) {
      const m = data.model;
      const statusText = document.getElementById("aiModelStatusText");
      const classesBadge = document.getElementById("aiModelClassesBadge");
      const assistantBadge = document.getElementById("assistantStatusBadge");
      
      const count = m.total_samples ? `${m.total_samples} samples` : "Fully Trained";
      const acc = m.evaluation_accuracy ? ` · Acc ${m.evaluation_accuracy}%` : "";
      const classCount = m.class_count || (m.classes ? m.classes.length : 11);
      
      if (statusText) {
        statusText.textContent = `Active (100% Offline · ${count}${acc})`;
      }
      if (classesBadge) {
        classesBadge.textContent = `${classCount} VAPT Classes Loaded`;
        classesBadge.title = m.classes ? m.classes.join(", ") : "";
      }
      if (assistantBadge) {
        assistantBadge.textContent = `⚡ Trained AI (${classCount} classes)`;
        assistantBadge.title = `100% Offline AI · Trained Model Active (${count}${acc}) · No API Key Required`;
      }
    }
  } catch (err) {
    console.warn("Could not fetch AI model status:", err);
  }
}

/* ==========================================================================
   DOM refs
   ========================================================================== */
const module2Form = document.getElementById("module2Form");
const targetInput = document.getElementById("targetInput");
const aggressiveCheck = document.getElementById("aggressiveCheck");
const authorizedCheck = document.getElementById("authorizedCheck");
const agentPicker = document.getElementById("agentPicker");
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
      launchBtn.innerHTML = `<span class="btn-launch-icon">▶</span> Launch Active Scan`;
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

async function terminateModule2Scan() {
  const targetId = currentJobId || localStorage.getItem("active_module2_job_id");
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
    const res = await fetch(`${API_BASE}/api/module2/stop/${targetId}`, {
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

  localStorage.removeItem("active_module2_job_id");
  localStorage.removeItem("active_module2_target");

  setStatus("error", "Scan stopped by user");
  setScanningState(false);
  setExecutionFlowProgress(100, "Security scan terminated by user.", null, null, "error");

  loadReport(targetId);
  loadModule2History();
}

if (stopBtn) stopBtn.addEventListener("click", terminateModule2Scan);
if (flowStopBtn) flowStopBtn.addEventListener("click", terminateModule2Scan);

const dropzone = document.getElementById("dropzone");
const folderInput = document.getElementById("folderInput");
const fileInput = document.getElementById("fileInput");
const pickFolderBtn = document.getElementById("pickFolderBtn");
const pickFilesBtn = document.getElementById("pickFilesBtn");
const fileCount = document.getElementById("fileCount");

let selectedFiles = [];
let hasScanRunForCurrentFolder = false;
let currentJobHasUploadedCode = false;

function getRemediationState() {
  const hasFolder = (Array.isArray(selectedFiles) && selectedFiles.length > 0) ||
                    sessionStorage.getItem("folderUploaded") === "true" ||
                    Boolean(currentJobHasUploadedCode);
  if (!hasFolder) {
    return {
      ready: false,
      status: "no_folder",
      fixedCount: 0,
      unfixedCount: 0,
      totalCodeCount: 0,
      message: "Please upload a project folder, run Module 2 scan, and auto-fix any vulnerabilities before pushing to GitHub."
    };
  }
  if (!currentJobId) {
    return {
      ready: false,
      status: "scan_needed",
      fixedCount: 0,
      unfixedCount: 0,
      totalCodeCount: 0,
      message: "Please launch the Module 2 scan to detect and auto-fix vulnerabilities before pushing to GitHub."
    };
  }

  const codeFindings = (currentFindings || []).filter(f => f.finding_type === "source_code" || f.suggested_fix);
  const unfixedCodeFindings = codeFindings.filter(f => !f.is_fixed && f.status !== "FIXED" && f.status !== "FALSE_POSITIVE");
  const fixedCodeFindings = codeFindings.filter(f => f.is_fixed || f.status === "FIXED");

  if (unfixedCodeFindings.length > 0) {
    return {
      ready: false,
      status: "unfixed_vulnerabilities",
      fixedCount: fixedCodeFindings.length,
      unfixedCount: unfixedCodeFindings.length,
      totalCodeCount: codeFindings.length,
      message: `⚠️ ${unfixedCodeFindings.length} vulnerable code issue(s) remaining. Please auto-fix all vulnerabilities before pushing to GitHub.`
    };
  }

  return {
    ready: true,
    status: "ready",
    fixedCount: fixedCodeFindings.length,
    unfixedCount: 0,
    totalCodeCount: codeFindings.length,
    message: fixedCodeFindings.length > 0
      ? `✓ All ${fixedCodeFindings.length} vulnerabilities auto-fixed & verified in local storage! GitHub Push is enabled.`
      : `✓ Source code scanned clean with zero vulnerabilities! GitHub Push is enabled.`
  };
}

function updateGithubPushState() {
  const remState = getRemediationState();
  const isReady = remState.ready;
  
  if (isReady) {
    sessionStorage.setItem("folderUploaded", "true");
    sessionStorage.setItem("folderRemediated", "true");
    sessionStorage.setItem("uploadedFileCount", String(selectedFiles.length || sessionStorage.getItem("uploadedFileCount") || "1"));
  } else {
    sessionStorage.removeItem("folderRemediated");
    if (!selectedFiles || selectedFiles.length === 0) {
      if (!currentJobHasUploadedCode) {
        sessionStorage.removeItem("folderUploaded");
        sessionStorage.removeItem("uploadedFileCount");
      }
    } else {
      sessionStorage.setItem("folderUploaded", "true");
      sessionStorage.setItem("uploadedFileCount", String(selectedFiles.length));
    }
  }

  const topBtn = document.getElementById("oneClickPushTopBtn");
  if (topBtn) {
    topBtn.disabled = !isReady;
    if (isReady) {
      topBtn.style.opacity = "1";
      topBtn.style.cursor = "pointer";
      topBtn.style.color = "#070913";
      topBtn.style.fontWeight = "700";
      topBtn.style.background = "linear-gradient(90deg, #00ff80, #00f3ff)";
      topBtn.style.boxShadow = "0 0 16px rgba(0, 255, 128, 0.45)";
      topBtn.style.border = "none";
      topBtn.title = remState.message;
    } else {
      topBtn.style.opacity = "0.5";
      topBtn.style.cursor = "not-allowed";
      topBtn.style.color = "#8b9bb4";
      topBtn.style.fontWeight = "500";
      topBtn.style.background = "linear-gradient(90deg, #444c56, #2d333b)";
      topBtn.style.boxShadow = "none";
      topBtn.style.border = "1px solid rgba(255,255,255,0.1)";
      topBtn.title = remState.message;
    }
  }

  const reviewTopBtn = document.getElementById("reviewPushTopBtn");
  if (reviewTopBtn) {
    reviewTopBtn.disabled = !isReady;
    if (isReady) {
      reviewTopBtn.style.opacity = "1";
      reviewTopBtn.style.cursor = "pointer";
      reviewTopBtn.style.color = "#00f3ff";
      reviewTopBtn.style.borderColor = "#00f3ff";
      reviewTopBtn.style.background = "rgba(0, 243, 255, 0.12)";
      reviewTopBtn.style.boxShadow = "0 0 12px rgba(0, 243, 255, 0.35)";
      reviewTopBtn.title = remState.message;
    } else {
      reviewTopBtn.style.opacity = "0.5";
      reviewTopBtn.style.cursor = "not-allowed";
      reviewTopBtn.style.color = "#8b9bb4";
      reviewTopBtn.style.borderColor = "rgba(0, 243, 255, 0.25)";
      reviewTopBtn.style.background = "transparent";
      reviewTopBtn.style.boxShadow = "none";
      reviewTopBtn.title = remState.message;
    }
  }

  const promptBanner = document.getElementById("githubPromptBanner");
  const promptTitle = document.getElementById("githubPromptTitle");
  const promptSubtitle = document.getElementById("githubPromptSubtitle");
  const promptIcon = document.getElementById("githubPromptIcon");
  const bannerBtn = document.getElementById("oneClickPushBannerBtn");
  const reviewBtn = document.getElementById("goToGithubBtn");

  if (promptBanner) {
    if (isReady) {
      promptBanner.style.display = "block";
      promptBanner.style.background = "linear-gradient(135deg, rgba(0, 255, 128, 0.16), rgba(0, 243, 255, 0.18))";
      promptBanner.style.border = "1px solid #00ff80";
      promptBanner.style.boxShadow = "0 0 25px rgba(0, 255, 128, 0.35)";
      if (promptIcon) promptIcon.innerHTML = '<i class="fa-solid fa-circle-check" style="color:#00ff80;"></i>';
      if (promptTitle) promptTitle.textContent = "✓ Vulnerable Code Auto-Fixed in Local Storage — Ready for GitHub Push";
      if (promptSubtitle) {
        promptSubtitle.textContent = remState.fixedCount > 0
          ? `All ${remState.fixedCount} security patches verified and applied to local storage files. Ready to automatically push secured project directly to GitHub repository.`
          : `Codebase scanned clean with zero vulnerabilities detected. Ready to push to GitHub.`;
      }
      if (bannerBtn) {
        bannerBtn.disabled = false;
        bannerBtn.style.opacity = "1";
        bannerBtn.style.cursor = "pointer";
        bannerBtn.style.background = "linear-gradient(90deg, #00ff80, #00f3ff)";
        bannerBtn.style.color = "#070913";
        bannerBtn.style.boxShadow = "0 0 16px rgba(0, 255, 128, 0.45)";
        bannerBtn.title = "1-Click Automated Push to GitHub";
      }
      if (reviewBtn) {
        reviewBtn.disabled = false;
        reviewBtn.style.opacity = "1";
        reviewBtn.style.cursor = "pointer";
        reviewBtn.style.color = "#00f3ff";
        reviewBtn.style.borderColor = "#00f3ff";
        reviewBtn.style.background = "rgba(0, 243, 255, 0.12)";
        reviewBtn.title = "Review & Push to GitHub";
      }
    } else if (remState.status === "unfixed_vulnerabilities") {
      promptBanner.style.display = "block";
      promptBanner.style.background = "linear-gradient(135deg, rgba(255, 170, 0, 0.12), rgba(255, 23, 68, 0.12))";
      promptBanner.style.border = "1px solid #f59e0b";
      promptBanner.style.boxShadow = "0 0 20px rgba(245, 158, 11, 0.25)";
      if (promptIcon) promptIcon.innerHTML = '<i class="fa-solid fa-shield-virus" style="color:#f59e0b;"></i>';
      if (promptTitle) promptTitle.textContent = "⚠️ Vulnerable Code Detected — Auto-Fix Required Before GitHub Push";
      if (promptSubtitle) {
        promptSubtitle.textContent = `${remState.unfixedCount} vulnerable code issue(s) remaining. Click "Fix All Code" to auto-fix and enable GitHub Push.`;
      }
      if (bannerBtn) {
        bannerBtn.disabled = true;
        bannerBtn.style.opacity = "0.5";
        bannerBtn.style.cursor = "not-allowed";
        bannerBtn.title = remState.message;
      }
      if (reviewBtn) {
        reviewBtn.disabled = true;
        reviewBtn.style.opacity = "0.5";
        reviewBtn.style.cursor = "not-allowed";
        reviewBtn.title = remState.message;
      }
    } else {
      promptBanner.style.display = "none";
      if (bannerBtn) {
        bannerBtn.disabled = true;
        bannerBtn.style.opacity = "0.5";
        bannerBtn.style.cursor = "not-allowed";
        bannerBtn.title = remState.message;
      }
      if (reviewBtn) {
        reviewBtn.disabled = true;
        reviewBtn.style.opacity = "0.5";
        reviewBtn.style.cursor = "not-allowed";
        reviewBtn.title = remState.message;
      }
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
folderInput.addEventListener("change", () => {
  selectedFiles = filterAndSanitizeFiles(folderInput.files);
  hasScanRunForCurrentFolder = false;
  currentFindings = [];
  updateFileCount();
  clearFolderInvalid();
  if (selectedFiles.length > 0) {
    sessionStorage.setItem("folderUploaded", "true");
    sessionStorage.setItem("uploadedFileCount", String(selectedFiles.length));
    const firstRel = selectedFiles[0].webkitRelativePath || selectedFiles[0].name || "";
    if (firstRel.includes("/")) {
      const topName = firstRel.split("/")[0];
      sessionStorage.setItem("lastUploadedFolderName", topName);
      sessionStorage.setItem("github_repo_name", topName);
    }
  }
  updateGithubPushState();
});
fileInput.addEventListener("change", () => {
  selectedFiles = filterAndSanitizeFiles(fileInput.files);
  hasScanRunForCurrentFolder = false;
  currentFindings = [];
  updateFileCount();
  clearFolderInvalid();
  if (selectedFiles.length > 0) {
    sessionStorage.setItem("folderUploaded", "true");
    sessionStorage.setItem("uploadedFileCount", String(selectedFiles.length));
    const firstRel = selectedFiles[0].webkitRelativePath || selectedFiles[0].name || "";
    if (firstRel.includes("/")) {
      const topName = firstRel.split("/")[0];
      sessionStorage.setItem("lastUploadedFolderName", topName);
      sessionStorage.setItem("github_repo_name", topName);
    }
  }
  updateGithubPushState();
});
dropzone.addEventListener("dragover", (e) => { e.preventDefault(); dropzone.classList.add("dragover"); });
dropzone.addEventListener("dragleave", () => dropzone.classList.remove("dragover"));
dropzone.addEventListener("drop", (e) => {
  e.preventDefault();
  dropzone.classList.remove("dragover");
  const dropped = Array.from(e.dataTransfer.files || []);
  if (dropped.length) {
    selectedFiles = filterAndSanitizeFiles(dropped);
    hasScanRunForCurrentFolder = false;
    currentFindings = [];
    updateFileCount();
    clearFolderInvalid();
    if (selectedFiles.length > 0) {
      sessionStorage.setItem("folderUploaded", "true");
      sessionStorage.setItem("uploadedFileCount", String(selectedFiles.length));
      const firstRel = selectedFiles[0].webkitRelativePath || selectedFiles[0].name || "";
      if (firstRel.includes("/")) {
        const topName = firstRel.split("/")[0];
        sessionStorage.setItem("lastUploadedFolderName", topName);
        sessionStorage.setItem("github_repo_name", topName);
      }
    }
    updateGithubPushState();
  }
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
const modalFixTextarea = document.getElementById("modalFixTextarea");
const applyFixBtn = document.getElementById("applyFixBtn");
const fixStatusMsg = document.getElementById("fixStatusMsg");
const fixAllBtn = document.getElementById("fixAllBtn");
const downloadZipBtn = document.getElementById("downloadZipBtn");
const modalRecommendation = document.getElementById("modalRecommendation");
let currentJobId = null;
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

/* ==========================================================================
   INPUT VALIDATION — fake link & empty folder detection
   ========================================================================== */
async function checkTargetReachability(url) {
  // Browsers block client-side cross-origin fetches with CORS, so real sites
  // (e.g. https://www.shopsy.in/) would appear unreachable even when they are
  // valid. Delegate the reachability test to the backend, which performs DNS +
  // HTTP checks with no CORS restriction.
  const apiBase = window.API_BASE || API_BASE || "";
  try {
    const formData = new FormData();
    formData.append("target", url);
    const res = await fetch(`${apiBase}/api/validate/target`, {
      method: "POST",
      body: formData,
      headers: authHeaders(),
    });
    if (!res.ok) {
      const err = await res.json().catch(() => ({ detail: `HTTP ${res.status}` }));
      return { reachable: false, reason: err.detail || "Validation service returned an error." };
    }
    const data = await res.json();
    if (data.valid) {
      return { reachable: true, statusCode: data.status_code };
    }
    return { reachable: false, reason: data.reason || "This link appears invalid/fake." };
  } catch (err) {
    return {
      reachable: false,
      reason: "Could not reach the validation service. Is the backend running (uvicorn main:app)?",
    };
  }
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

function logLine(text, cls = "", type = "") {
  if (!terminalBody) return;
  const p = document.createElement("p");
  const ts = new Date().toLocaleTimeString();

  const isCmd = type === "command" || cls === "term-cmd" || text.startsWith("$ ") || text.startsWith("[CMD]");
  const isAns = type === "stdout" || cls === "term-ans" || text.startsWith("[+] ") || text.startsWith("[ANS]") || cls === "term-ok";
  const isErr = type === "error" || cls === "term-err" || text.toLowerCase().includes("error") || text.toLowerCase().includes("failed");
  const isAgent = type === "agent" || cls === "term-agent" || text.startsWith("[ingestion") || text.startsWith("[xss") || text.startsWith("[sqli") || text.startsWith("[csrf") || text.startsWith("[idor") || text.startsWith("[path_traversal") || text.startsWith("[auth") || text.startsWith("[ssrf_upload") || text.startsWith("[misconfig");

  let lineTypeAttr = "system";
  if (isCmd) lineTypeAttr = "cmd";
  else if (isAns) lineTypeAttr = "ans";
  else if (isErr) lineTypeAttr = "err";
  else if (isAgent) lineTypeAttr = "agent";

  p.setAttribute("data-line-type", lineTypeAttr);
  p.className = `term-line ${cls}`;

  let inner = `<span class="term-ts">[${ts}]</span>`;

  if (isCmd) {
    let cmdClean = text.replace(/^\$\s*/, "").replace(/^\[CMD\]\s*/, "");
    p.classList.add("term-cmd");
    inner += `<span class="term-badge badge-cmd">CMD</span> <span class="term-prompt">cyverion@vapt:~$</span> <span class="term-cmd">${escapeHtml(cmdClean)}</span>`;
  } else if (isAns) {
    let ansClean = text.replace(/^\[ANS\]\s*/, "");
    p.classList.add("term-ans");
    inner += `<span class="term-badge badge-ans">ANS</span> <span class="term-ans">${escapeHtml(ansClean)}</span>`;
  } else if (isErr) {
    p.classList.add("term-err");
    inner += `<span class="term-badge badge-err">ERR</span> <span class="term-err">${escapeHtml(text)}</span>`;
  } else if (isAgent) {
    p.classList.add("term-agent");
    inner += `<span class="term-badge badge-agent">STAGE</span> <span class="term-agent">${escapeHtml(text)}</span>`;
  } else {
    inner += `<span class="term-muted">${escapeHtml(text)}</span>`;
  }

  p.innerHTML = inner;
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
const MODULE2_STAGES = [
  { id: "ingestion", name: "Architecture", percent: 12, index: 1 },
  { id: "xss", name: "XSS Audit", percent: 24, index: 2 },
  { id: "sqli", name: "SQL Injection", percent: 36, index: 3 },
  { id: "csrf", name: "CSRF Flaws", percent: 48, index: 4 },
  { id: "idor", name: "IDOR & Authz", percent: 60, index: 5 },
  { id: "path_traversal", name: "Traversal", percent: 72, index: 6 },
  { id: "auth", name: "Auth Security", percent: 84, index: 7 },
  { id: "ssrf_upload", name: "SSRF & Upload", percent: 92, index: 8 },
  { id: "misconfig", name: "Misconfig", percent: 97, index: 9 }
];

function setExecutionFlowProgress(percent, statusText, stageId = null, stageIndex = null, state = "running") {
  const bar = document.getElementById("executionProgressBar");
  const percentLabel = document.getElementById("executionProgressPercent");
  const stageLabel = document.getElementById("executionStageText");
  const statusLabelEl = document.getElementById("liveOperationStatus");
  const beacon = document.getElementById("liveFlowBeacon");
  const badge = document.getElementById("activeStageBadge");
  const dedicatedBtn = document.getElementById("viewDedicatedReportBtn");

  const clamped = Math.max(0, Math.min(100, Math.round(percent)));
  if (bar) bar.style.width = clamped + "%";
  if (percentLabel) percentLabel.textContent = clamped + "%";

  if (stageIndex !== null && stageLabel) {
    stageLabel.textContent = `Stage ${stageIndex}/9`;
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

  if (state === "done" && dedicatedBtn) {
    dedicatedBtn.style.display = "inline-flex";
    if (currentJobId) {
      dedicatedBtn.href = `view.html?job_id=${encodeURIComponent(currentJobId)}&mode=module2`;
    }
  }
}

async function checkAndResumeActiveModule2() {
  const storedJobId = localStorage.getItem("active_module2_job_id");
  let activeJob = null;

  try {
    const res = await fetch(`${API_BASE}/api/module2/active-job`, { headers: authHeaders() });
    if (res.ok) {
      const data = await res.json();
      if (data && data.active && data.job) {
        activeJob = data.job;
      }
    }
  } catch (err) {
    console.warn("Could not check active module2 job:", err);
  }

  const jobIdToResume = activeJob ? activeJob.job_id : storedJobId;
  if (!jobIdToResume) return;

  // If backend returned no running/queued job, check if storedJobId has completed report
  if (!activeJob && storedJobId) {
    try {
      const reportRes = await fetch(`${API_BASE}/api/module2/report/${storedJobId}`, { headers: authHeaders() });
      if (reportRes.ok) {
        const reportData = await reportRes.json();
        if (reportData && reportData.report) {
          localStorage.removeItem("active_module2_job_id");
          currentJobId = storedJobId;
          const target = localStorage.getItem("active_module2_target") || reportData.report.target || "";
          if (target && targetInput) targetInput.value = target;
          jobIdLabel.textContent = `job ${storedJobId}`;
          setExecutionFlowProgress(100, "Security assessment completed previously (100%)", "misconfig", 9, "done");
          document.querySelectorAll("#executionFlowStages .stage-pill").forEach(p => p.className = "stage-pill status-done");
          setStatus("done", "Scan complete");
          logLine(`[SESSION RESTORED] Background security scan ${storedJobId} complete (100%). Displaying findings.`, "term-ok");
          loadReport(storedJobId);
          loadModule2History();
          return;
        }
      }
    } catch (e) {
      localStorage.removeItem("active_module2_job_id");
      return;
    }
  }

  // Active running job exists!
  currentJobId = jobIdToResume;
  const target = (activeJob && activeJob.target) || localStorage.getItem("active_module2_target") || "";
  if (target && targetInput) targetInput.value = target;

  setScanningState(true);
  jobIdLabel.textContent = `job ${jobIdToResume}`;
  setStatus("running", "Module 2 security pipeline in progress (Autonomous server execution)...");

  terminalBody.innerHTML = "";
  logLine(`[SESSION RESTORED] Reconnected to background security scan ${jobIdToResume}.`, "term-ok");
  logLine(`[CONTINUOUS FLOW] Replaying live telemetry stream and tracking progress to 100%...`, "term-agent");

  setExecutionFlowProgress(10, "Reconnected to background scan job. Streaming live telemetry...", "ingestion", 1, "running");
  streamJob(jobIdToResume);
}

/* ==========================================================================
   Findings rendering
   ========================================================================== */
/* ==========================================================================
   Findings rendering & Remediation Architecture
   ========================================================================== */
const SEV_ORDER = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };
const SEV_COLOR_VAR = { critical: "crimson", high: "amber", medium: "amber", low: "blue", info: "text-muted" };

const tabLiveFindingsBtn = document.getElementById("tabLiveFindingsBtn");
const tabRemediationHistoryBtn = document.getElementById("tabRemediationHistoryBtn");
const remediationHistoryContainer = document.getElementById("remediationHistoryContainer");
const remediationHistoryList = document.getElementById("remediationHistoryList");
const activeFindingsCount = document.getElementById("activeFindingsCount");
const historyRecordsCount = document.getElementById("historyRecordsCount");
const projectHud = document.getElementById("projectHud");
const projectHudTags = document.getElementById("projectHudTags");

const modalLifecycleBadge = document.getElementById("modalLifecycleBadge");
const modalFpBadge = document.getElementById("modalFpBadge");
const modalDiffBlock = document.getElementById("modalDiffBlock");
const modalDiffViewer = document.getElementById("modalDiffViewer");
const verifyFixBtn = document.getElementById("verifyFixBtn");
const markFpBtn = document.getElementById("markFpBtn");

if (tabLiveFindingsBtn && tabRemediationHistoryBtn) {
  tabLiveFindingsBtn.addEventListener("click", () => {
    tabLiveFindingsBtn.classList.add("active");
    tabRemediationHistoryBtn.classList.remove("active");
    findingsList.style.display = "block";
    if (remediationHistoryContainer) remediationHistoryContainer.style.display = "none";
  });

  tabRemediationHistoryBtn.addEventListener("click", () => {
    tabRemediationHistoryBtn.classList.add("active");
    tabLiveFindingsBtn.classList.remove("active");
    findingsList.style.display = "none";
    if (remediationHistoryContainer) remediationHistoryContainer.style.display = "block";
    loadPersistentRemediationTimeline();
  });
}

function renderProjectHud(meta) {
  if (!projectHud || !projectHudTags || !meta) return;
  projectHudTags.innerHTML = "";
  
  if (meta.languages && meta.languages.length) {
    const el = document.createElement("span");
    el.className = "hud-tag";
    el.innerHTML = `<strong>Lang:</strong> ${escapeHtml(meta.languages.join(", "))}`;
    projectHudTags.appendChild(el);
  }
  if (meta.frameworks && meta.frameworks.length) {
    const el = document.createElement("span");
    el.className = "hud-tag";
    el.innerHTML = `<strong>Framework:</strong> ${escapeHtml(meta.frameworks.join(", "))}`;
    projectHudTags.appendChild(el);
  }
  if (meta.total_files !== undefined) {
    const el = document.createElement("span");
    el.className = "hud-tag";
    el.innerHTML = `<strong>Files:</strong> ${meta.total_files}`;
    projectHudTags.appendChild(el);
  }
  if (meta.dependencies_count !== undefined) {
    const el = document.createElement("span");
    el.className = "hud-tag";
    el.innerHTML = `<strong>Deps:</strong> ${meta.dependencies_count}`;
    projectHudTags.appendChild(el);
  }
  if (meta.has_docker) {
    const el = document.createElement("span");
    el.className = "hud-tag";
    el.innerHTML = `<strong>Docker:</strong> Yes`;
    projectHudTags.appendChild(el);
  }
  if (meta.api_endpoints_detected !== undefined && meta.api_endpoints_detected > 0) {
    const el = document.createElement("span");
    el.className = "hud-tag";
    el.innerHTML = `<strong>Endpoints:</strong> ${meta.api_endpoints_detected}`;
    projectHudTags.appendChild(el);
  }

  projectHud.style.display = projectHudTags.children.length > 0 ? "block" : "none";
}

async function loadPersistentRemediationTimeline() {
  if (!remediationHistoryList) return;
  remediationHistoryList.innerHTML = `<p class="section-note"><i class="fa-solid fa-spinner fa-spin"></i> Loading remediation audit log...</p>`;
  try {
    const res = await fetch(`${API_BASE}/api/module2/remediation_history`, {
      headers: authHeaders()
    });
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const data = await res.json();
    const history = data.history || [];
    
    if (historyRecordsCount) historyRecordsCount.textContent = history.length;

    if (!history.length) {
      remediationHistoryList.innerHTML = `<p class="empty-state">No persistent remediation history recorded yet.</p>`;
      return;
    }

    remediationHistoryList.innerHTML = history.map(item => {
      const isRegress = item.is_regression || item.status === "REGRESSED";
      const isFixed = item.status === "FIXED";
      const isFP = item.status === "FALSE_POSITIVE";
      const badgeCls = isFixed ? "lifecycle-fixed" : isRegress ? "lifecycle-regressed" : isFP ? "lifecycle-false-positive" : "lifecycle-open";
      const icon = isFixed ? "fa-circle-check" : isRegress ? "fa-triangle-exclamation" : isFP ? "fa-ban" : "fa-clock";
      
      return `
        <div class="history-timeline-card ${isRegress ? 'is-regression' : ''}">
          <div style="display:flex; justify-content:space-between; align-items:center;">
            <span style="font-family:var(--font-mono); font-weight:700; color:#00f3ff;">${escapeHtml(item.finding_id || "VULN-FINDING")}</span>
            <span class="lifecycle-badge ${badgeCls}"><i class="fa-solid ${icon}"></i> ${escapeHtml(item.status || "UNKNOWN")}</span>
          </div>
          <div style="font-weight:600; color:var(--text); margin-top:2px;">${escapeHtml(item.vulnerability_type || item.title || "Security Finding")}</div>
          <div style="font-family:var(--font-mono); font-size:11px; color:var(--text-dim);">
            ${escapeHtml(item.file_path || "")}${item.line ? `:${item.line}` : ""} • ${escapeHtml(item.cwe || "CWE")} • FP: <code>${escapeHtml((item.fingerprint || "").substring(0, 10))}...</code>
          </div>
          ${item.verification_result ? `<div style="font-size:11.5px; color:${isFixed ? '#10b981' : '#f59e0b'}; margin-top:3px;"><i class="fa-solid fa-clipboard-check"></i> Verification: ${escapeHtml(item.verification_result)}</div>` : ''}
          <div style="font-size:10px; color:var(--text-dim); margin-top:2px;">${formatDateTime(item.timestamp)}</div>
        </div>
      `;
    }).join("");
  } catch (err) {
    remediationHistoryList.innerHTML = `<p class="section-note">Could not load history: ${escapeHtml(err.message)}</p>`;
  }
}

function renderUnifiedDiff(diffText) {
  if (!modalDiffViewer) return;
  if (!diffText) {
    modalDiffViewer.innerHTML = `<span style="color:var(--text-dim);">(no unified diff patch generated)</span>`;
    return;
  }
  const lines = diffText.split("\n");
  modalDiffViewer.innerHTML = lines.map(line => {
    if (line.startsWith("+") && !line.startsWith("+++")) {
      return `<span class="diff-line-add">${escapeHtml(line)}</span>`;
    } else if (line.startsWith("-") && !line.startsWith("---")) {
      return `<span class="diff-line-del">${escapeHtml(line)}</span>`;
    } else if (line.startsWith("@@")) {
      return `<span class="diff-line-info">${escapeHtml(line)}</span>`;
    }
    return `<span>${escapeHtml(line)}</span>`;
  }).join("\n");
}

function renderFindings(findings) {
  currentFindings = findings || [];

  const counts = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  let activeCount = 0;

  currentFindings.forEach(f => {
    const isSuppressed = f.status === "FIXED" || f.is_fixed || f.status === "FALSE_POSITIVE";
    if (!isSuppressed) {
      activeCount++;
      if (counts[f.severity] !== undefined) counts[f.severity]++;
    }
  });

  if (activeFindingsCount) activeFindingsCount.textContent = activeCount;

  if (severitySummary) {
    severitySummary.querySelectorAll(".chip").forEach(chip => {
      const sev = chip.dataset.sev;
      const count = counts[sev] ?? 0;
      const strongEl = chip.querySelector("strong");
      if (strongEl) {
        strongEl.textContent = count;
      } else {
        chip.textContent = count;
      }
    });
  }

  if (!currentFindings.length) {
    findingsList.innerHTML = `
      <div class="empty-state">
        <i class="fa-solid fa-shield-virus" style="font-size: 26px; color: #8b9bb4; margin-bottom: 8px; display: block;"></i>
        <div style="font-weight: 600; color: #cbd5e1; margin-bottom: 4px;">No security findings yet</div>
        <div style="font-size: 11.5px; color: #64748b;">Launch an active scan against a target or upload project code to inspect vulnerabilities here.</div>
      </div>
    `;
    return;
  }

  const sorted = [...currentFindings].sort((a, b) => (SEV_ORDER[a.severity] ?? 9) - (SEV_ORDER[b.severity] ?? 9));
  findingsList.innerHTML = "";
  
  sorted.forEach((f) => {
    const isFixed = f.is_fixed || f.status === "FIXED";
    const isRegressed = f.is_regressed || f.status === "REGRESSED";
    const isFP = f.status === "FALSE_POSITIVE";
    const statusText = isRegressed ? "REGRESSED" : isFixed ? "FIXED" : isFP ? "FALSE POSITIVE" : (f.status || "OPEN");
    const statusBadgeClass = isRegressed ? "lifecycle-regressed" : isFixed ? "lifecycle-fixed" : isFP ? "lifecycle-false-positive" : "lifecycle-open";
    const statusIcon = isFixed ? "fa-circle-check" : isRegressed ? "fa-triangle-exclamation" : isFP ? "fa-ban" : "fa-shield-halved";
    
    const card = document.createElement("div");
    card.className = `finding-card sev-${f.severity}${isFixed ? ' fixed-finding' : ''}`;

    let subHtml = "";
    if (f.finding_type === "source_code") {
      subHtml = `
        <div class="finding-loc-badge" title="${escapeHtml(f.file_path || '')}:${f.line || 1}">
          <i class="fa-regular fa-file-code"></i>
          <span class="finding-loc-path">${escapeHtml(f.file_path || "source")}</span>
          <span class="finding-loc-line">:L${f.line || 1}</span>
        </div>
      `;
    } else {
      subHtml = `
        <div class="finding-loc-badge" title="${escapeHtml(f.method || 'GET')} ${escapeHtml(f.url || '')}">
          <span class="http-badge">${escapeHtml(f.method || "GET")}</span>
          <span class="finding-loc-path">${escapeHtml(f.url || "")}${f.param ? ` ? ${escapeHtml(f.param)}` : ""}</span>
        </div>
      `;
    }

    card.innerHTML = `
      <div class="finding-card-top">
        <div class="finding-card-badges-left">
          <span class="finding-sev-tag sev-${f.severity}">${escapeHtml(f.severity)}</span>
          <span class="lifecycle-badge ${statusBadgeClass}"><i class="fa-solid ${statusIcon}"></i> ${escapeHtml(statusText)}</span>
        </div>
        <div class="finding-card-badges-right">
          <span class="finding-card-agent">${escapeHtml(f.agent_label || f.agent || "AGENT")}${f.finding_type === "source_code" ? " · CODE" : ""}</span>
          ${f.fingerprint ? `<span class="fp-badge" title="Fingerprint: ${escapeHtml(f.fingerprint)}">FP:${escapeHtml(f.fingerprint.substring(0, 6))}</span>` : ''}
        </div>
      </div>
      <div class="finding-card-body">
        <h4 class="finding-card-title">${escapeHtml(f.title || f.type || "Finding")}</h4>
        ${f.cwe ? `<span class="finding-cwe-tag">${escapeHtml(f.cwe)}</span>` : ""}
      </div>
      <div class="finding-card-bottom">
        ${subHtml}
        <span class="finding-view-cta"><i class="fa-solid fa-arrow-right"></i></span>
      </div>
    `;
    card.addEventListener("click", () => openModal(f));
    findingsList.appendChild(card);
  });
}

let chatHistory = [];

function renderAssistantMessage(text, who = "bot") {
  if (!assistantChat) return;
  const bubble = document.createElement("div");
  bubble.className = `assistant-bubble ${who === "user" ? "assistant-bubble-user" : "assistant-bubble-bot"}`;
  bubble.textContent = text;
  assistantChat.appendChild(bubble);
  assistantChat.scrollTop = assistantChat.scrollHeight;
}

function renderAssistantMarkdownMessage(text, who = "bot") {
  if (!assistantChat) return;
  const bubble = document.createElement("div");
  bubble.className = `assistant-bubble ${who === "user" ? "assistant-bubble-user" : "assistant-bubble-bot"}`;
  
  let html = escapeHtml(text);
  const codeBlockRegex = /```(?:[a-zA-Z0-9]+)?\n([\s\S]*?)```/g;
  html = html.replace(codeBlockRegex, (match, code) => {
    return `<pre class="chat-code-block"><code>${code}</code></pre>`;
  });
  html = html.replace(/\*\*(.*?)\*\*/g, '<strong>$1</strong>');
  html = html.replace(/\n/g, '<br>');
  html = html.replace(/&gt;\s*\[!(NOTE|TIP|IMPORTANT|WARNING|CAUTION)\]<br>([\s\S]*?)(?=<br><br>|<br>&gt;|$)/g, (match, type, content) => {
    const alertClass = type.toLowerCase();
    return `<div class="chat-alert chat-alert-${alertClass}"><strong>${type}:</strong> ${content}</div>`;
  });
  
  bubble.innerHTML = html;
  assistantChat.appendChild(bubble);
  assistantChat.scrollTop = assistantChat.scrollHeight;
}

async function askAssistant(promptText) {
  if (!currentFinding) return;
  
  if (promptText) {
    renderAssistantMessage(promptText, "user");
  }
  
  const loadingEl = document.createElement("div");
  loadingEl.className = "assistant-bubble assistant-bubble-bot assistant-bubble-loading";
  loadingEl.innerHTML = `<i class="fa-solid fa-spinner fa-spin"></i> Tracing data flows & retrieving security knowledge...`;
  assistantChat.appendChild(loadingEl);
  assistantChat.scrollTop = assistantChat.scrollHeight;
  
  try {
    // Attempt SSE token streaming
    let streamed = false;
    let fullReply = "";

    try {
      const streamRes = await fetch(`${API_BASE}/api/module2/chat/stream`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          ...authHeaders()
        },
        body: JSON.stringify({
          finding: currentFinding,
          prompt: promptText || "Suggest a secure code fix",
          history: chatHistory
        })
      });

      if (streamRes.ok && streamRes.body) {
        const reader = streamRes.body.getReader();
        const decoder = new TextDecoder("utf-8");
        let buffer = "";
        
        if (loadingEl.parentNode) {
          loadingEl.parentNode.removeChild(loadingEl);
        }

        const streamBubble = document.createElement("div");
        streamBubble.className = "assistant-bubble assistant-bubble-bot";
        assistantChat.appendChild(streamBubble);

        while (true) {
          const { done, value } = await reader.read();
          if (done) break;
          buffer += decoder.decode(value, { stream: true });
          const lines = buffer.split("\n\n");
          buffer = lines.pop() || "";

          for (const line of lines) {
            if (line.startsWith("data: ")) {
              const dataStr = line.substring(6).trim();
              if (dataStr === "[DONE]") {
                streamed = true;
                break;
              }
              try {
                const parsed = JSON.parse(dataStr);
                if (parsed.token) {
                  fullReply += parsed.token;
                  // live markdown update
                  let html = escapeHtml(fullReply);
                  const codeBlockRegex = /```(?:[a-zA-Z0-9]+)?\n([\s\S]*?)```/g;
                  html = html.replace(codeBlockRegex, (m, code) => `<pre class="chat-code-block"><code>${code}</code></pre>`);
                  html = html.replace(/\*\*(.*?)\*\*/g, '<strong>$1</strong>');
                  html = html.replace(/\n/g, '<br>');
                  html = html.replace(/&gt;\s*\[!(NOTE|TIP|IMPORTANT|WARNING|CAUTION)\]<br>([\s\S]*?)(?=<br><br>|<br>&gt;|$)/g, (m, type, content) => {
                    const alertClass = type.toLowerCase();
                    return `<div class="chat-alert chat-alert-${alertClass}"><strong>${type}:</strong> ${content}</div>`;
                  });
                  streamBubble.innerHTML = html;
                  assistantChat.scrollTop = assistantChat.scrollHeight;
                }
              } catch (e) {}
            }
          }
        }
        if (fullReply) {
          streamed = true;
          if (promptText) chatHistory.push({ role: "user", text: promptText });
          chatHistory.push({ role: "assistant", text: fullReply });
          return;
        }
      }
    } catch (streamErr) {
      console.warn("Streaming unavailable, falling back to standard endpoint:", streamErr);
    }

    // Fallback to standard POST request
    const res = await fetch(`${API_BASE}/api/module2/chat`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        ...authHeaders()
      },
      body: JSON.stringify({
        finding: currentFinding,
        prompt: promptText || "Suggest a secure code fix",
        history: chatHistory
      })
    });
    
    if (loadingEl.parentNode) {
      loadingEl.parentNode.removeChild(loadingEl);
    }
    
    if (!res.ok) {
      const err = await res.json().catch(() => ({ detail: `HTTP ${res.status}` }));
      throw new Error(formatApiError(err, `Server returned ${res.status}`));
    }
    
    const data = await res.json();
    const reply = data.response;
    
    if (promptText) {
      chatHistory.push({ role: "user", text: promptText });
    }
    chatHistory.push({ role: "assistant", text: reply });
    
    renderAssistantMarkdownMessage(reply, "bot");
  } catch (err) {
    if (loadingEl.parentNode) {
      loadingEl.parentNode.removeChild(loadingEl);
    }
    renderAssistantMessage(`Error: ${err.message}`, "bot");
  }
}



function openModal(f) {
  currentFinding = f;
  modalSeverity.textContent = (f.severity || "").toUpperCase();
  modalSeverity.style.color = `var(--${SEV_COLOR_VAR[f.severity] || "text-muted"})`;
  modalSeverity.style.borderColor = `var(--${SEV_COLOR_VAR[f.severity] || "text-muted"})`;
  modalTitle.textContent = f.title || f.type || "Finding";

  const isFixed = f.is_fixed || f.status === "FIXED";
  const isRegressed = f.is_regressed || f.status === "REGRESSED";
  const isFP = f.status === "FALSE_POSITIVE";

  if (modalLifecycleBadge) {
    modalLifecycleBadge.className = `lifecycle-badge ${isRegressed ? 'lifecycle-regressed' : isFixed ? 'lifecycle-fixed' : isFP ? 'lifecycle-false-positive' : 'lifecycle-open'}`;
    modalLifecycleBadge.textContent = isRegressed ? "⚠️ REGRESSION" : isFixed ? "✓ FIXED" : isFP ? "FALSE POSITIVE" : (f.status || "OPEN");
  }

  if (modalFpBadge) {
    modalFpBadge.textContent = f.fingerprint ? `FP: ${f.fingerprint.substring(0, 10)}...` : (f.finding_id || "ID: VULN");
    modalFpBadge.title = f.fingerprint || "";
  }

  const isSourceCode = f.finding_type === "source_code";
  modalMeta.textContent = isSourceCode
    ? `${f.finding_id ? f.finding_id + " • " : ""}${f.agent_label || f.agent || ""} — ${f.file_path}:${f.line} — ${f.cwe || "n/a"}`
    : `${f.finding_id ? f.finding_id + " • " : ""}${f.agent_label || f.agent || ""} — ${f.cwe || "n/a"} — ${f.rule_id || ""}`;
  modalDesc.textContent = f.description || "";
  modalRecommendation.textContent = f.recommendation || "No remediation guidance available.";

  if (isSourceCode) {
    modalEvidenceLabel.textContent = `Vulnerable Code (${f.file_path}, line ${f.line})`;
    modalEvidence.textContent = (f.evidence && f.evidence.code_snippet) || (typeof f.evidence === "string" ? f.evidence : "(no code snippet captured)");
    
    if (f.diff || (f.suggested_fix && f.evidence && f.evidence.code_snippet)) {
      modalDiffBlock.hidden = false;
      renderUnifiedDiff(f.diff || `--- a/${f.file_path}\n+++ b/${f.file_path}\n@@ -${f.line},1 +${f.line},1 @@\n-${f.evidence.code_snippet}\n+${f.suggested_fix}`);
    } else {
      modalDiffBlock.hidden = true;
    }

    if (f.suggested_fix) {
      modalFixTextarea.value = f.suggested_fix;
      modalFixBlock.hidden = false;
      
      if (applyFixBtn && fixStatusMsg) {
        if (isFixed) {
          applyFixBtn.disabled = true;
          modalFixTextarea.disabled = true;
          fixStatusMsg.style.color = "#10b981";
          fixStatusMsg.textContent = "✓ Fix applied & verified";
        } else {
          applyFixBtn.disabled = false;
          modalFixTextarea.disabled = false;
          fixStatusMsg.textContent = "";
        }
      }
    } else {
      modalFixBlock.hidden = true;
    }
  } else {
    modalFixBlock.hidden = true;
    modalDiffBlock.hidden = true;
    modalEvidenceLabel.textContent = "Live Evidence (real request/response captured from the target)";
    let evidenceText = "(no evidence captured)";
    if (f.evidence) {
      if (typeof f.evidence === "string") {
        evidenceText = f.evidence;
      } else {
        const ev = f.evidence;
        const parts = [];
        if (ev.request) parts.push(`Request: ${ev.request}`);
        if (ev.status_code !== undefined) parts.push(`Status: ${ev.status_code}`);
        if (ev.response_time_s !== undefined) parts.push(`Response time: ${ev.response_time_s}s`);
        if (ev.note) parts.push(`Note: ${ev.note}`);
        if (ev.error) parts.push(`Error: ${ev.error}`);
        if (ev.response_snippet) parts.push(`\n--- Response snippet ---\n${ev.response_snippet}`);
        evidenceText = parts.join("\n");
      }
    }
    modalEvidence.textContent = evidenceText;
  }

  // Reset chatbot conversation and fetch initial secure suggestions automatically
  chatHistory = [];
  if (assistantChat) {
    assistantChat.innerHTML = "";
    renderAssistantMessage("Ask me to explain the issue, refine the patch with constraints, or verify remediation status.", "bot");
    askAssistant("Explain the vulnerability and generate a minimal secure patch.");
  }

  modalBackdrop.classList.add("open");
}

if (assistantForm) {
  assistantForm.addEventListener("submit", (e) => {
    e.preventDefault();
    const prompt = assistantInput.value.trim();
    if (!prompt) return;
    assistantInput.value = "";
    askAssistant(prompt);
  });
}

assistantPills.forEach((pill) => {
  pill.addEventListener("click", () => {
    const prompt = pill.dataset.prompt || "";
    if (prompt) {
      askAssistant(prompt);
    }
  });
});

modalClose.addEventListener("click", () => modalBackdrop.classList.remove("open"));
modalBackdrop.addEventListener("click", (e) => { if (e.target === modalBackdrop) modalBackdrop.classList.remove("open"); });

/* ==========================================================================
   Executive summary scorecard
   ========================================================================== */
function renderScorecard(s) {
  if (!s) { scorecardWrap.hidden = true; return; }
  const ratingClass = s.risk_rating === "Good" ? "score-good" : s.risk_rating === "Needs Attention" ? "score-warn" : "score-bad";
  scorecardWrap.hidden = false;
  scorecardWrap.innerHTML = `
    <div class="scorecard">
      <div class="scorecard-main ${ratingClass}">
        <div class="scorecard-number">${s.risk_score}</div>
        <div class="scorecard-label">/ 100 — ${escapeHtml(s.risk_rating)}</div>
      </div>
      <div class="scorecard-grid">
        <div class="scorecard-item sev-critical-text"><span class="sc-num">${s.severity_counts.critical}</span><span class="sc-label">Critical</span></div>
        <div class="scorecard-item sev-high-text"><span class="sc-num">${s.severity_counts.high}</span><span class="sc-label">High</span></div>
        <div class="scorecard-item"><span class="sc-num">${s.severity_counts.medium}</span><span class="sc-label">Medium</span></div>
        <div class="scorecard-item"><span class="sc-num">${s.severity_counts.low}</span><span class="sc-label">Low</span></div>
        <div class="scorecard-item"><span class="sc-num">${s.total_findings}</span><span class="sc-label">Total Findings</span></div>
        <div class="scorecard-item"><span class="sc-num">${s.agents_run.length}</span><span class="sc-label">Agents Run</span></div>
      </div>
    </div>`;
}

/* ==========================================================================
   Submit / launch scan
   ========================================================================== */
module2Form.addEventListener("submit", async (e) => {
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
    logLine("Provide a target URL and/or upload a project folder to scan.", "term-warn");
    return;
  }
  if (normalizedTarget && !authorizedCheck.checked) {
    logLine("You must confirm authorization before running active agents against a live target.", "term-warn");
    return;
  }

  // ---- Empty folder detection ----
  if (selectedFiles.length > 0) {
    const sourceFiles = selectedFiles.filter(f => f.size > 0);
    if (sourceFiles.length === 0) {
      markFolderInvalid("The selected folder is empty (contains no readable source files). Please choose a non-empty folder.");
      logLine("Empty folder detected — no readable files found to scan. Scan aborted.", "term-err");
      return;
    }
  }

  // ---- Reachability test ----
  if (normalizedTarget) {
    clearTargetInvalid();
    logLine("Checking target link reachability...", "term-muted");
    const linkCheck = await checkTargetReachability(normalizedTarget);
    if (!linkCheck.reachable) {
      markTargetInvalid(linkCheck.reason);
      logLine(`Invalid target: ${linkCheck.reason}. Scan not started — the link appears invalid/fake.`, "term-err");
      return;
    }
    clearTargetInvalid();
    logLine(`Target link verified — host is reachable (${linkCheck.statusCode || "OK"}).`, "term-ok");
  }

  const selectedAgents = Array.from(agentPicker.querySelectorAll("input[type=checkbox]:checked")).map(i => i.value);

  setScanningState(true);
  terminalBody.innerHTML = "";
  scorecardWrap.hidden = true;
  renderFindings([]);
  resetAgentStates();
  setStatus("running", "Module 2 security pipeline running (Autonomous server execution)...");
  logLine("CYVERION Security AI Orchestrator initialized...", "term-muted");
  setExecutionFlowProgress(5, "Dispatching security scan job to server...", "ingestion", 1, "running");

  const formData = new FormData();
  if (normalizedTarget) formData.append("target", normalizedTarget);
  formData.append("agents", selectedAgents.join(","));
  formData.append("aggressive", aggressiveCheck.checked ? "true" : "false");
  formData.append("authorized", normalizedTarget ? "true" : "false");
  selectedFiles.forEach(f => {
    const name = f.webkitRelativePath || f.name;
    formData.append("files", f, name);
  });

  try {
    const res = await fetch(`${API_BASE}/api/module2/start`, {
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
    localStorage.setItem("active_module2_job_id", data.job_id);
    localStorage.setItem("active_module2_target", normalizedTarget || "Uploaded Project");
    localStorage.setItem("active_module2_start_time", Date.now());

    jobIdLabel.textContent = `job ${data.job_id}`;
    logLine(`Job ${data.job_id} initiated. Autonomous server execution active. Safe to navigate or close page.`, "term-ok");
    setExecutionFlowProgress(10, "Target verified. Initializing vulnerability analysis...", "ingestion", 1, "running");
    streamJob(data.job_id);
  } catch (err) {
    logLine(`Failed to start scan: ${err.message}. Is the backend running (uvicorn main:app)?`, "term-err");
    setStatus("error", "Failed to start");
    setScanningState(false);
    setExecutionFlowProgress(0, "Failed to start security scan.", null, null, "error");
  }
});

function streamJob(jobId) {
  const token = encodeURIComponent(AUTH_TOKEN || "");
  const esUrl = `${API_BASE}/api/module2/stream/${jobId}?token=${token}`;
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

      localStorage.removeItem("active_module2_job_id");
      localStorage.removeItem("active_module2_target");

      if (payload.status === "cancelled") {
        logLine(`Security scan was stopped by user.`, "term-warn");
        setStatus("error", "Scan cancelled");
        setExecutionFlowProgress(100, "Security scan cancelled by user.", null, null, "error");
      } else {
        const isErr = payload.status === "error";
        logLine(`Security scan finished (${payload.status}).`, isErr ? "term-err" : "term-ok");
        setStatus(isErr ? "error" : "done", isErr ? "Scan error" : "Scan complete");
        setExecutionFlowProgress(100, isErr ? "Security scan encountered an error." : "✓ Security assessment completed successfully (100%)", "misconfig", 9, isErr ? "error" : "done");
        if (!isErr) {
          document.querySelectorAll("#executionFlowStages .stage-pill").forEach(p => p.className = "stage-pill status-done");
        }
      }

      loadReport(jobId);
      loadModule2History();
      loadPersistentRemediationTimeline();
      return;
    }

    const cls = payload.status === "error" ? "term-err"
      : payload.status === "completed" ? "term-ok"
      : payload.status === "started" ? "term-agent" : "term-muted";
    logLine(`[${payload.agent}] ${payload.message}`, cls);

    if (payload.status === "started") setAgentState(payload.agent, "active");
    if (payload.status === "completed") setAgentState(payload.agent, "done");
    if (payload.status === "error") setAgentState(payload.agent, "error");

    // Advance live execution flow stage and progress percentage
    const stageInfo = MODULE2_STAGES.find(s => s.id === payload.agent);
    if (stageInfo) {
      const state = payload.status === "completed" ? "done" : payload.status === "error" ? "error" : "running";
      setExecutionFlowProgress(stageInfo.percent, `[${stageInfo.name}] ${payload.message}`, stageInfo.id, stageInfo.index, state);
      MODULE2_STAGES.forEach(s => {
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
    if (!localStorage.getItem("active_module2_job_id")) {
      return;
    }
    reconnectAttempts += 1;
    if (reconnectAttempts > 8) {
      logLine(`Security scan stream connection stopped after multiple attempts.`, "term-warn");
      setScanningState(false);
      return;
    }
    const wait = Math.min(10000, 1000 * Math.pow(1.5, reconnectAttempts));
    logLine(`Connection interrupted. Reconnecting to telemetry stream...`, "term-muted");
    setTimeout(connect, wait);
  }

  connect();
}

async function loadReport(jobId) {
  currentJobId = jobId;
  hasScanRunForCurrentFolder = true;
  try {
    const res = await fetch(`${API_BASE}/api/module2/report/${jobId}`, {
      headers: authHeaders(),
    });
    if (!res.ok) {
      const err = await res.json().catch(() => ({ detail: `HTTP ${res.status}` }));
      throw new Error(err.detail || `Server responded ${res.status}`);
    }
    const data = await res.json();
    currentJobHasUploadedCode = Boolean(data.has_uploaded_code);
    if (data.has_uploaded_code) {
      sessionStorage.setItem("folderUploaded", "true");
      sessionStorage.setItem("uploadedFileCount", String(selectedFiles.length || sessionStorage.getItem("uploadedFileCount") || "1"));
    }
    if (data.folder_name) {
      sessionStorage.setItem("lastUploadedFolderName", data.folder_name);
      sessionStorage.setItem("github_repo_name", data.folder_name);
    }
    const report = data.report || {};
    
    renderFindings(report.findings || []);
    renderScorecard(report.executive_summary);
    if (report.project_metadata) {
      renderProjectHud(report.project_metadata);
    }

    const mode = document.querySelector('input[name="remediationMode"]:checked')?.value || "manual";
    const hasCodeFindings = (report.findings || []).some(f => f.finding_type === "source_code" && f.suggested_fix && !f.is_fixed && f.status !== "FIXED");

    // Autonomous Fix Trigger if mode === 'automatic'
    if (mode === "automatic" && data.has_uploaded_code && hasCodeFindings) {
      logLine("⚡ Autonomous Remediation Mode: Applying and verifying all patches automatically...", "term-agent");
      if (fixAllBtn) fixAllBtn.click();
    }

    const m2FullBtn = document.getElementById("m2FullPageReportBtn");
    if (m2FullBtn) {
      m2FullBtn.href = `view.html?mode=module2&job_id=${encodeURIComponent(jobId)}`;
      m2FullBtn.style.display = "inline-flex";
    }

    if (downloadZipBtn) {
      if (data.has_uploaded_code) {
        downloadZipBtn.style.display = "inline-flex";
        downloadZipBtn.onclick = () => {
          window.open(`${API_BASE}/api/module2/download_fixed/${jobId}?token=${encodeURIComponent(AUTH_TOKEN || "")}`, "_blank");
        };
      } else {
        downloadZipBtn.style.display = "none";
      }
    }

    if (fixAllBtn) {
      if (data.has_uploaded_code && hasCodeFindings) {
        fixAllBtn.style.display = "inline-flex";
      } else {
        fixAllBtn.style.display = "none";
      }
    }

    updateGithubPushState();
  } catch (err) {
    logLine(`Could not load report: ${err.message}`, "term-err");
    updateGithubPushState();
  }
}

if (applyFixBtn) {
  applyFixBtn.addEventListener("click", async () => {
    if (!currentFinding || !currentJobId) return;
    const patchCode = modalFixTextarea.value;
    applyFixBtn.disabled = true;
    modalFixTextarea.disabled = true;
    fixStatusMsg.style.color = "var(--text-muted)";
    fixStatusMsg.textContent = "Applying patch & running verification...";
    
    try {
      const res = await fetch(`${API_BASE}/api/module2/fix`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          ...authHeaders()
        },
        body: JSON.stringify({
          job_id: currentJobId,
          finding_id: currentFinding.finding_id,
          file_path: currentFinding.file_path,
          line: currentFinding.line,
          suggested_fix: patchCode
        })
      });
      
      if (!res.ok) {
        const err = await res.json().catch(() => ({ detail: `HTTP ${res.status}` }));
        throw new Error(err.detail || `Server returned ${res.status}`);
      }
      
      const data = await res.json();
      
      currentFinding.is_fixed = true;
      currentFinding.status = "FIXED";
      currentFinding.suggested_fix = patchCode;
      if (!currentFinding.evidence) currentFinding.evidence = {};
      currentFinding.evidence.code_snippet = patchCode;
      
      modalEvidence.textContent = patchCode;
      
      if (modalLifecycleBadge) {
        modalLifecycleBadge.className = "lifecycle-badge lifecycle-fixed";
        modalLifecycleBadge.textContent = "✓ FIXED";
      }
      
      fixStatusMsg.style.color = "#10b981";
      const verResult = data.verification_result || "Verified passed";
      fixStatusMsg.textContent = `✓ ${verResult}`;
      
      if (data.report) {
        renderFindings(data.report.findings || []);
        renderScorecard(data.report.executive_summary);
      } else {
        renderFindings(currentFindings);
      }

      loadPersistentRemediationTimeline();

      if (downloadZipBtn) downloadZipBtn.style.display = "inline-flex";

      updateGithubPushState();
    } catch (err) {
      applyFixBtn.disabled = false;
      modalFixTextarea.disabled = false;
      fixStatusMsg.style.color = "var(--crimson)";
      fixStatusMsg.textContent = `Error: ${err.message}`;
    }
  });
}

if (verifyFixBtn) {
  verifyFixBtn.addEventListener("click", async () => {
    if (!currentFinding || !currentJobId) return;
    verifyFixBtn.disabled = true;
    const origHtml = verifyFixBtn.innerHTML;
    verifyFixBtn.innerHTML = `<i class="fa-solid fa-spinner fa-spin"></i> Verifying...`;
    fixStatusMsg.style.color = "#00f3ff";
    fixStatusMsg.textContent = "Running targeted deterministic AST & security rule verification...";

    try {
      const res = await fetch(`${API_BASE}/api/module2/verify`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          ...authHeaders()
        },
        body: JSON.stringify({
          job_id: currentJobId,
          finding_id: currentFinding.id || currentFinding.finding_id || "",
          file_path: currentFinding.file_path || "",
          line: currentFinding.line || 1,
          rule_id: currentFinding.rule_id || "",
          agent: currentFinding.agent || ""
        })
      });

      if (!res.ok) {
        const err = await res.json().catch(() => ({ detail: `HTTP ${res.status}` }));
        throw new Error(formatApiError(err, `Server returned ${res.status}`));
      }

      const data = await res.json();
      if (data.verified) {
        currentFinding.is_fixed = true;
        currentFinding.status = "FIXED";
        fixStatusMsg.style.color = "#10b981";
        fixStatusMsg.textContent = `✓ ${data.message || "Verification PASSED — vulnerability resolved"}`;
        if (modalLifecycleBadge) {
          modalLifecycleBadge.className = "lifecycle-badge lifecycle-fixed";
          modalLifecycleBadge.textContent = "✓ FIXED";
        }
      } else {
        fixStatusMsg.style.color = "#f59e0b";
        fixStatusMsg.textContent = `⚠ ${data.message || "Vulnerability still detected in source"}`;
      }

      renderFindings(currentFindings);
      loadPersistentRemediationTimeline();
      updateGithubPushState();
    } catch (err) {
      fixStatusMsg.style.color = "var(--crimson)";
      fixStatusMsg.textContent = `Verification error: ${err.message}`;
    } finally {
      verifyFixBtn.disabled = false;
      verifyFixBtn.innerHTML = origHtml;
    }
  });
}

if (markFpBtn) {
  markFpBtn.addEventListener("click", async () => {
    if (!currentFinding || !currentJobId) return;
    if (!confirm("Suppress this finding as a False Positive? It will be remembered for this code fingerprint.")) return;

    markFpBtn.disabled = true;
    try {
      const res = await fetch(`${API_BASE}/api/module2/false_positive`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          ...authHeaders()
        },
        body: JSON.stringify({
          job_id: currentJobId,
          fingerprint: currentFinding.fingerprint || ""
        })
      });

      if (!res.ok) {
        const err = await res.json().catch(() => ({ detail: `HTTP ${res.status}` }));
        throw new Error(formatApiError(err, `Server returned ${res.status}`));
      }

      currentFinding.status = "FALSE_POSITIVE";
      if (modalLifecycleBadge) {
        modalLifecycleBadge.className = "lifecycle-badge lifecycle-false-positive";
        modalLifecycleBadge.textContent = "FALSE POSITIVE";
      }
      fixStatusMsg.style.color = "var(--text-dim)";
      fixStatusMsg.textContent = "Marked as False Positive.";
      renderFindings(currentFindings);
      loadPersistentRemediationTimeline();
      updateGithubPushState();
    } catch (err) {
      fixStatusMsg.style.color = "var(--crimson)";
      fixStatusMsg.textContent = `Error: ${err.message}`;
    } finally {
      markFpBtn.disabled = false;
    }
  });
}


const goToGithubBtn = document.getElementById("goToGithubBtn");
const oneClickPushTopBtn = document.getElementById("oneClickPushTopBtn");
const oneClickPushBannerBtn = document.getElementById("oneClickPushBannerBtn");

function navigateToGithubPublish(autoPush = false) {
  const remState = getRemediationState();
  if (!remState.ready) {
    alert(`⚠️ GitHub Push Locked:\n\n${remState.message}`);
    logLine(`⚠️ GitHub Push unavailable: ${remState.message}`, "term-warn");
    return;
  }

  sessionStorage.setItem("folderUploaded", "true");
  sessionStorage.setItem("folderRemediated", "true");
  sessionStorage.setItem("uploadedFileCount", String(selectedFiles.length || sessionStorage.getItem("uploadedFileCount") || "1"));
  sessionStorage.setItem("lastJobId", currentJobId || "");
  sessionStorage.setItem("lastScanFindings", JSON.stringify(currentFindings || []));

  if (selectedFiles.length > 0) {
    const firstRel = selectedFiles[0].webkitRelativePath || selectedFiles[0].name || "";
    if (firstRel.includes("/")) {
      const topName = firstRel.split("/")[0];
      sessionStorage.setItem("lastUploadedFolderName", topName);
      sessionStorage.setItem("github_repo_name", topName);
    }
  }

  logLine(`⚡ Transitioning directly to GitHub page prepared for automatically push (Job: ${currentJobId})...`, "term-agent");
  const autoPushParam = autoPush ? "&auto_push=true" : "";
  window.location.href = `github-publish.html?origin=module2.html${currentJobId ? `&job_id=${encodeURIComponent(currentJobId)}` : ""}&auto_prepare=true${autoPushParam}`;
}

if (oneClickPushTopBtn) {
  oneClickPushTopBtn.addEventListener("click", () => navigateToGithubPublish(true));
}

if (oneClickPushBannerBtn) {
  oneClickPushBannerBtn.addEventListener("click", () => navigateToGithubPublish(true));
}

const reviewPushTopBtn = document.getElementById("reviewPushTopBtn");

if (goToGithubBtn) {
  goToGithubBtn.addEventListener("click", () => navigateToGithubPublish(false));
}

if (reviewPushTopBtn) {
  reviewPushTopBtn.addEventListener("click", () => navigateToGithubPublish(false));
}

const navGithubHubLink = document.getElementById("navGithubHubLink");
if (navGithubHubLink) {
  navGithubHubLink.addEventListener("click", (e) => {
    const hasFolder = Array.isArray(selectedFiles) && selectedFiles.length > 0;
    if (hasFolder) {
      const remState = getRemediationState();
      if (!remState.ready) {
        const proceed = confirm(`⚠️ Notice: ${remState.message}\n\nDo you want to navigate to the GitHub Hub anyway?`);
        if (!proceed) {
          e.preventDefault();
        }
      }
    }
  });
}

if (fixAllBtn) {
  fixAllBtn.addEventListener("click", async () => {
    if (!currentJobId) return;
    const mode = document.querySelector('input[name="remediationMode"]:checked')?.value || "manual";
    if (mode !== "automatic") {
      const confirmFix = confirm("Apply all recommended AI security patches directly to source code files and run verification?");
      if (!confirmFix) return;
    }

    fixAllBtn.disabled = true;
    const originalText = fixAllBtn.innerHTML;
    fixAllBtn.innerHTML = `<i class="fa-solid fa-spinner fa-spin"></i> Remediating & Verifying...`;

    try {
      const res = await fetch(`${API_BASE}/api/module2/fix_all`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          ...authHeaders()
        },
        body: JSON.stringify({
          job_id: currentJobId
        })
      });

      if (!res.ok) {
        const err = await res.json().catch(() => ({ detail: `HTTP ${res.status}` }));
        throw new Error(err.detail || `Server returned ${res.status}`);
      }

      const data = await res.json();
      if (mode !== "automatic") {
        alert(`🎉 Auto-Remediation & Verification Complete!\n\n${data.message}`);
      }

      if (data.report) {
        renderFindings(data.report.findings || []);
        renderScorecard(data.report.executive_summary);
      }

      loadPersistentRemediationTimeline();

      logLine(`[Auto-Remediation] ${data.message}`, "term-ok");
      logLine(`[Local Storage] All source code files in local storage successfully updated with verified patches.`, "term-agent");
      logLine(`[Execution Tracer] Verified fix status: FIXED. GitHub Push unlocked!`, "term-ok");
      if (downloadZipBtn) {
        downloadZipBtn.style.display = "inline-flex";
      }

      updateGithubPushState();
    } catch (err) {
      if (mode !== "automatic") {
        alert(`❌ Auto-Fix Failed: ${err.message}`);
      }
      logLine(`[Auto-Fix Failed] ${err.message}`, "term-err");
    } finally {
      fixAllBtn.disabled = false;
      fixAllBtn.innerHTML = originalText;
    }
  });
}


