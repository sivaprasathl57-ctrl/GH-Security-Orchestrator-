 const API_BASE = "";
const AUTH_TOKEN = sessionStorage.getItem("authToken");
const LOGGED_IN = sessionStorage.getItem("loggedIn") === "true" && AUTH_TOKEN;
if (!LOGGED_IN) {
  window.location.href = "login.html";
}

function authHeaders() {
  return AUTH_TOKEN ? { Authorization: `Bearer ${AUTH_TOKEN}` } : {};
}

// Utility functions — must be defined BEFORE renderHistoryTable which uses them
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

function renderHistoryTable(items) {
  if (!items || !items.length) {
    return `<p class="section-note">No recon history available yet.</p>`;
  }
  return `<div class="history-list">${items.map(item => {
    const statusClass = item.status === "completed" ? "history-ok" : item.status === "error" ? "history-err" : "history-pending";
    return `<button type="button" class="history-entry ${statusClass}" data-job-id="${escapeHtml(item.job_id)}">
      <div class="history-entry-main">
        <div class="history-entry-title">${escapeHtml(item.target)}</div>
        <div class="history-entry-meta">${escapeHtml(item.company_name || "—")} • ${formatDateTime(item.created_at)}</div>
      </div>
      <div class="history-entry-status">${escapeHtml(item.status)}</div>
    </button>`;
  }).join("")}</div>`;
}

async function loadHistory(autoLoadLatest = false) {
  const historyList = document.getElementById("historyList");
  if (!historyList) return;
  historyList.innerHTML = `<p class="section-note">Loading your recon history...</p>`;
  try {
    const res = await fetch(`${API_BASE}/api/recon/history`, {
      headers: authHeaders(),
    });
    if (!res.ok) {
      const err = await res.json().catch(() => ({ detail: `HTTP ${res.status}` }));
      throw new Error(err.detail || `Server responded ${res.status}`);
    }
    const data = await res.json();
    historyList.innerHTML = renderHistoryTable(data.history);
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

  // Show admin link for users with admin role
  const adminLink = document.getElementById("adminLink");
  const userRole = sessionStorage.getItem("userRole") || "";
  if (adminLink && userRole.toLowerCase() === "admin") {
    adminLink.style.display = "inline-block";
  }

  initTerminalToolbar();
  if (window.CYVERION_FLOW) {
    window.CYVERION_FLOW.renderStepper(1, "#cyvModuleStepperHost");
  }
  loadHistory(true);
  checkAndResumeActiveRecon();
});

/* ==========================================================================
   3D Cyber Background - Three.js Particle Network
   ========================================================================== */
(function init3DBackground() {
  const canvas = document.getElementById('bg-canvas');
  if (!canvas || typeof THREE === 'undefined') return;

  const scene = new THREE.Scene();
  const camera = new THREE.PerspectiveCamera(75, window.innerWidth / window.innerHeight, 0.1, 1000);
  const renderer = new THREE.WebGLRenderer({
    canvas: canvas,
    alpha: true,
    antialias: true
  });
  renderer.setSize(window.innerWidth, window.innerHeight);
  renderer.setPixelRatio(Math.min(window.devicePixelRatio, 2));

  // Particle network
  const particlesGeometry = new THREE.BufferGeometry();
  const particlesCount = 1800;
  const posArray = new Float32Array(particlesCount * 3);
  for (let i = 0; i < particlesCount * 3; i++) {
    posArray[i] = (Math.random() - 0.5) * 12;
  }
  particlesGeometry.setAttribute('position', new THREE.BufferAttribute(posArray, 3));

  const particlesMaterial = new THREE.PointsMaterial({
    size: 0.015,
    color: 0xFF1744,
    transparent: true,
    opacity: 0.4,
    blending: THREE.AdditiveBlending,
  });
  const particlesMesh = new THREE.Points(particlesGeometry, particlesMaterial);
  scene.add(particlesMesh);

  // Connecting lines between nearby particles
  const linePositions = [];
  const positions = particlesGeometry.attributes.position.array;
  for (let i = 0; i < particlesCount; i++) {
    for (let j = i + 1; j < particlesCount; j++) {
      const dx = positions[i * 3] - positions[j * 3];
      const dy = positions[i * 3 + 1] - positions[j * 3 + 1];
      const dz = positions[i * 3 + 2] - positions[j * 3 + 2];
      const dist = Math.sqrt(dx * dx + dy * dy + dz * dz);
      if (dist < 0.8) {
        linePositions.push(positions[i * 3], positions[i * 3 + 1], positions[i * 3 + 2]);
        linePositions.push(positions[j * 3], positions[j * 3 + 1], positions[j * 3 + 2]);
      }
    }
  }
  const linesGeometry = new THREE.BufferGeometry();
  linesGeometry.setAttribute('position', new THREE.Float32BufferAttribute(linePositions, 3));
  const linesMaterial = new THREE.LineBasicMaterial({
    color: 0xFF1744,
    transparent: true,
    opacity: 0.06,
  });
  const linesMesh = new THREE.LineSegments(linesGeometry, linesMaterial);
  scene.add(linesMesh);

  // Floating torus knot
  const torusGeo = new THREE.TorusKnotGeometry(0.3, 0.1, 64, 8);
  const torusMat = new THREE.MeshBasicMaterial({
    color: 0xFF6D00,
    wireframe: true,
    transparent: true,
    opacity: 0.08,
  });
  const torus = new THREE.Mesh(torusGeo, torusMat);
  torus.position.set(1.5, -0.5, -2);
  scene.add(torus);

  const torus2 = new THREE.Mesh(
    new THREE.TorusKnotGeometry(0.2, 0.07, 48, 6),
    new THREE.MeshBasicMaterial({ color: 0xFF1744, wireframe: true, transparent: true, opacity: 0.06 })
  );
  torus2.position.set(-1.8, 1.2, -1.5);
  scene.add(torus2);

  camera.position.z = 4;

  let mouseX = 0;
  let mouseY = 0;
  document.addEventListener('mousemove', (e) => {
    mouseX = (e.clientX / window.innerWidth - 0.5) * 0.3;
    mouseY = (e.clientY / window.innerHeight - 0.5) * 0.3;
  });

  function animate() {
    requestAnimationFrame(animate);
    particlesMesh.rotation.x += 0.0003;
    particlesMesh.rotation.y += 0.0005;
    linesMesh.rotation.x = particlesMesh.rotation.x;
    linesMesh.rotation.y = particlesMesh.rotation.y;
    torus.rotation.x += 0.005;
    torus.rotation.y += 0.008;
    torus2.rotation.x -= 0.004;
    torus2.rotation.z += 0.006;
    camera.position.x += (mouseX - camera.position.x) * 0.02;
    camera.position.y += (mouseY - camera.position.y) * 0.02;
    camera.lookAt(scene.position);
    renderer.render(scene, camera);
  }
  animate();

  window.addEventListener('resize', () => {
    camera.aspect = window.innerWidth / window.innerHeight;
    camera.updateProjectionMatrix();
    renderer.setSize(window.innerWidth, window.innerHeight);
  });
})();

// ==========================================================================
//  Recon Application Logic
// ==========================================================================

const reconForm = document.getElementById("reconForm");
const targetInput = document.getElementById("targetInput");
const companyInput = document.getElementById("companyInput");
const aggressiveCheck = document.getElementById("aggressiveCheck");
const osintCheck = document.getElementById("osintCheck");
const authorizedCheck = document.getElementById("authorizedCheck");
const launchBtn = document.getElementById("launchBtn");
const stopBtn = document.getElementById("stopBtn");
const flowStopBtn = document.getElementById("flowStopBtn");
let activeEventSource = null;

function setScanningState(isScanning) {
  if (isScanning) {
    if (launchBtn) {
      launchBtn.disabled = true;
      launchBtn.innerHTML = `<span class="btn-launch-icon"><i class="fa-solid fa-spinner fa-spin"></i></span> Recon in progress...`;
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
      launchBtn.innerHTML = `<span class="btn-launch-icon">▶</span> Run Module 1 Recon`;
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

async function terminateReconScan() {
  const targetId = currentJobId || localStorage.getItem("active_recon_job_id");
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
    const res = await fetch(`${API_BASE}/api/recon/stop/${targetId}`, {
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

  localStorage.removeItem("active_recon_job_id");
  localStorage.removeItem("active_recon_target");
  localStorage.removeItem("active_recon_company");

  setStatus("error", "Recon stopped by user");
  setScanningState(false);
  setExecutionFlowProgress(100, "Recon scan terminated by user.", null, null, "error");
  
  loadHistory();
  loadReport(targetId);
}

if (stopBtn) stopBtn.addEventListener("click", terminateReconScan);
if (flowStopBtn) flowStopBtn.addEventListener("click", terminateReconScan);

const terminalBody = document.getElementById("terminalBody");
const jobIdLabel = document.getElementById("jobIdLabel");
const statusDot = document.getElementById("statusDot");
const statusLabel = document.getElementById("statusLabel");
const reportBody = document.getElementById("reportBody");
const reportPanel = document.getElementById("reportPanel");
const reportActions = document.getElementById("reportActions");
const expandAllBtn = document.getElementById("expandAllBtn");
const collapseAllBtn = document.getElementById("collapseAllBtn");

function normalizeTargetInput(raw) {
  if (!raw || !raw.trim()) {
    throw new Error("Target is required.");
  }
  if (raw.includes(" ")) {
    throw new Error("Target must not contain spaces.");
  }
  let value = raw.trim();
  if (!/^[a-zA-Z][a-zA-Z0-9+.-]*:/.test(value)) {
    value = `https://${value}`;
  }
  let url;
  try {
    url = new URL(value);
  } catch {
    throw new Error("Enter a valid domain or URL.");
  }
  if (!["http:", "https:"].includes(url.protocol)) {
    throw new Error("Only http:// and https:// targets are allowed.");
  }
  if (url.username || url.password) {
    throw new Error("Credentials are not allowed in the target URL.");
  }
  if (!url.hostname) {
    throw new Error("Target must include a hostname.");
  }
  if (url.hostname.endsWith(".") || url.hostname.startsWith("-") || url.hostname.endsWith("-")) {
    throw new Error("Target hostname is not valid.");
  }
  return url.href;
}

expandAllBtn.addEventListener("click", () => {
  document.querySelectorAll(".report-section").forEach(s => s.classList.add("open"));
});
collapseAllBtn.addEventListener("click", () => {
  document.querySelectorAll(".report-section").forEach(s => s.classList.remove("open"));
});

/* ==========================================================================
   LINK VALIDATION — detect fake / unreachable targets
   ========================================================================== */
async function checkTargetReachability(url) {
  // Browsers block client-side cross-origin fetches with CORS, so real sites
  // (e.g. https://www.shopsy.in/) would appear unreachable even when they are
  // valid. Instead, we delegate the reachability test to the backend, which
  // performs DNS + HTTP checks with no CORS restriction.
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
      // Fall back to server-unreachable handling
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
    targetInput.setAttribute("data-error", message);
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
    targetInput.removeAttribute("data-error");
  }
  const tip = document.getElementById("targetErrorTip");
  if (tip) {
    tip.textContent = "";
    tip.classList.remove("visible");
  }
}

function setHudTarget(target) {
  const hud = document.getElementById("hudActiveTargetDisplay");
  if (hud) hud.textContent = target || "STANDBY";
}

if (targetInput) {
  targetInput.addEventListener("input", () => {
    clearTargetInvalid();
    setHudTarget(targetInput.value.trim());
  });
}

// ===== Execution Metrics, Live Session Timer & Terminal Controls =====
let termTimer = null;
let termStartTime = 0;
let termElapsedSecs = 0;
let termEventCount = 0;
let isAutoScroll = true;
let isVisualPaused = false;
let currentTermFilter = "ALL";
let currentSearchQuery = "";

function startTermTimer() {
  clearInterval(termTimer);
  termStartTime = Date.now();
  termElapsedSecs = 0;
  updateTermTimerUI();
  termTimer = setInterval(() => {
    termElapsedSecs = Math.floor((Date.now() - termStartTime) / 1000);
    updateTermTimerUI();
  }, 1000);
}

function stopTermTimer() {
  clearInterval(termTimer);
}

function updateTermTimerUI() {
  const ticker = document.getElementById("termSessionTicker");
  if (!ticker) return;
  const mins = String(Math.floor(termElapsedSecs / 60)).padStart(2, "0");
  const secs = String(termElapsedSecs % 60).padStart(2, "0");
  ticker.innerHTML = `<i class="fa-regular fa-clock me-1"></i> ${mins}:${secs}s`;
}

function incrementTermEvents() {
  termEventCount++;
  const badge = document.getElementById("termEventCountBadge");
  if (badge) badge.innerHTML = `<i class="fa-solid fa-bolt me-1"></i> ${termEventCount} events`;
}

function resetTermMetrics() {
  termEventCount = 0;
  const badge = document.getElementById("termEventCountBadge");
  if (badge) badge.innerHTML = `<i class="fa-solid fa-bolt me-1"></i> 0 events`;
  const ticker = document.getElementById("termSessionTicker");
  if (ticker) ticker.innerHTML = `<i class="fa-regular fa-clock me-1"></i> 00:00s`;
  const stBadge = document.getElementById("termStatusBadge");
  if (stBadge) {
    stBadge.className = "term-badge badge-cmd";
    stBadge.textContent = "RUNNING";
  }
}

// ===== Step Inspector Card Updater =====
function updateInspectorStage(stageId, { status = null, cmd = null, ans = null } = {}) {
  const card = document.getElementById(`card-stage-${stageId}`);
  if (!card) return;

  if (status) {
    card.classList.remove("card-active", "card-done", "card-error");
    const pill = document.getElementById(`cardStatus-${stageId}`);
    if (pill) {
      pill.className = "card-status-pill";
      if (status === "running") {
        card.classList.add("card-active");
        pill.classList.add("pill-running");
        pill.textContent = "EXECUTING";
      } else if (status === "done") {
        card.classList.add("card-done");
        pill.classList.add("pill-done");
        pill.textContent = "COMPLETED";
      } else if (status === "error") {
        card.classList.add("card-error");
        pill.classList.add("pill-error");
        pill.textContent = "ERROR";
      } else {
        pill.classList.add("pill-standby");
        pill.textContent = "STANDBY";
      }
    }
  }

  if (cmd) {
    const cmdBox = document.getElementById(`cardCmd-${stageId}`);
    if (cmdBox) {
      cmdBox.innerHTML = `<span class="card-cmd-prompt">$</span> ${escapeHtml(cmd)}`;
      cmdBox.title = cmd;
    }
  }

  if (ans) {
    const ansBox = document.getElementById(`cardAns-${stageId}`);
    if (ansBox) {
      ansBox.innerHTML = escapeHtml(ans);
    }
  }
}

function resetInspectorStages() {
  const stages = ["dns_whois", "subdomains", "network_scan", "web_recon", "endpoints", "osint", "cve_lookup"];
  stages.forEach(st => {
    updateInspectorStage(st, { status: "standby" });
  });
}

// ===== Terminal Toolbar Controls =====
function initTerminalToolbar() {
  const autoScrollBtn = document.getElementById("termAutoScrollBtn");
  const pauseBtn = document.getElementById("termPauseBtn");
  const clearBtn = document.getElementById("termClearBtn");
  const copyBtn = document.getElementById("termCopyBtn");
  const filterSelect = document.getElementById("termFilterSelect");
  const searchInput = document.getElementById("termSearchInput");

  if (autoScrollBtn) {
    autoScrollBtn.addEventListener("click", () => {
      isAutoScroll = !isAutoScroll;
      autoScrollBtn.classList.toggle("active", isAutoScroll);
      if (isAutoScroll && !isVisualPaused && terminalBody) {
        terminalBody.scrollTop = terminalBody.scrollHeight;
      }
    });
  }

  if (pauseBtn) {
    pauseBtn.addEventListener("click", () => {
      isVisualPaused = !isVisualPaused;
      pauseBtn.classList.toggle("active", isVisualPaused);
      pauseBtn.innerHTML = isVisualPaused ? `<i class="fa-solid fa-play"></i> Resume` : `<i class="fa-solid fa-pause"></i> Pause`;
    });
  }

  if (clearBtn) {
    clearBtn.addEventListener("click", () => {
      if (terminalBody) {
        terminalBody.innerHTML = `<p class="term-line term-muted">// [TERMINAL VIEW CLEARED BY ANALYST]</p>`;
      }
    });
  }

  if (copyBtn) {
    copyBtn.addEventListener("click", async () => {
      if (!terminalBody) return;
      const text = Array.from(terminalBody.querySelectorAll(".term-line"))
        .filter(l => l.style.display !== "none")
        .map(l => l.innerText)
        .join("\n");
      try {
        await navigator.clipboard.writeText(text);
        const orig = copyBtn.innerHTML;
        copyBtn.innerHTML = `<i class="fa-solid fa-check"></i> Copied!`;
        setTimeout(() => copyBtn.innerHTML = orig, 1800);
      } catch (err) {
        console.warn("Clipboard copy failed:", err);
      }
    });
  }

  if (filterSelect) {
    filterSelect.addEventListener("change", () => {
      currentTermFilter = filterSelect.value;
      applyTermFilters();
    });
  }

  if (searchInput) {
    searchInput.addEventListener("input", () => {
      currentSearchQuery = searchInput.value.trim();
      applyTermFilters();
    });
  }
}

function applyTermFilters() {
  if (!terminalBody) return;
  const lines = terminalBody.querySelectorAll(".term-line");
  lines.forEach(line => {
    const lineType = line.getAttribute("data-line-type") || "system";
    let matchesFilter = (currentTermFilter === "ALL" || currentTermFilter.toLowerCase() === lineType.toLowerCase());
    let matchesSearch = true;
    if (currentSearchQuery) {
      matchesSearch = line.innerText.toLowerCase().includes(currentSearchQuery.toLowerCase());
    }
    line.style.display = (matchesFilter && matchesSearch) ? "" : "none";
  });
  if (isAutoScroll && !isVisualPaused) {
    terminalBody.scrollTop = terminalBody.scrollHeight;
  }
}

// ===== Core logLine: Commands in Matrix Green, Answers in Pure White =====
function logLine(text, cls = "", type = "", meta = {}) {
  if (!terminalBody) return;
  const p = document.createElement("p");
  const ts = new Date().toLocaleTimeString();

  const isCmd = type === "command" || cls === "term-cmd" || text.startsWith("$ ") || text.startsWith("[CMD]");
  const isAns = type === "stdout" || cls === "term-ans" || text.startsWith("[+] ") || text.startsWith("[ANS]");
  const isErr = type === "error" || cls === "term-err" || text.toLowerCase().includes("error") || text.toLowerCase().includes("failed");
  const isAgent = type === "agent" || cls === "term-agent" || text.startsWith("[dns_") || text.startsWith("[subdomains") || text.startsWith("[network_") || text.startsWith("[web_") || text.startsWith("[endpoints") || text.startsWith("[osint") || text.startsWith("[cve_");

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
    inner += `<span class="term-badge badge-cmd">CMD</span> <span class="term-prompt">cyverion@recon:~$</span> <span class="term-cmd">${escapeHtml(cmdClean)}</span>`;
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

  if (currentTermFilter !== "ALL" && currentTermFilter.toLowerCase() !== lineTypeAttr.toLowerCase()) {
    p.style.display = "none";
  }
  if (currentSearchQuery && !text.toLowerCase().includes(currentSearchQuery.toLowerCase())) {
    p.style.display = "none";
  }

  terminalBody.appendChild(p);
  incrementTermEvents();

  if (isAutoScroll && !isVisualPaused) {
    terminalBody.scrollTop = terminalBody.scrollHeight;
  }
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
  resetInspectorStages();
}

/* ==========================================================================
   LIVE EXECUTION FLOW & AUTONOMOUS RECONNECTION
   ========================================================================== */
const RECON_STAGES = [
  { id: "dns_whois", name: "DNS / WHOIS", percent: 15, index: 1 },
  { id: "subdomains", name: "Subdomains", percent: 30, index: 2 },
  { id: "network_scan", name: "Network Scan", percent: 45, index: 3 },
  { id: "web_recon", name: "Web Recon", percent: 60, index: 4 },
  { id: "endpoints", name: "Endpoints", percent: 75, index: 5 },
  { id: "osint", name: "OSINT Intel", percent: 88, index: 6 },
  { id: "cve_lookup", name: "CVE Intel", percent: 98, index: 7 }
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
    stageLabel.textContent = `Stage ${stageIndex}/7`;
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
      badge.textContent = "PIPELINE ERROR";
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

async function checkAndResumeActiveRecon() {
  const storedJobId = localStorage.getItem("active_recon_job_id");
  let activeJob = null;

  try {
    const res = await fetch(`${API_BASE}/api/recon/active-job`, { headers: authHeaders() });
    if (res.ok) {
      const data = await res.json();
      if (data && data.active && data.job) {
        activeJob = data.job;
      }
    }
  } catch (err) {
    console.warn("Could not check active recon job:", err);
  }

  const jobIdToResume = activeJob ? activeJob.job_id : storedJobId;
  if (!jobIdToResume) return;

  // If backend returned no running/queued job, check if storedJobId has completed report
  if (!activeJob && storedJobId) {
    try {
      const reportRes = await fetch(`${API_BASE}/api/recon/report/${storedJobId}`, { headers: authHeaders() });
      if (reportRes.ok) {
        const reportData = await reportRes.json();
        if (reportData && reportData.report) {
          localStorage.removeItem("active_recon_job_id");
          currentJobId = storedJobId;
          const target = localStorage.getItem("active_recon_target") || reportData.report.target || "";
          if (target && targetInput) targetInput.value = target;
          jobIdLabel.textContent = `job ${storedJobId}`;
          setExecutionFlowProgress(100, "Reconnaissance completed previously (100%)", "cve_lookup", 7, "done");
          document.querySelectorAll("#executionFlowStages .stage-pill").forEach(p => p.className = "stage-pill status-done");
          setStatus("done", "Recon complete");
          logLine(`[SESSION RESTORED] Background recon job ${storedJobId} complete (100%). Displaying intelligence report.`, "term-ok");
          loadReport(storedJobId);
          return;
        }
      }
    } catch (e) {
      localStorage.removeItem("active_recon_job_id");
      return;
    }
  }

  // Active running job exists!
  currentJobId = jobIdToResume;
  const target = (activeJob && activeJob.target) || localStorage.getItem("active_recon_target") || "";
  if (target && targetInput) targetInput.value = target;
  if (target) setHudTarget(target);
  const company = (activeJob && activeJob.company_name) || localStorage.getItem("active_recon_company") || "";
  if (company && companyInput) companyInput.value = company;

  setScanningState(true);
  jobIdLabel.textContent = `job ${jobIdToResume}`;
  setStatus("running", "Recon pipeline in progress (Autonomous server execution)...");

  terminalBody.innerHTML = "";
  logLine(`[SESSION RESTORED] Reconnected to background recon job ${jobIdToResume}.`, "term-ok");
  logLine(`[CONTINUOUS FLOW] Replaying live telemetry stream and tracking progress to 100%...`, "term-agent");

  setExecutionFlowProgress(10, "Reconnected to background recon job. Streaming live telemetry...", "dns_whois", 1, "running");
  streamJob(jobIdToResume);
}

// ===== Submit =====
reconForm.addEventListener("submit", async (e) => {
  e.preventDefault();
  const rawTarget = targetInput.value.trim();
  let normalizedTarget;
  try {
    normalizedTarget = normalizeTargetInput(rawTarget);
  } catch (err) {
    logLine(`Invalid target: ${err.message}`, "term-warn");
    return;
  }
  if (!authorizedCheck.checked) {
    logLine("You must confirm authorization before scanning a target.", "term-warn");
    return;
  }

  // ---- Link validation: reject fake / unreachable targets ----
  logLine("Checking target link reachability...", "term-muted");
  const linkCheck = await checkTargetReachability(normalizedTarget);
  if (!linkCheck.reachable) {
    markTargetInvalid(linkCheck.reason);
    logLine(`Invalid target: ${linkCheck.reason}. Scan not started — the link appears invalid/fake.`, "term-err");
    return;
  }
  clearTargetInvalid();
  logLine(`Target link verified — host is reachable (${linkCheck.statusCode || "OK"}).`, "term-ok");

  setScanningState(true);
  terminalBody.innerHTML = "";
  reportBody.innerHTML = `<p class="empty-state">Scan running — report sections populate as each agent completes.</p>`;
  resetAgentStates();
  setStatus("running", "Recon pipeline running (Autonomous server execution)...");
  logLine("Preparing recon job on autonomous server...", "term-muted");
  setExecutionFlowProgress(5, "Dispatching reconnaissance job to server...", "dns_whois", 1, "running");

  const formData = new FormData();
  formData.append("target", normalizedTarget);
  formData.append("company_name", companyInput.value.trim());
  formData.append("aggressive", aggressiveCheck.checked ? "true" : "false");
  formData.append("run_osint", osintCheck.checked ? "true" : "false");
  formData.append("authorized", "true");

  try {
    const res = await fetch(`${API_BASE}/api/recon/start`, {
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
    localStorage.setItem("active_recon_job_id", data.job_id);
    localStorage.setItem("active_recon_target", normalizedTarget);
    localStorage.setItem("active_recon_company", companyInput.value.trim());
    localStorage.setItem("active_recon_start_time", Date.now());

    jobIdLabel.textContent = `job ${data.job_id}`;
    setHudTarget(normalizedTarget);
    resetInspectorStages();
    resetTermMetrics();
    startTermTimer();
    logLine(`Job ${data.job_id} initiated. Autonomous server execution active. Safe to navigate or close page.`, "term-ok");
    setExecutionFlowProgress(10, "Target verified. Starting DNS & WHOIS queries...", "dns_whois", 1, "running");
    streamJob(data.job_id);
  } catch (err) {
    stopTermTimer();
    logLine(`Failed to start recon: ${err.message}. Is the backend running (uvicorn main:app)?`, "term-err");
    setStatus("error", "Failed to start");
    setScanningState(false);
    setExecutionFlowProgress(0, "Failed to start recon job.", null, null, "error");
  }
});

function streamJob(jobId) {
  const token = encodeURIComponent(AUTH_TOKEN || "");
  const esUrl = `${API_BASE}/api/recon/stream/${jobId}?token=${token}`;
  let es = null;
  let reconnectAttempts = 0;

  startTermTimer();
  const stBadge = document.getElementById("termStatusBadge");
  if (stBadge) {
    stBadge.className = "term-badge badge-cmd";
    stBadge.textContent = "STREAMING";
  }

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
    reconnectAttempts = 0; // reset backoff on successful message
    const payload = JSON.parse(event.data);

    if (payload.done) {
      if (es) {
        try { es.close(); } catch (e) {}
      }
      activeEventSource = null;
      setScanningState(false);
      stopTermTimer();

      localStorage.removeItem("active_recon_job_id");
      localStorage.removeItem("active_recon_target");
      localStorage.removeItem("active_recon_company");

      const termSt = document.getElementById("termStatusBadge");
      if (payload.status === "cancelled") {
        if (termSt) { termSt.className = "term-badge badge-err"; termSt.textContent = "CANCELLED"; }
        logLine(`Recon pipeline was stopped by user.`, "term-warn");
        setStatus("error", "Recon cancelled");
        setExecutionFlowProgress(100, "Recon scan was cancelled.", null, null, "error");
      } else {
        const isErr = payload.status === "error";
        if (termSt) {
          termSt.className = isErr ? "term-badge badge-err" : "term-badge badge-ans";
          termSt.textContent = isErr ? "ERROR" : "DONE 100%";
        }
        logLine(`Recon pipeline finished (${payload.status}).`, isErr ? "term-err" : "term-ok");
        setStatus(isErr ? "error" : "done", isErr ? "Pipeline error" : "Recon complete");
        setExecutionFlowProgress(100, isErr ? "Recon pipeline encountered an error." : "✓ Reconnaissance completed successfully (100%)", "cve_lookup", 7, isErr ? "error" : "done");
        if (!isErr) {
          document.querySelectorAll("#executionFlowStages .stage-pill").forEach(p => p.className = "stage-pill status-done");
          const stages = ["dns_whois", "subdomains", "network_scan", "web_recon", "endpoints", "osint", "cve_lookup"];
          stages.forEach(st => updateInspectorStage(st, { status: "done" }));
        }
      }

      loadHistory();
      loadReport(jobId);
      return;
    }

    // Explicit command line execution event (Vivid Matrix Green)
    if (payload.status === "command") {
      logLine(payload.message, "term-cmd", "command", { agent: payload.agent });
      updateInspectorStage(payload.agent, { status: "running", cmd: payload.message });
      return;
    }

    // Explicit command output / answer event (Crisp Pure White)
    if (payload.status === "stdout") {
      logLine(payload.message, "term-ans", "stdout", { agent: payload.agent });
      updateInspectorStage(payload.agent, { status: "running", ans: payload.message });
      return;
    }

    if (payload.status === "started") {
      logLine(`[${payload.agent}] ${payload.message}`, "term-agent", "agent", { agent: payload.agent });
      setAgentState(payload.agent, "active");
      updateInspectorStage(payload.agent, { status: "running" });
    } else if (payload.status === "completed") {
      logLine(`[${payload.agent}] ${payload.message}`, "term-ok", "stdout", { agent: payload.agent });
      setAgentState(payload.agent, "done");
      updateInspectorStage(payload.agent, { status: "done", ans: payload.message });
    } else if (payload.status === "error") {
      logLine(`[${payload.agent}] ${payload.message}`, "term-err", "error", { agent: payload.agent });
      setAgentState(payload.agent, "error");
      updateInspectorStage(payload.agent, { status: "error", ans: payload.message });
    } else {
      logLine(`[${payload.agent}] ${payload.message}`, "term-muted");
    }

    // Advance live execution flow stage and progress percentage
    const stageInfo = RECON_STAGES.find(s => s.id === payload.agent);
    if (stageInfo) {
      const state = payload.status === "completed" ? "done" : payload.status === "error" ? "error" : "running";
      setExecutionFlowProgress(stageInfo.percent, `[${stageInfo.name}] ${payload.message}`, stageInfo.id, stageInfo.index, state);
      RECON_STAGES.forEach(s => {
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
    // If job is no longer active in storage, stop reconnecting
    if (!localStorage.getItem("active_recon_job_id")) {
      return;
    }
    reconnectAttempts += 1;
    if (reconnectAttempts > 8) {
      logLine(`Recon telemetry connection stopped after multiple attempts.`, "term-warn");
      setScanningState(false);
      return;
    }
    const wait = Math.min(10000, 1000 * Math.pow(1.5, reconnectAttempts));
    logLine(`Connection interrupted. Reconnecting to telemetry stream...`, "term-muted");
    setTimeout(connect, wait);
  }

  // initial connect
  connect();
}

async function loadReport(jobId) {
  currentJobId = jobId;
  try {
    const res = await fetch(`${API_BASE}/api/recon/report/${jobId}`, {
      headers: authHeaders(),
    });
    if (!res.ok) {
      const err = await res.json().catch(() => ({ detail: `HTTP ${res.status}` }));
      throw new Error(err.detail || `Server responded ${res.status}`);
    }
    const data = await res.json();
    currentReport = data.report || {};
    renderReport(currentReport);
    reportActions.hidden = false;
    
    // Bind click handlers for export buttons dynamically
    const exportJsonBtn = document.getElementById("exportJsonBtn");
    const exportMdBtn = document.getElementById("exportMdBtn");
    const exportPdfBtn = document.getElementById("exportPdfBtn");
    const fullpageBtn = document.getElementById("fullpageReportToggleBtn");
    const openDedicatedBtn = document.getElementById("openDedicatedViewBtn");
    
    if (exportJsonBtn) {
      exportJsonBtn.onclick = () => exportJson(currentReport, currentJobId);
    }
    if (exportMdBtn) {
      exportMdBtn.onclick = () => exportMarkdown(currentReport, currentJobId);
    }
    if (exportPdfBtn) {
      exportPdfBtn.onclick = () => exportPdf(currentReport, currentJobId);
    }
    if (fullpageBtn) {
      fullpageBtn.onclick = () => toggleFullPageReport();
    }
    if (openDedicatedBtn) {
      openDedicatedBtn.href = `view.html?job_id=${encodeURIComponent(currentJobId)}`;
      openDedicatedBtn.style.display = "inline-flex";
    }

    if (window.CYVERION_FLOW) {
      const targetStr = getTargetString(currentReport);
      window.CYVERION_FLOW.markModuleComplete(1, {
        reconJobId: currentJobId,
        targetUrl: targetStr !== "N/A" ? targetStr : ""
      });
      window.CYVERION_FLOW.renderStepper(1, "#cyvModuleStepperHost");
      window.CYVERION_FLOW.showNextModuleBanner(
        "module1NextBanner",
        1,
        `Information Gathering complete for ${targetStr}. Proceed to Module 2 to scan source code and auto-fix vulnerabilities.`
      );
    }
    
    if (window.innerWidth < 1100) {
      reportPanel.scrollIntoView({ behavior: "smooth", block: "start" });
    }
  } catch (err) {
    logLine(`Could not load report: ${err.message}`, "term-err");
  }
}

function toggleFullPageReport(forceState = null) {
  const panel = document.getElementById("reportPanel");
  const btn = document.getElementById("fullpageReportToggleBtn");
  if (!panel) return;

  const willBeFull = forceState !== null ? forceState : !panel.classList.contains("is-fullpage");
  if (willBeFull) {
    panel.classList.add("is-fullpage");
    if (btn) btn.innerHTML = `<i class="fa-solid fa-compress me-1"></i> Exit Full Page`;
    document.body.style.overflow = "hidden";
  } else {
    panel.classList.remove("is-fullpage");
    if (btn) btn.innerHTML = `<i class="fa-solid fa-expand me-1"></i> Full Page Report`;
    document.body.style.overflow = "";
  }
}

// ESC key listener to exit full page report
window.addEventListener("keydown", (e) => {
  if (e.key === "Escape") {
    const panel = document.getElementById("reportPanel");
    if (panel && panel.classList.contains("is-fullpage")) {
      toggleFullPageReport(false);
    }
  }
});

// ===== Rendering helpers =====
// ===== Rendering helpers =====
function renderScorecard(s) {
  const ratingClass = s.risk_rating === "Good" ? "score-good" : s.risk_rating === "Needs Attention" ? "score-warn" : "score-bad";
  return `
    <div class="scorecard">
      <div class="scorecard-main ${ratingClass}">
        <div class="scorecard-number">${s.risk_score}</div>
        <div class="scorecard-label">/ 100 — ${escapeHtml(s.risk_rating)}</div>
      </div>
      <div class="scorecard-grid">
        <div class="scorecard-item"><span class="sc-num">${s.open_ports ?? 0}</span><span class="sc-label">Open Ports</span></div>
        <div class="scorecard-item ${s.high_risk_ports ? 'sev-critical-text' : ''}"><span class="sc-num">${s.high_risk_ports ?? 0}</span><span class="sc-label">High-Risk Ports</span></div>
        <div class="scorecard-item"><span class="sc-num">${s.subdomains_found ?? 0}</span><span class="sc-label">Subdomains (${s.subdomains_alive ?? 0} Alive)</span></div>
        <div class="scorecard-item"><span class="sc-num">${s.endpoints_found ?? 0}</span><span class="sc-label">Endpoints</span></div>
        <div class="scorecard-item sev-critical-text"><span class="sc-num">${s.cve_critical ?? 0}</span><span class="sc-label">Critical CVEs</span></div>
        <div class="scorecard-item sev-high-text"><span class="sc-num">${s.cve_high ?? 0}</span><span class="sc-label">High CVEs</span></div>
        <div class="scorecard-item"><span class="sc-num">${s.total_cves ?? 0}</span><span class="sc-label">Total CVEs</span></div>
        <div class="scorecard-item"><span class="sc-num" style="color: ${s.security_headers_grade === 'A' ? '#00ff84' : (s.security_headers_grade === 'B' ? '#00f3ff' : '#ff1744')}">${escapeHtml(s.security_headers_grade || "N/A")}</span><span class="sc-label">Security Headers</span></div>
        <div class="scorecard-item"><span class="sc-num" style="color: ${s.email_security_grade === 'A' ? '#00ff84' : (s.email_security_grade === 'B' ? '#00f3ff' : '#ff1744')}">${escapeHtml(s.email_security_grade || "N/A")}</span><span class="sc-label">Email Auth Grade</span></div>
        <div class="scorecard-item"><span class="sc-num">${s.session_or_jwt_cookies ?? 0}</span><span class="sc-label">Session/JWT Cookies</span></div>
        <div class="scorecard-item"><span class="sc-num">${s.missing_security_headers ?? 0}</span><span class="sc-label">Missing Headers</span></div>
        <div class="scorecard-item"><span class="sc-num">${s.waf_detected ? "Yes" : "No"}</span><span class="sc-label">WAF Protected</span></div>
      </div>
    </div>`;
}

function section(id, title, bodyHtml, openByDefault = true) {
  return `
    <div class="report-section ${openByDefault ? "open" : ""}" id="sec-${id}">
      <div class="report-section-head" onclick="document.getElementById('sec-${id}').classList.toggle('open')">
        <span>${title}</span>
        <span class="chevron">▶</span>
      </div>
      <div class="report-section-body">${bodyHtml}</div>
    </div>`;
}

function kvTable(obj) {
  if (!obj || typeof obj !== "object") return `<p class="section-note">No data.</p>`;
  const rows = Object.entries(obj)
    .filter(([k, v]) => v !== null && v !== undefined && !(Array.isArray(v) && v.length === 0))
    .map(([k, v]) => {
      let val = Array.isArray(v) ? v.join(", ") : (typeof v === "object" ? JSON.stringify(v) : v);
      return `<tr><td>${escapeHtml(k.replace(/_/g, ' '))}</td><td>${escapeHtml(val)}</td></tr>`;
    }).join("");
  return rows ? `<table class="kv-table">${rows}</table>` : `<p class="section-note">No data returned.</p>`;
}

function tagList(items, variantFn) {
  if (!items || !items.length) return `<p class="section-note">None found.</p>`;
  return `<div class="tag-list">${items.map(i => {
    const cls = variantFn ? variantFn(i) : "";
    return `<span class="tag ${cls}">${escapeHtml(typeof i === "object" ? JSON.stringify(i) : i)}</span>`;
  }).join("")}</div>`;
}

function miniTable(rows, columns) {
  if (!rows || !rows.length) return `<p class="section-note">None found.</p>`;
  const head = columns.map(c => `<th>${escapeHtml(c.label)}</th>`).join("");
  const body = rows.map(r => `<tr>${columns.map(c => `<td class="${c.cls ? c.cls(r) : ''}">${c.isHtml ? c.get(r) : escapeHtml(c.get(r))}</td>`).join("")}</tr>`).join("");
  return `<table class="mini-table"><thead><tr>${head}</tr></thead><tbody>${body}</tbody></table>`;
}

function linkList(items) {
  if (!items || !items.length) return `<p class="section-note">None found.</p>`;
  return `<ul class="link-list">${items.slice(0, 80).map(l =>
    `<li><a href="${escapeHtml(l)}" target="_blank" rel="noopener">${escapeHtml(l)}</a></li>`).join("")}</ul>`;
}

function rawToggle(id, content) {
  return `<span class="raw-toggle" onclick="const el=document.getElementById('${id}'); el.style.display = el.style.display==='none' ? 'block' : 'none';">▸ view raw</span>
          <div class="raw-block" id="${id}" style="display:none">${escapeHtml(content)}</div>`;
}

// ===== Main render =====
function renderReport(report) {
  let html = "";

  // 1. Executive summary scorecard (always first)
  if (report.executive_summary) {
    html += renderScorecard(report.executive_summary);
  }

  // 2. Target Summary & Network Infrastructure Profile
  if (report.target) {
    let body = kvTable(report.target);
    const infra = report.dns_whois?.infrastructure;
    if (infra) {
      body += `<h4 style="margin:14px 0 6px;color:var(--teal);font-size:11.5px;"><i class="fa-solid fa-server me-1"></i> Infrastructure &amp; Network Routing Profile</h4>`;
      body += kvTable({
        "Primary IPv4": infra.ip,
        "Reverse DNS (PTR)": infra.reverse_dns_ptr,
        "Autonomous System (ASN)": infra.asn,
        "Organization / ISP": infra.organization,
        "Hosting / Cloud Provider": infra.provider,
        "Geographic Location": `${infra.city || "Unknown"}, ${infra.country || "Global"}`,
        "Network Classification": infra.is_private ? "Private RFC 1918 / Intranet" : "Public Internet Host",
      });
    }
    html += section("target", "🎯 Target &amp; Infrastructure Profile", body, true);
  }

  // 3. Domain, DNS & WHOIS (Deep Grid)
  if (report.dns_whois) {
    const d = report.dns_whois;
    let body = "";
    
    // DNSSEC Status
    const dnssecStatus = d.dnssec_validated 
      ? `<span class="badge-pass"><i class="fa-solid fa-shield-halved me-1"></i> DNSSEC Validated &amp; Active</span>` 
      : `<span class="badge-warn"><i class="fa-solid fa-triangle-exclamation me-1"></i> Unsigned (No DNSSEC Records)</span>`;
    body += `<div style="display:flex; justify-content:space-between; align-items:center; margin-bottom:10px;">
      <h4 style="margin:0;color:var(--teal);font-size:11.5px;"><i class="fa-solid fa-globe me-1"></i> DNS Records &amp; Cryptographic Delegation</h4>
      ${dnssecStatus}
    </div>`;

    if (d.dns_records && Object.keys(d.dns_records).length) {
      const flattened = Object.entries(d.dns_records).flatMap(([type, vals]) => vals.map(v => ({ type, v })));
      body += miniTable(
        flattened,
        [
          { label: "Type", get: r => `<span class="dns-type-tag">${escapeHtml(r.type)}</span>`, isHtml: true },
          { label: "Value / Target", get: r => r.v }
        ]
      );
    } else {
      body += `<p class="section-note">No DNS records resolved.</p>`;
    }

    body += `<h4 style="margin:16px 0 6px;color:var(--teal);font-size:11.5px;"><i class="fa-solid fa-id-card me-1"></i> WHOIS Domain Registration Details</h4>`;
    body += d.whois && !d.whois.error ? kvTable(d.whois) : `<p class="section-note">WHOIS query unavailable: ${escapeHtml(d.whois?.error || "unknown")}.</p>`;
    html += section("dns", "🌐 Domain, DNS &amp; WHOIS Records", body);
  }

  // 4. Email Authentication & Anti-Spoofing (SPF / DMARC / DKIM)
  if (report.dns_whois?.email_security) {
    const em = report.dns_whois.email_security;
    let body = "";

    // Spoofing Verdict Banner
    if (em.email_spoofing_vulnerable) {
      body += `<div class="recon-alert-box alert-danger">
        <i class="fa-solid fa-triangle-exclamation" style="font-size:16px; margin-top:2px;"></i>
        <div>
          <strong>HIGH SPOOFING RISK IDENTIFIED:</strong> This domain is vulnerable to email spoofing and fraudulent CEO/brand impersonation because of missing or permissive SPF/DMARC policies. Attackers can forge emails from this domain that bypass standard email inbox filters.
        </div>
      </div>`;
    } else {
      body += `<div class="recon-alert-box alert-success">
        <i class="fa-solid fa-shield-check" style="font-size:16px; margin-top:2px;"></i>
        <div>
          <strong>EMAIL SPOOFING PROTECTED:</strong> Strict email authentication policies (SPF and DMARC enforcement) are active, significantly mitigating unauthorized sender spoofing.
        </div>
      </div>`;
    }

    body += `<div style="display:grid; grid-template-columns: 1fr 1fr; gap:12px; margin-bottom:12px;">
      <div style="background:rgba(255,255,255,0.02); padding:10px; border-radius:8px; border:1px solid rgba(255,255,255,0.06);">
        <div style="display:flex; justify-content:space-between; align-items:center; margin-bottom:6px;">
          <strong style="color:#00f3ff; font-size:12px;">SPF (Sender Policy Framework)</strong>
          <span class="${em.spf.status.includes('HARDFAIL') ? 'badge-pass' : (em.spf.status.includes('SOFTFAIL') ? 'badge-warn' : 'badge-fail')}">${escapeHtml(em.spf.status)}</span>
        </div>
        <div style="font-family:var(--font-mono); font-size:11px; color:#cbd5e1; word-break:break-all; margin-bottom:4px;">${escapeHtml(em.spf.record)}</div>
        <div style="font-size:10.5px; color:#94a3b8;">${escapeHtml(em.spf.security_assessment)}</div>
      </div>
      <div style="background:rgba(255,255,255,0.02); padding:10px; border-radius:8px; border:1px solid rgba(255,255,255,0.06);">
        <div style="display:flex; justify-content:space-between; align-items:center; margin-bottom:6px;">
          <strong style="color:#00f3ff; font-size:12px;">DMARC (Domain-based Auth)</strong>
          <span class="${em.dmarc.status.includes('ENFORCED') ? 'badge-pass' : (em.dmarc.status.includes('QUARANTINE') ? 'badge-warn' : 'badge-fail')}">${escapeHtml(em.dmarc.status)}</span>
        </div>
        <div style="font-family:var(--font-mono); font-size:11px; color:#cbd5e1; word-break:break-all; margin-bottom:4px;">${escapeHtml(em.dmarc.record)}</div>
        <div style="font-size:10.5px; color:#94a3b8;">Policy: <strong>${escapeHtml(em.dmarc.policy)}</strong> | Reports: ${escapeHtml(em.dmarc.aggregate_reports)}</div>
      </div>
    </div>`;

    if (em.dkim?.selectors_found && em.dkim.selectors_found.length) {
      body += `<h4 style="margin:10px 0 6px;color:var(--teal);font-size:11.5px;"><i class="fa-solid fa-key me-1"></i> Discovered DKIM Selectors</h4>`;
      body += miniTable(em.dkim.selectors_found, [
        { label: "Selector", get: r => r.selector },
        { label: "Public Key Record", get: r => r.record }
      ]);
    }

    html += section("emailsec", "✉️ Email Authentication &amp; Anti-Spoofing (SPF / DMARC / DKIM)", body);
  }

  // 5. Subdomain Attack Surface Mapping
  if (report.subdomains) {
    const s = report.subdomains;
    let body = `<div style="display:flex; justify-content:space-between; align-items:center; margin-bottom:10px;">
      <span class="section-note">${s.total_found} subdomain(s) discovered (${s.total_alive ?? s.resolved_with_ip?.length ?? 0} alive hosts responding).</span>
    </div>`;

    if (s.subdomains_deep && s.subdomains_deep.length) {
      body += miniTable(s.subdomains_deep, [
        { label: "Subdomain", get: r => r.subdomain },
        { label: "Resolved IP", get: r => r.ip || "—" },
        { 
          label: "Live Status", 
          get: r => r.alive ? `<span class="badge-alive"><i class="fa-solid fa-circle-check me-1"></i>ALIVE</span>` : `<span class="badge-dead">OFFLINE</span>`,
          isHtml: true 
        },
        { 
          label: "HTTP Status", 
          get: r => {
            const st = String(r.http_status);
            const cls = st.startsWith("2") ? "http-2xx" : (st.startsWith("3") ? "http-3xx" : (st.startsWith("4") ? "http-4xx" : "http-5xx"));
            return `<span class="badge-http ${cls}">${escapeHtml(st)}</span>`;
          },
          isHtml: true 
        },
        { label: "Server Banner", get: r => r.server || "—" },
        { label: "Page Title", get: r => r.title || "—" },
      ]);
    } else if (s.resolved_with_ip && s.resolved_with_ip.length) {
      body += `<h4 style="margin:14px 0 6px;color:var(--teal);font-size:11.5px;">Resolved Subdomains</h4>`;
      body += miniTable(s.resolved_with_ip, [{ label: "Subdomain", get: r => r.subdomain }, { label: "IP", get: r => r.ip }]);
    }
    
    body += `<h4 style="margin:14px 0 6px;color:var(--teal);font-size:11.5px;">All Discovered Subdomain Names</h4>`;
    body += tagList(s.subdomains);
    html += section("subs", "🧩 Subdomains &amp; Surface Attack Map", body);
  }

  // 6. Network Scan (Ports / Services / OS / Risk)
  if (report.network_scan) {
    const n = report.network_scan;
    let body = kvTable({
      "Scan Engine": n.engine,
      "Operating System Guess": n.os_guess,
      "Ports Probed": n.ports_scanned,
      "High-Risk Services Exposed": n.high_risk_ports_exposed ?? 0,
    });
    body += `<h4 style="margin:14px 0 6px;color:var(--teal);font-size:11.5px;"><i class="fa-solid fa-bolt me-1"></i> Open Ports &amp; Service Fingerprints</h4>`;
    body += miniTable(n.open_ports, [
      { label: "Port", get: r => r.port, cls: () => "port-open" },
      { label: "Protocol", get: r => (r.protocol || "tcp").toUpperCase() },
      { label: "Service", get: r => r.service || "unknown" },
      { 
        label: "Risk Level", 
        get: r => {
          const rk = (r.risk || "LOW").toUpperCase();
          const cls = rk === "CRITICAL" ? "sev-critical" : (rk === "HIGH" ? "sev-high" : (rk === "MEDIUM" ? "sev-medium" : "sev-low"));
          return `<span class="sev-badge ${cls}">${escapeHtml(rk)}</span>`;
        }, 
        isHtml: true 
      },
      { label: "Version / Banner", get: r => r.version_guess || r.banner || "—" },
      { label: "Security Context", get: r => r.risk_description || "Standard network port" },
    ]);
    if (n.raw_output) body += rawToggle("raw-nmap", n.raw_output);
    html += section("netscan", "🛰️ Network Scan (Ports / Services / OS Fingerprints)", body);
  }

  // 7. Web Recon & Application Security
  if (report.web_recon) {
    const w = report.web_recon;
    let body = kvTable({
      "HTTP Status": w.status_code,
      "Server Banner": w.server_banner,
      "WAF / CDN Detected": (w.waf_detected || []).join(", ") || "None detected",
    });

    // Allowed HTTP Methods
    if (w.http_methods) {
      const hm = w.http_methods;
      let methodsHtml = (hm.allowed_methods || []).map(m => `<span class="tag ${hm.dangerous_methods?.includes(m) ? 'tag-warn' : 'tag-teal'}">${escapeHtml(m)}</span>`).join(" ");
      if (hm.dangerous_methods && hm.dangerous_methods.length) {
        methodsHtml += ` <span class="badge-fail ms-2"><i class="fa-solid fa-triangle-exclamation me-1"></i> Dangerous HTTP Verbs Allowed: ${escapeHtml(hm.dangerous_methods.join(", "))}</span>`;
      }
      body += `<h4 style="margin:14px 0 6px;color:var(--teal);font-size:11.5px;"><i class="fa-solid fa-arrows-split-up-and-left me-1"></i> Allowed HTTP Methods (OPTIONS Probe)</h4><div>${methodsHtml}</div>`;
    }

    body += `<h4 style="margin:14px 0 6px;color:var(--teal);font-size:11.5px;"><i class="fa-solid fa-microchip me-1"></i> Discovered Technologies &amp; Frameworks</h4>${tagList(w.technologies, () => "tag-teal")}`;

    // Security Headers Audit Scorecard
    if (w.security_headers_audit) {
      const sha = w.security_headers_audit;
      const gradeClass = sha.grade === "A" ? "grade-a" : (sha.grade === "B" ? "grade-b" : (sha.grade === "C" ? "grade-c" : "grade-f"));
      body += `<div style="display:flex; justify-content:space-between; align-items:center; margin:16px 0 8px;">
        <h4 style="margin:0;color:var(--teal);font-size:11.5px;"><i class="fa-solid fa-shield-halved me-1"></i> Security Headers Compliance Scorecard</h4>
        <div style="display:flex; align-items:center; gap:8px;">
          <span style="font-size:11px; color:#94a3b8;">${sha.passed} Passed / ${sha.failed} Missing / ${sha.warnings} Warnings</span>
          <span class="grade-badge ${gradeClass}">GRADE ${sha.grade} (${sha.score}/100)</span>
        </div>
      </div>`;

      body += miniTable(sha.checks, [
        { label: "Security Header", get: r => `<strong>${escapeHtml(r.header)}</strong>`, isHtml: true },
        { 
          label: "Status", 
          get: r => {
            const cls = r.status === "PASS" ? "badge-pass" : (r.status === "WARN" ? "badge-warn" : "badge-fail");
            return `<span class="${cls}">${escapeHtml(r.status)}</span>`;
          }, 
          isHtml: true 
        },
        { label: "Detected Value", get: r => r.value },
        { label: "Security Recommendation", get: r => r.recommendation },
      ]);

      if (sha.information_leaks && sha.information_leaks.length) {
        body += `<div class="recon-alert-box alert-warning mt-2">
          <i class="fa-solid fa-eye me-1"></i>
          <div><strong>Server Information Leakage:</strong> ${sha.information_leaks.map(escapeHtml).join("; ")}</div>
        </div>`;
      }
    }

    // Cookie Security Breakdown
    body += `<h4 style="margin:16px 0 6px;color:var(--teal);font-size:11.5px;"><i class="fa-solid fa-cookie-bite me-1"></i> Cookie Security Analysis</h4>`;
    body += miniTable(w.cookies, [
      { label: "Cookie Name", get: r => r.name },
      { 
        label: "Type", 
        get: r => {
          const cls = r.type === "Session ID" ? "badge-session" : (r.type === "JWT" ? "badge-jwt" : (r.type === "CSRF Token" ? "badge-csrf" : ""));
          return `<span class="cookie-type-badge ${cls}">${escapeHtml(r.type)}</span>`;
        }, 
        isHtml: true 
      },
      { 
        label: "HttpOnly", 
        get: r => r.http_only ? `<span class="badge-pass">YES</span>` : `<span class="badge-fail">NO</span>`, 
        isHtml: true 
      },
      { 
        label: "Secure", 
        get: r => r.secure ? `<span class="badge-pass">YES</span>` : `<span class="badge-fail">NO</span>`, 
        isHtml: true 
      },
      { label: "SameSite", get: r => r.same_site || "Not set" },
      { label: "Scope / Max-Age", get: r => `${r.domain || "Host"} (${r.max_age || "Session"})` },
      { 
        label: "Security Audit Flags", 
        get: r => (r.security_flags && r.security_flags.length) ? `<span style="color:#ff859d;">${r.security_flags.map(escapeHtml).join("<br>")}</span>` : `<span style="color:#00ff84;">Optimal</span>`,
        isHtml: true 
      },
    ]);

    // SSL / TLS Cryptographic Inspection
    if (w.ssl_certificate) {
      const cert = w.ssl_certificate;
      body += `<h4 style="margin:16px 0 6px;color:var(--teal);font-size:11.5px;"><i class="fa-solid fa-lock me-1"></i> TLS / SSL Certificate Cryptographic Profile</h4>`;
      if (cert.expiring_soon) {
        body += `<div class="recon-alert-box alert-danger">
          <i class="fa-solid fa-triangle-exclamation"></i>
          <div><strong>Certificate Expiry Alert:</strong> This TLS certificate expires in <strong>${cert.days_until_expiry} days</strong> (${escapeHtml(cert.valid_until)}). Renew immediately to prevent site downtime and browser trust errors.</div>
        </div>`;
      }
      body += kvTable({
        "Common Name (CN)": cert.subject_cn,
        "Issuer Organization": cert.issuer_org,
        "Valid From": cert.valid_from,
        "Valid Until": `${cert.valid_until} (${cert.days_until_expiry} days remaining)`,
        "TLS Protocol Version": cert.tls_version,
        "Active Cipher Suite": cert.cipher_suite,
        "Cipher Encryption Bits": cert.cipher_bits,
        "SAN Domains Count": cert.san_count,
        "SAN Domain List": (cert.san_domains || []).join(", "),
      });
    }

    if (w.headers) body += rawToggle("raw-headers", JSON.stringify(w.headers, null, 2));
    html += section("webrecon", "🔐 Web Recon (Headers / Scorecard / Cookies / TLS / WAF)", body);
  }

  // 8. Endpoints & Attack Surface Discovery
  if (report.endpoints) {
    const e = report.endpoints;
    let body = `<p class="section-note">${e.total_endpoints} total attack surface endpoint(s) mapped.</p>`;

    // RFC 9116 security.txt
    if (e.security_txt?.found) {
      body += `<div class="recon-alert-box alert-success">
        <i class="fa-solid fa-file-shield"></i>
        <div>
          <strong>RFC 9116 Security Policy Found (${escapeHtml(e.security_txt.path)}):</strong><br>
          ${e.security_txt.contact ? `Contact: <code>${escapeHtml(e.security_txt.contact)}</code><br>` : ''}
          ${e.security_txt.policy ? `Policy: <a href="${escapeHtml(e.security_txt.policy)}" target="_blank" rel="noopener">${escapeHtml(e.security_txt.policy)}</a>` : ''}
        </div>
      </div>`;
    }

    // Sensitive Exposures
    if (e.sensitive_exposures && e.sensitive_exposures.length) {
      body += `<div class="recon-alert-box alert-danger">
        <i class="fa-solid fa-triangle-exclamation"></i>
        <div>
          <strong>CRITICAL CONFIGURATION EXPOSURE:</strong> ${e.sensitive_exposures.length} sensitive path(s) returned HTTP 200/300 responses!
          ${e.sensitive_exposures.map(s => `<code>${escapeHtml(s.path)}</code>`).join(", ")}
        </div>
      </div>`;
    }

    if (e.well_known_paths_present && e.well_known_paths_present.length) {
      body += `<h4 style="margin:14px 0 6px;color:var(--teal);font-size:11.5px;"><i class="fa-solid fa-folder-open me-1"></i> Sensitive &amp; Administrative Endpoints Discovered</h4>`;
      body += miniTable(e.well_known_paths_present, [
        { label: "Endpoint Path", get: r => `<code>${escapeHtml(r.path)}</code>`, isHtml: true },
        { label: "Category", get: r => r.category || "General" },
        { 
          label: "Status", 
          get: r => `<span class="badge-http ${String(r.status).startsWith('2') ? 'http-2xx' : 'http-3xx'}">${r.status}</span>`,
          isHtml: true 
        },
        { label: "Response Size", get: r => `${r.size_bytes} bytes` },
      ]);
    }

    if (e.forms_found && e.forms_found.length) {
      body += `<h4 style="margin:14px 0 6px;color:var(--teal);font-size:11.5px;"><i class="fa-solid fa-keyboard me-1"></i> Discovered Input Forms &amp; Submission Targets</h4>`;
      body += miniTable(e.forms_found, [
        { label: "Action URL", get: r => r.action },
        { label: "HTTP Method", get: r => r.method },
        { label: "Discovered Input Fields", get: r => (r.inputs || []).join(", ") || "None" },
      ]);
    }

    if (e.disclosed_via_robots_sitemap && e.disclosed_via_robots_sitemap.length) {
      body += `<h4 style="margin:14px 0 6px;color:var(--teal);font-size:11.5px;"><i class="fa-solid fa-robot me-1"></i> Disclosed via robots.txt / sitemap.xml</h4>`;
      body += miniTable(e.disclosed_via_robots_sitemap.slice(0, 35), [
        { label: "Source", get: r => r.source },
        { label: "Directive", get: r => r.directive },
        { label: "Disclosed Path", get: r => r.path },
      ]);
    }

    body += `<h4 style="margin:14px 0 6px;color:var(--teal);font-size:11.5px;"><i class="fa-solid fa-link me-1"></i> Crawled Homepage Hyperlinks (${(e.crawled_links || []).length})</h4>${linkList(e.crawled_links)}`;
    html += section("endpoints", "🕸️ Endpoints, Attack Surface &amp; Content Discovery", body);
  }

  // 9. CVE Vulnerability Intelligence
  if (report.cve_lookup) {
    const c = report.cve_lookup;
    let body = `<p class="section-note">${c.total_cves_found} CVE(s) correlated across ${c.software_checked} software component(s) against the authoritative NVD database.</p>`;
    if (c.findings && c.findings.length) {
      c.findings.forEach(f => {
        if (!f.cves.length) return;
        body += `<h4 style="margin:14px 0 6px;color:var(--teal);font-size:11.5px;">${escapeHtml(f.product)} ${escapeHtml(f.version)} <span class="section-note">(${escapeHtml(f.source)})</span></h4>`;
        body += `<table class="mini-table"><thead><tr><th>CVE ID</th><th>Severity</th><th>CVSS</th><th>Published</th><th>Vulnerability Description</th></tr></thead><tbody>`;
        f.cves.forEach(cv => {
          body += `<tr>
            <td><a href="${escapeHtml(cv.url)}" target="_blank" rel="noopener" style="color:var(--blue); font-weight:700;">${escapeHtml(cv.cve_id)}</a></td>
            <td><span class="sev-badge sev-${(cv.severity || 'unknown').toLowerCase()}">${escapeHtml(cv.severity)}</span></td>
            <td><strong>${cv.cvss_score ?? "—"}</strong></td>
            <td>${escapeHtml(cv.published)}</td>
            <td style="max-width:320px; font-size:11px;">${escapeHtml(cv.description)}</td>
          </tr>`;
        });
        body += `</tbody></table>`;
      });
    }
    if (!c.total_cves_found) {
      body += `<p class="section-note">No known CVEs identified for the detected software versions.</p>`;
    }
    if (c.software_detected && c.software_detected.length) {
      body += `<h4 style="margin:14px 0 6px;color:var(--teal);font-size:11.5px;">All Identified Software &amp; Banners</h4>`;
      body += miniTable(c.software_detected, [
        { label: "Product", get: r => r.product },
        { label: "Version", get: r => r.version || "—" },
        { label: "Source Evidence", get: r => r.source },
      ]);
    }
    html += section("cve", "🛡️ Vulnerability Intelligence (NVD CVE Correlation)", body, true);
  }

  // 10. OSINT Intelligence
  if (report.osint) {
    const o = report.osint;
    let body = "";
    if (o.github) {
      body += `<h4 style="margin:0 0 6px;color:var(--teal);font-size:11.5px;"><i class="fa-brands fa-github me-1"></i> GitHub Organization Profile</h4>`;
      body += o.github.found ? kvTable(o.github.org) : `<p class="section-note">${escapeHtml(o.github.note)}</p>`;
      if (o.github.public_members && o.github.public_members.length) {
        body += `<h4 style="margin:10px 0 6px;color:var(--teal);font-size:11.5px;">Public Organization Members</h4>`;
        body += miniTable(o.github.public_members, [
          { label: "Username", get: r => r.username },
          { label: "Profile", get: r => `<a href="${escapeHtml(r.profile)}" target="_blank" rel="noopener">${escapeHtml(r.profile)}</a>`, isHtml: true }
        ]);
      }
    }

    if (o.search_dorks) {
      body += `<h4 style="margin:16px 0 6px;color:var(--teal);font-size:11.5px;"><i class="fa-solid fa-magnifying-glass me-1"></i> Offensive Penetration Testing Search Dorks</h4>`;
      body += `<ul class="link-list">${Object.entries(o.search_dorks).map(([label, url]) =>
        `<li><strong>${escapeHtml(label.replace(/_/g, " ").toUpperCase())}</strong>: <a href="${escapeHtml(url)}" target="_blank" rel="noopener">Open Query ↗</a></li>`).join("")}</ul>`;
      body += `<p class="section-note">Generates ready-to-execute queries to uncover cloud storage leaks, exposed backups, leaked secrets, and administrative surfaces.</p>`;
    }

    if (o.email_pattern_examples && o.email_pattern_examples.length) {
      body += `<h4 style="margin:16px 0 6px;color:var(--teal);font-size:11.5px;"><i class="fa-solid fa-at me-1"></i> Enterprise Email Convention Analysis</h4>`;
      body += miniTable(o.email_pattern_examples, [
        { label: "Convention Pattern", get: r => `<code>${escapeHtml(r.pattern)}</code>`, isHtml: true },
        { label: "Structure", get: r => r.format },
        { label: "Industry Commonality", get: r => r.commonality },
      ]);
    }

    if (o.breach_check) {
      body += `<h4 style="margin:16px 0 6px;color:var(--teal);font-size:11.5px;"><i class="fa-solid fa-user-shield me-1"></i> Data Breach Exposure Intelligence</h4>${kvTable(o.breach_check)}`;
    }
    html += section("osint", "🕵️ OSINT — Company, Dorks &amp; Breach Intel", body);
  }

  reportBody.innerHTML = html || `<p class="empty-state">No data returned.</p>`;
}

// ===== Export helpers =====
let currentReport = null;
let currentJobId = null;

function exportJson(report, jobId) {
  if (!report) return;
  const blob = new Blob([JSON.stringify(report, null, 2)], { type: "application/json" });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = `VAPT_Report_${jobId}.json`;
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
  URL.revokeObjectURL(url);
}

function exportMarkdown(report, jobId) {
  if (!report) return;
  const md = generateReportMarkdown(report, jobId);
  const blob = new Blob([md], { type: "text/markdown" });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = `VAPT_Report_${jobId}.md`;
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
  URL.revokeObjectURL(url);
}

function getTargetString(report) {
  if (!report) return "N/A";
  const raw = report.target || report.base_url || report.url || "N/A";
  if (typeof raw === "object" && raw !== null) {
    return raw.url || raw.target || raw.domain || raw.host || JSON.stringify(raw);
  }
  return String(raw);
}

async function exportPdf(report, jobId) {
  if (!report && !jobId) {
    alert("No report data available to export.");
    return;
  }

  const exportPdfBtn = document.getElementById("exportPdfBtn");
  const originalText = exportPdfBtn ? exportPdfBtn.innerHTML : "";
  if (exportPdfBtn) {
    exportPdfBtn.disabled = true;
    exportPdfBtn.innerHTML = "⏳ Generating PDF...";
  }

  if (jobId) {
    try {
      const res = await fetch(`${API_BASE}/api/reports/${encodeURIComponent(jobId)}/pdf?mode=module1`, {
        headers: authHeaders()
      });
      if (res.ok) {
        const blob = await res.blob();
        const url = URL.createObjectURL(blob);
        const a = document.createElement("a");
        a.href = url;
        a.download = `CYVERION_Report_module1_${jobId}.pdf`;
        document.body.appendChild(a);
        a.click();
        document.body.removeChild(a);
        URL.revokeObjectURL(url);
        if (exportPdfBtn) {
          exportPdfBtn.disabled = false;
          exportPdfBtn.innerHTML = originalText;
        }
        return;
      }
    } catch (e) {
      console.warn("Server PDF fallback to html2pdf:", e);
    }
  }

  const tempDiv = document.createElement("div");
  tempDiv.id = "vapt-pdf-export-container";
  tempDiv.style.position = "fixed";
  tempDiv.style.left = "-9999px";
  tempDiv.style.top = "0";
  tempDiv.style.width = "800px";
  tempDiv.style.opacity = "0";
  tempDiv.style.background = "#ffffff";
  tempDiv.style.color = "#1e293b";
  tempDiv.style.boxSizing = "border-box";
  tempDiv.style.overflow = "visible";
  document.body.appendChild(tempDiv);
  
  tempDiv.innerHTML = generateVaptHtmlReport(report, jobId || "recon");

  const cleanup = () => {
    if (tempDiv && tempDiv.parentNode) {
      tempDiv.parentNode.removeChild(tempDiv);
    }
    if (exportPdfBtn) {
      exportPdfBtn.disabled = false;
      exportPdfBtn.innerHTML = originalText;
    }
  };

  const executePdfSave = () => {
    const opt = {
      margin:       [10, 10, 10, 10],
      filename:     `VAPT_Report_${jobId || 'recon'}.pdf`,
      image:        { type: 'jpeg', quality: 0.98 },
      html2canvas:  { 
        scale: 2, 
        useCORS: true, 
        letterRendering: true,
        scrollX: 0,
        scrollY: 0,
        x: 0,
        y: 0,
        windowWidth: 1000,
        backgroundColor: '#ffffff',
        onclone: (clonedDoc) => {
          const el = clonedDoc.getElementById('vapt-pdf-export-container');
          if (el) {
            el.style.position = 'absolute';
            el.style.left = '0';
            el.style.top = '0';
            el.style.opacity = '1';
            el.style.zIndex = '999999';
          }
        }
      },
      jsPDF:        { unit: 'mm', format: 'a4', orientation: 'portrait' },
      pagebreak:    { mode: ['avoid-all', 'css', 'legacy'] }
    };

    try {
      html2pdf().set(opt).from(tempDiv).save().then(() => {
        cleanup();
      }).catch(err => {
        console.error("PDF generation error:", err);
        alert("PDF export error: " + (err.message || err));
        cleanup();
      });
    } catch (err) {
      console.error("PDF execution exception:", err);
      alert("PDF execution failed: " + err.message);
      cleanup();
    }
  };

  if (typeof html2pdf === "undefined") {
    const script = document.createElement("script");
    script.src = "https://cdnjs.cloudflare.com/ajax/libs/html2pdf.js/0.10.1/html2pdf.bundle.min.js";
    script.onload = () => setTimeout(executePdfSave, 250);
    script.onerror = () => {
      alert("Failed to load PDF generation library from CDN.");
      cleanup();
    };
    document.head.appendChild(script);
  } else {
    setTimeout(executePdfSave, 250);
  }
}

function generateReportMarkdown(report, jobId) {
  const target = getTargetString(report);
  const riskScore = report.executive_summary?.risk_score ?? 100;
  const riskRating = report.executive_summary?.risk_rating || "HIGH";
  
  let md = `# CYVERION VAPT INCH-BY-INCH RECONNAISSANCE INTELLIGENCE REPORT\n\n`;
  md += `## 1. Report Metadata & Target Information\n\n`;
  md += `| Field | Details |\n`;
  md += `| :--- | :--- |\n`;
  md += `| Report ID | VAPT-${jobId.toUpperCase()} |\n`;
  md += `| Target Domain | ${target} |\n`;
  md += `| Primary IP | ${report.dns_whois?.primary_ip || "N/A"} |\n`;
  md += `| Reverse DNS (PTR) | ${report.dns_whois?.infrastructure?.reverse_dns_ptr || "N/A"} |\n`;
  md += `| Autonomous System (ASN) | ${report.dns_whois?.infrastructure?.asn || "N/A"} (${report.dns_whois?.infrastructure?.organization || "N/A"}) |\n`;
  md += `| Hosting / Cloud Provider | ${report.dns_whois?.infrastructure?.provider || "N/A"} |\n`;
  md += `| Assessment Type | Exhaustive Passive & Active Offensive Reconnaissance |\n`;
  md += `| Security Score | ${riskScore}/100 (${riskRating}) |\n`;
  md += `| Security Headers Grade | ${report.executive_summary?.security_headers_grade || "N/A"} |\n`;
  md += `| Email Auth Posture | ${report.dns_whois?.email_security?.email_security_grade || "N/A"} |\n`;
  md += `\n---\n\n`;
  
  md += `## 2. Executive Threat Scorecard\n\n`;
  md += `| Metric | Assessment Result |\n`;
  md += `| :--- | ---: |\n`;
  md += `| Subdomains Discovered | ${report.subdomains?.total_found ?? 0} (${report.subdomains?.total_alive ?? 0} alive) |\n`;
  md += `| Open Ports Identified | ${(report.network_scan?.open_ports || []).length} |\n`;
  md += `| High-Risk Ports Exposed | ${report.network_scan?.high_risk_ports_exposed ?? 0} |\n`;
  md += `| Mapped Attack Endpoints | ${report.endpoints?.total_endpoints ?? 0} |\n`;
  md += `| Critical Software CVEs | ${report.executive_summary?.cve_critical ?? 0} |\n`;
  md += `| High Software CVEs | ${report.executive_summary?.cve_high ?? 0} |\n`;
  md += `| Total NVD CVEs Matched | ${report.cve_lookup?.total_cves_found ?? 0} |\n`;
  md += `| Cookies Analyzed | ${(report.web_recon?.cookies || []).length} |\n`;
  md += `| Missing Security Headers | ${report.executive_summary?.missing_security_headers ?? 0} |\n`;
  md += `| WAF / CDN Protection | ${report.web_recon?.waf_detected?.length ? report.web_recon.waf_detected.join(", ") : "None Detected"} |\n`;
  md += `\n---\n\n`;

  // Email Security
  if (report.dns_whois?.email_security) {
    const em = report.dns_whois.email_security;
    md += `## 3. Email Authentication & Anti-Spoofing Audit (SPF / DMARC / DKIM)\n\n`;
    md += `* **Spoofing Vulnerability**: ${em.email_spoofing_vulnerable ? "HIGH RISK — VULNERABLE TO SPOOFING" : "PROTECTED"}\n`;
    md += `* **SPF Record**: \`${em.spf.record}\` (${em.spf.status})\n`;
    md += `* **DMARC Record**: \`${em.dmarc.record}\` (Policy: ${em.dmarc.policy})\n`;
    md += `* **DKIM Selectors Discovered**: ${em.dkim.selectors_found?.length ? em.dkim.selectors_found.map(s => s.selector).join(", ") : "None"}\n\n`;
    md += `\n---\n\n`;
  }

  // Security Headers
  if (report.web_recon?.security_headers_audit) {
    const sha = report.web_recon.security_headers_audit;
    md += `## 4. Security Headers Compliance Scorecard (Grade: ${sha.grade})\n\n`;
    md += `| Header | Status | Detected Value | Recommendation |\n`;
    md += `| :--- | :--- | :--- | :--- |\n`;
    (sha.checks || []).forEach(c => {
      md += `| **${c.header}** | ${c.status} | ${c.value} | ${c.recommendation} |\n`;
    });
    md += `\n---\n\n`;
  }

  // Network Ports
  md += `## 5. Network Service & Port Discovery\n\n`;
  md += `| Port | Protocol | Service | Risk | Version / Banner |\n`;
  md += `| :--- | :--- | :--- | :--- | :--- |\n`;
  if (report.network_scan?.open_ports && report.network_scan.open_ports.length) {
    report.network_scan.open_ports.forEach(p => {
      md += `| ${p.port} | ${(p.protocol || "tcp").toUpperCase()} | ${p.service || "unknown"} | ${p.risk || "LOW"} | ${p.version_guess || p.banner || "—"} |\n`;
    });
  } else {
    md += `| — | — | — | — | No open ports identified |\n`;
  }
  md += `\n---\n\n`;

  // Subdomains
  if (report.subdomains?.subdomains_deep && report.subdomains.subdomains_deep.length) {
    md += `## 6. Subdomain Attack Surface Mapping\n\n`;
    md += `| Subdomain | Resolved IP | Status | HTTP Code | Server | Title |\n`;
    md += `| :--- | :--- | :--- | :--- | :--- | :--- |\n`;
    report.subdomains.subdomains_deep.slice(0, 50).forEach(s => {
      md += `| ${s.subdomain} | ${s.ip || "—"} | ${s.alive ? "ALIVE" : "OFFLINE"} | ${s.http_status} | ${s.server || "—"} | ${s.title || "—"} |\n`;
    });
    md += `\n---\n\n`;
  }

  // CVE Matches
  if (report.cve_lookup?.findings && report.cve_lookup.findings.length) {
    md += `## 7. Vulnerability Intelligence (NVD CVE Matches)\n\n`;
    report.cve_lookup.findings.forEach(f => {
      if (!f.cves?.length) return;
      md += `### ${f.product} ${f.version} (${f.source})\n\n`;
      md += `| CVE ID | Severity | CVSS | Published | Description |\n`;
      md += `| :--- | :--- | :--- | :--- | :--- |\n`;
      f.cves.forEach(cv => {
        md += `| [${cv.cve_id}](${cv.url}) | ${cv.severity} | ${cv.cvss_score ?? "—"} | ${cv.published} | ${cv.description} |\n`;
      });
      md += `\n`;
    });
    md += `\n---\n\n`;
  }
  
  return md;
}

function generateVaptHtmlReport(report, jobId) {
  const target = getTargetString(report);
  const riskScore = report.executive_summary?.risk_score ?? 100;
  const riskRating = report.executive_summary?.risk_rating || "HIGH";
  
  return `
    <div class="pdf-report-root" style="font-family: 'Inter', 'Segoe UI', Arial, sans-serif; color: #1e293b; padding: 25px; background: #ffffff; box-sizing: border-box; width: 100%;">
      <style>
        .pdf-report-root, 
        .pdf-report-root p, 
        .pdf-report-root span, 
        .pdf-report-root td, 
        .pdf-report-root th, 
        .pdf-report-root h1, 
        .pdf-report-root h2, 
        .pdf-report-root h3, 
        .pdf-report-root div {
          color: #1e293b;
        }
        .pdf-report-root h1, 
        .pdf-report-root h2, 
        .pdf-report-root h3, 
        .pdf-report-root strong {
          color: #0f172a;
        }
        .pdf-report-root pre, 
        .pdf-report-root pre * {
          color: #38bdf8;
        }
        .pdf-report-root table, 
        .pdf-report-root tr, 
        .pdf-report-root td, 
        .pdf-report-root th {
          border-color: #cbd5e1;
        }
      </style>
      <div style="border-bottom: 2px solid #0f172a; padding-bottom: 15px; margin-bottom: 30px; display: flex; justify-content: space-between; align-items: center;">
        <div>
          <h1 style="margin: 0; font-size: 26px; color: #e11d48; font-weight: 800; letter-spacing: 0.5px;">CYVERION</h1>
          <p style="margin: 4px 0 0 0; font-size: 13px; font-weight: 700; text-transform: uppercase; color: #64748b; letter-spacing: 0.5px;">VAPT High-Level Tester Report</p>
        </div>
        <div style="text-align: right;">
          <p style="margin: 0; font-size: 12px; color: #475569;">Report ID: <strong>VAPT-${jobId.toUpperCase()}</strong></p>
          <p style="margin: 4px 0 0 0; font-size: 11px; color: #94a3b8;">Generated: ${new Date().toLocaleString()}</p>
        </div>
      </div>

      <div style="margin-bottom: 30px;">
        <h2 style="font-size: 15px; border-left: 4px solid #e11d48; padding-left: 8px; margin-bottom: 12px; color: #0f172a; text-transform: uppercase; font-weight: 700;">1. Report Information</h2>
        <table style="width: 100%; border-collapse: collapse; font-size: 12.5px;">
          <tr style="border-bottom: 1px solid #e2e8f0;">
            <td style="padding: 7px; font-weight: 600; width: 30%; background: #f8fafc; color: #475569;">Report ID</td>
            <td style="padding: 7px; color: #1e293b; font-family: monospace;">VAPT-${jobId.toUpperCase()}</td>
          </tr>
          <tr style="border-bottom: 1px solid #e2e8f0;">
            <td style="padding: 7px; font-weight: 600; background: #f8fafc; color: #475569;">Target URL/Domain</td>
            <td style="padding: 7px; color: #1e293b; font-family: monospace;">${escapeHtml(target)}</td>
          </tr>
          <tr style="border-bottom: 1px solid #e2e8f0;">
            <td style="padding: 7px; font-weight: 600; background: #f8fafc; color: #475569;">Assessment Type</td>
            <td style="padding: 7px; color: #1e293b;">Vulnerability Assessment / Penetration Testing</td>
          </tr>
          <tr style="border-bottom: 1px solid #e2e8f0;">
            <td style="padding: 7px; font-weight: 600; background: #f8fafc; color: #475569;">Testing Status</td>
            <td style="padding: 7px; font-weight: 700; color: #10b981;">Completed</td>
          </tr>
          <tr style="border-bottom: 1px solid #e2e8f0;">
            <td style="padding: 7px; font-weight: 600; background: #f8fafc; color: #475569;">Tester Team</td>
            <td style="padding: 7px; color: #1e293b;">Cyverion Automated Security Core</td>
          </tr>
          <tr style="border-bottom: 1px solid #e2e8f0;">
            <td style="padding: 7px; font-weight: 600; background: #f8fafc; color: #475569;">Time Zone</td>
            <td style="padding: 7px; color: #1e293b;">IST (UTC+05:30)</td>
          </tr>
        </table>
      </div>

      <div style="margin-bottom: 30px; page-break-inside: avoid;">
        <h2 style="font-size: 15px; border-left: 4px solid #e11d48; padding-left: 8px; margin-bottom: 12px; color: #0f172a; text-transform: uppercase; font-weight: 700;">2. Executive Summary</h2>
        <p style="font-size: 13px; line-height: 1.55; margin: 0 0 15px 0; color: #334155;">
          A security vulnerability assessment was completed against the target **${escapeHtml(target)}**. 
          This high-level summary encapsulates subdomain intelligence, service mapping, open ports detection, and correlated common vulnerabilities and exposures (CVEs).
        </p>
        
        <div style="display: flex; gap: 15px; margin-bottom: 15px;">
          <div style="flex: 1; border: 1px solid #e2e8f0; border-radius: 6px; padding: 12px; text-align: center; background: #fffcfc; border-left: 4px solid #e11d48;">
            <p style="margin: 0; font-size: 10.5px; text-transform: uppercase; font-weight: 600; color: #64748b;">Risk Rating</p>
            <h3 style="margin: 4px 0 0 0; font-size: 20px; font-weight: 800; color: ${riskRating === 'Good' ? '#10b981' : (riskRating === 'Needs Attention' ? '#f59e0b' : '#e11d48')};">${escapeHtml(riskRating)}</h3>
          </div>
          <div style="flex: 1; border: 1px solid #e2e8f0; border-radius: 6px; padding: 12px; text-align: center; background: #f8fafc;">
            <p style="margin: 0; font-size: 10.5px; text-transform: uppercase; font-weight: 600; color: #64748b;">Risk Score</p>
            <h3 style="margin: 4px 0 0 0; font-size: 20px; font-weight: 800; color: #0f172a;">${riskScore} / 100</h3>
          </div>
        </div>

        <table style="width: 100%; border-collapse: collapse; font-size: 12.5px;">
          <thead>
            <tr style="background: #f1f5f9; border-bottom: 2px solid #cbd5e1; text-align: left;">
              <th style="padding: 7px; font-weight: 600; color: #475569;">Assessment Metric</th>
              <th style="padding: 7px; font-weight: 600; color: #475569; text-align: right;">Result</th>
            </tr>
          </thead>
          <tbody>
            <tr style="border-bottom: 1px solid #e2e8f0;">
              <td style="padding: 7px; color: #334155;">Subdomains Discovered</td>
              <td style="padding: 7px; color: #1e293b; text-align: right; font-weight: 600;">${report.subdomains?.total_found ?? 0}</td>
            </tr>
            <tr style="border-bottom: 1px solid #e2e8f0;">
              <td style="padding: 7px; color: #334155;">Open Ports Identified</td>
              <td style="padding: 7px; color: #1e293b; text-align: right; font-weight: 600;">${(report.network_scan?.open_ports || []).length}</td>
            </tr>
            <tr style="border-bottom: 1px solid #e2e8f0;">
              <td style="padding: 7px; color: #334155;">Total Vulnerabilities Found</td>
              <td style="padding: 7px; color: #e11d48; text-align: right; font-weight: 600;">${(report.findings || []).length}</td>
            </tr>
            <tr style="border-bottom: 1px solid #e2e8f0;">
              <td style="padding: 7px; color: #64748b; padding-left: 20px; font-size: 11.5px;">Critical Severity</td>
              <td style="padding: 7px; color: #e11d48; text-align: right; font-weight: 600; font-size: 11.5px;">${report.executive_summary?.severity_counts?.critical ?? report.executive_summary?.cve_critical ?? 0}</td>
            </tr>
            <tr style="border-bottom: 1px solid #e2e8f0;">
              <td style="padding: 7px; color: #64748b; padding-left: 20px; font-size: 11.5px;">High Severity</td>
              <td style="padding: 7px; color: #f59e0b; text-align: right; font-weight: 600; font-size: 11.5px;">${report.executive_summary?.severity_counts?.high ?? report.executive_summary?.cve_high ?? 0}</td>
            </tr>
            <tr style="border-bottom: 1px solid #e2e8f0;">
              <td style="padding: 7px; color: #64748b; padding-left: 20px; font-size: 11.5px;">Medium Severity</td>
              <td style="padding: 7px; color: #334155; text-align: right; font-weight: 600; font-size: 11.5px;">${report.executive_summary?.severity_counts?.medium ?? 0}</td>
            </tr>
            <tr style="border-bottom: 1px solid #e2e8f0;">
              <td style="padding: 7px; color: #64748b; padding-left: 20px; font-size: 11.5px;">Low Severity</td>
              <td style="padding: 7px; color: #64748b; text-align: right; font-weight: 600; font-size: 11.5px;">${report.executive_summary?.severity_counts?.low ?? 0}</td>
            </tr>
          </tbody>
        </table>
      </div>

      <div style="margin-bottom: 30px; page-break-inside: avoid;">
        <h2 style="font-size: 15px; border-left: 4px solid #e11d48; padding-left: 8px; margin-bottom: 12px; color: #0f172a; text-transform: uppercase; font-weight: 700;">3. Scope &amp; Tech Stack</h2>
        <table style="width: 100%; border-collapse: collapse; font-size: 12.5px;">
          <tr style="border-bottom: 1px solid #e2e8f0;">
            <td style="padding: 7px; font-weight: 600; width: 30%; background: #f8fafc; color: #475569;">Web Server</td>
            <td style="padding: 7px; color: #1e293b;">${escapeHtml(report.web_recon?.server_banner || "N/A")}</td>
          </tr>
          <tr style="border-bottom: 1px solid #e2e8f0;">
            <td style="padding: 7px; font-weight: 600; background: #f8fafc; color: #475569;">Technologies</td>
            <td style="padding: 7px; color: #1e293b;">${escapeHtml((report.web_recon?.technologies || []).join(", ") || "N/A")}</td>
          </tr>
          <tr style="border-bottom: 1px solid #e2e8f0;">
            <td style="padding: 7px; font-weight: 600; background: #f8fafc; color: #475569;">WAF/CDN</td>
            <td style="padding: 7px; color: #1e293b;">${escapeHtml((report.web_recon?.waf_detected || []).join(", ") || "None Detected")}</td>
          </tr>
        </table>
      </div>

      <div style="margin-bottom: 30px;">
        <h2 style="font-size: 15px; border-left: 4px solid #e11d48; padding-left: 8px; margin-bottom: 12px; color: #0f172a; text-transform: uppercase; font-weight: 700;">4. Port Discovery &amp; Services</h2>
        <table style="width: 100%; border-collapse: collapse; font-size: 12.5px; text-align: left;">
          <thead>
            <tr style="background: #f1f5f9; border-bottom: 2px solid #cbd5e1;">
              <th style="padding: 7px; font-weight: 600; color: #475569;">Port</th>
              <th style="padding: 7px; font-weight: 600; color: #475569;">Service</th>
              <th style="padding: 7px; font-weight: 600; color: #475569;">Version Guess / Banner</th>
            </tr>
          </thead>
          <tbody>
            ${(report.network_scan?.open_ports || []).map(p => `
              <tr style="border-bottom: 1px solid #e2e8f0;">
                <td style="padding: 7px; color: #0284c7; font-weight: 700; font-family: monospace;">${escapeHtml(p.port)}</td>
                <td style="padding: 7px; color: #1e293b;">${escapeHtml(p.service || p.protocol || "N/A")}</td>
                <td style="padding: 7px; color: #475569; font-family: monospace; font-size: 11.5px;">${escapeHtml(p.version_guess || p.banner || "—")}</td>
              </tr>
            `).join("") || `<tr><td colspan="3" style="padding: 10px; text-align: center; color: #64748b; font-style: italic;">No open ports identified.</td></tr>`}
          </tbody>
        </table>
      </div>

      <div style="page-break-before: always;"></div>

      <div style="margin-bottom: 30px;">
        <h2 style="font-size: 15px; border-left: 4px solid #e11d48; padding-left: 8px; margin-bottom: 15px; color: #0f172a; text-transform: uppercase; font-weight: 700;">5. Detailed Findings Report</h2>
        
        ${(report.findings || []).map((f, i) => {
          const sev = (f.severity || "info").toLowerCase();
          const sevColor = sev === 'critical' ? '#e11d48' : (sev === 'high' ? '#f59e0b' : (sev === 'medium' ? '#3b82f6' : '#64748b'));
          const bg = sev === 'critical' ? '#fff1f2' : (sev === 'high' ? '#fffbeb' : '#f8fafc');
          
          let evidenceText = "";
          if (f.evidence) {
            evidenceText = typeof f.evidence === 'string' ? f.evidence : (f.evidence.code_snippet || f.evidence.request || JSON.stringify(f.evidence, null, 2));
          }
          
          return `
            <div style="border: 1px solid #e2e8f0; border-radius: 6px; margin-bottom: 20px; page-break-inside: avoid; background: ${bg}; overflow: hidden;">
              <div style="display: flex; justify-content: space-between; align-items: center; padding: 10px 15px; border-bottom: 1px solid #e2e8f0; background: #fff;">
                <span style="font-weight: 700; font-size: 13.5px; color: #0f172a;">VAPT-${String(i+1).padStart(3, '0')} — ${escapeHtml(f.title)}</span>
                <span style="background: ${sevColor}; color: #fff; font-size: 10.5px; font-weight: 700; text-transform: uppercase; padding: 2px 7px; border-radius: 3px; font-family: monospace;">${escapeHtml(sev)}</span>
              </div>
              <div style="padding: 15px; font-size: 12.5px;">
                <table style="width: 100%; border-collapse: collapse; margin-bottom: 10px; font-size: 11.5px;">
                  <tr style="border-bottom: 1px dashed #cbd5e1;">
                    <td style="padding: 4px 0; font-weight: 600; width: 25%; color: #64748b;">Classification / CWE</td>
                    <td style="padding: 4px 0; color: #1e293b; font-family: monospace;">${escapeHtml(f.cwe || "N/A")}</td>
                  </tr>
                  <tr style="border-bottom: 1px dashed #cbd5e1;">
                    <td style="padding: 4px 0; font-weight: 600; color: #64748b;">Endpoint / File Location</td>
                    <td style="padding: 4px 0; color: #1e293b; font-family: monospace; word-break: break-all;">${escapeHtml(f.url || f.file_path || "N/A")}${f.line ? ` (Line ${f.line})` : ''}</td>
                  </tr>
                  ${f.param ? `
                    <tr style="border-bottom: 1px dashed #cbd5e1;">
                      <td style="padding: 4px 0; font-weight: 600; color: #64748b;">Parameter</td>
                      <td style="padding: 4px 0; color: #1e293b; font-family: monospace;">${escapeHtml(f.param)}</td>
                    </tr>
                  ` : ''}
                  <tr style="border-bottom: 1px dashed #cbd5e1;">
                    <td style="padding: 4px 0; font-weight: 600; color: #64748b;">Status</td>
                    <td style="padding: 4px 0; font-weight: 700; color: ${f.is_fixed ? '#10b981' : '#e11d48'};">${f.is_fixed ? '✓ Remediation Confirmed' : '⚠ Active'}</td>
                  </tr>
                </table>

                <p style="margin: 0 0 5px 0; font-weight: 600; color: #475569;">Description</p>
                <p style="margin: 0 0 12px 0; line-height: 1.5; color: #334155;">${escapeHtml(f.description || "No description provided.")}</p>

                ${evidenceText ? `
                  <p style="margin: 0 0 4px 0; font-weight: 600; color: #475569;">Evidence</p>
                  <pre style="margin: 0 0 12px 0; padding: 8px; background: #0f172a; color: #38bdf8; border-radius: 4px; font-family: monospace; font-size: 11px; overflow-x: auto; white-space: pre-wrap; line-height: 1.4;">${escapeHtml(evidenceText)}</pre>
                ` : ''}

                <p style="margin: 0 0 4px 0; font-weight: 600; color: #475569;">Recommendation</p>
                <p style="margin: 0; line-height: 1.5; color: #334155; font-weight: 500; border-left: 2px solid #10b981; padding-left: 6px;">${escapeHtml(f.recommendation || "Implement secure parameterization/encoding controls.")}</p>

                ${f.suggested_fix ? `
                  <p style="margin: 12px 0 4px 0; font-weight: 600; color: #475569;">Suggested Secure Patch</p>
                  <pre style="margin: 0; padding: 8px; background: #f1f5f9; color: #0f172a; border-radius: 4px; font-family: monospace; font-size: 11.5px; border: 1px dashed #cbd5e1; overflow-x: auto; white-space: pre-wrap; line-height: 1.4;">${escapeHtml(f.suggested_fix)}</pre>
                ` : ''}
              </div>
            </div>
          `;
        }).join("") || `<p style="text-align: center; color: #64748b; font-style: italic; padding: 15px;">No findings recorded for this scan.</p>`}
      </div>

      <div style="margin-top: 40px; border-top: 1px solid #cbd5e1; padding-top: 15px; page-break-inside: avoid;">
        <table style="width: 100%; border-collapse: collapse; font-size: 11px; color: #64748b;">
          <tr>
            <td style="width: 50%;">
              <p style="margin: 0 0 2px 0;">Report Version: <strong>1.0 (Confidential)</strong></p>
              <p style="margin: 0;">System ID: <strong>CY-${jobId.toUpperCase()}</strong></p>
            </td>
            <td style="text-align: right; width: 50%;">
              <p style="margin: 0 0 2px 0; font-weight: 600; color: #475569;">Cyverion Automated Platform</p>
              <p style="margin: 0;">Testing completed successfully.</p>
            </td>
          </tr>
        </table>
      </div>
    </div>
  `;
}
