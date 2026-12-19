/* ==========================================================================
   CYVERION — Modules 5–8 Step-by-Step Delivery Pipeline Controller
   Module 5: CI/CD -> Module 6: Build -> Module 7: Test -> Module 8: Deployed
   ========================================================================== */
(function () {
  const API_BASE = "";
  const AUTH_TOKEN = sessionStorage.getItem("authToken") || localStorage.getItem("authToken");
  const LOGGED_IN = (sessionStorage.getItem("loggedIn") === "true" || localStorage.getItem("loggedIn") === "true") && AUTH_TOKEN;

  if (!LOGGED_IN) {
    window.location.href = "login.html";
    return;
  }

  function authHeaders() {
    return AUTH_TOKEN ? { Authorization: `Bearer ${AUTH_TOKEN}` } : {};
  }

  function escapeHtml(str) {
    const d = document.createElement("div");
    d.textContent = str == null ? "" : String(str);
    return d.innerHTML;
  }

  const terminal = document.getElementById("pipelineTerminalScreen");
  function logLine(msg, level = "info") {
    if (!terminal) return;
    const ts = new Date().toLocaleTimeString([], { hour12: false });
    const row = document.createElement("div");
    row.className = "log-row";
    row.innerHTML = `<span class="log-ts">[${ts}]</span><span class="log-${level}">${escapeHtml(msg)}</span>`;
    terminal.appendChild(row);
    terminal.scrollTop = terminal.scrollHeight;
  }

  const urlParams = new URLSearchParams(window.location.search);
  const flowState = window.CYVERION_FLOW ? window.CYVERION_FLOW.getState() : {};
  let activeJobId = urlParams.get("job_id") || flowState.module2JobId || sessionStorage.getItem("lastJobId") || "";
  let activeStep = Number(urlParams.get("step") || "5");
  let repoName = urlParams.get("repo") || flowState.repoName || localStorage.getItem("github_repo_name") || "cyverion-project";
  let branchName = urlParams.get("branch") || flowState.branch || "main";
  let repoWebUrl = flowState.repoWebUrl || "";
  let commitSha = flowState.commitSha || "";
  let uploadId = flowState.uploadId || "";

  const chipJobId = document.getElementById("chipJobId");
  const chipRepo = document.getElementById("chipRepo");
  const chipBranch = document.getElementById("chipBranch");
  const statusDot = document.getElementById("statusDot");
  const statusLabel = document.getElementById("statusLabel");
  const fallbackUploadBox = document.getElementById("fallbackUploadBox");
  const fallbackFolderInput = document.getElementById("fallbackFolderInput");
  const fallbackPickBtn = document.getElementById("fallbackPickBtn");
  const autoRunAllBtn = document.getElementById("autoRunAllBtn");
  const clearTerminalBtn = document.getElementById("clearTerminalBtn");
  const logoutLink = document.getElementById("logoutLink");
  const adminLink = document.getElementById("adminLink");

  const userRole = (sessionStorage.getItem("userRole") || localStorage.getItem("userRole") || "").toLowerCase();
  if (adminLink && (userRole === "admin" || userRole === "administrator")) {
    adminLink.style.display = "inline-block";
  }

  if (logoutLink) {
    logoutLink.addEventListener("click", (e) => {
      e.preventDefault();
      sessionStorage.clear();
      window.location.href = "login.html";
    });
  }

  if (clearTerminalBtn && terminal) {
    clearTerminalBtn.addEventListener("click", () => { terminal.innerHTML = ""; });
  }

  function updateHeaderChips() {
    if (chipJobId) chipJobId.textContent = activeJobId ? `Job: ${activeJobId}` : "Job: None";
    if (chipRepo) chipRepo.textContent = `Repo: ${repoName}`;
    if (chipBranch) chipBranch.textContent = `Branch: ${branchName}`;
    if (!activeJobId && fallbackUploadBox) {
      fallbackUploadBox.style.display = "block";
    } else if (fallbackUploadBox) {
      fallbackUploadBox.style.display = "none";
    }
  }

  function setTopStatus(state, text) {
    if (statusDot) statusDot.className = `status-dot ${state}`;
    if (statusLabel) statusLabel.textContent = text;
  }

  function setCardState(modNum, state, badgeText) {
    const card = document.getElementById(`cardMod${modNum}`);
    const badge = document.getElementById(`badgeMod${modNum}`);
    if (card) {
      card.classList.remove("is-active", "is-done", "is-error");
      if (state === "running" || state === "active") card.classList.add("is-active");
      else if (state === "done") card.classList.add("is-done");
      else if (state === "failed") card.classList.add("is-error");
    }
    if (badge) {
      badge.className = `stage-badge ${state === "active" ? "" : state}`;
      badge.textContent = badgeText || state.toUpperCase();
    }
  }

  function focusModuleCard(modNum) {
    activeStep = modNum;
    if (window.CYVERION_FLOW) {
      window.CYVERION_FLOW.renderStepper(modNum, "#cyvModuleStepperHost");
    }
    const btn = document.getElementById(`btnRunMod${modNum}`);
    if (btn) btn.disabled = false;
    setCardState(modNum, "active", "READY");
    const card = document.getElementById(`cardMod${modNum}`);
    if (card) card.scrollIntoView({ behavior: "smooth", block: "nearest" });
  }

  function buildPayload() {
    return {
      upload_id: uploadId || null,
      repo_name: repoName,
      repo_web_url: repoWebUrl,
      branch: branchName,
      commit_sha: commitSha,
      token: localStorage.getItem("github_token") || sessionStorage.getItem("github_token") || null,
    };
  }

  async function callStageApi(modNum, endpoint) {
    if (!activeJobId) {
      logLine("No active project job ID. Upload a folder or finish Module 2 first.", "err");
      alert("Please upload a project folder (or run Module 2) before executing Modules 5–8.");
      return null;
    }

    const runBtn = document.getElementById(`btnRunMod${modNum}`);
    if (runBtn) runBtn.disabled = true;
    setCardState(modNum, "running", "RUNNING...");
    setTopStatus("running", `Executing Module ${modNum}...`);

    try {
      const res = await fetch(`${API_BASE}/api/pipeline/${encodeURIComponent(activeJobId)}/${endpoint}`, {
        method: "POST",
        headers: { "Content-Type": "application/json", ...authHeaders() },
        body: JSON.stringify(buildPayload()),
      });
      const data = await res.json().catch(() => ({ detail: `HTTP ${res.status}` }));
      if (!res.ok) {
        throw new Error(data.detail || `Server responded ${res.status}`);
      }

      if (Array.isArray(data.logs)) {
        data.logs.forEach((l) => logLine(l, data.success ? "ok" : "warn"));
      }

      const ok = Boolean(data.success);
      setCardState(modNum, ok ? "done" : "failed", ok ? "COMPLETED ✓" : "FAILED");
      setTopStatus(ok ? "done" : "error", ok ? `Module ${modNum} complete` : `Module ${modNum} failed`);

      if (ok && window.CYVERION_FLOW) {
        window.CYVERION_FLOW.markModuleComplete(modNum, { module2JobId: activeJobId, repoName, branch: branchName });
        window.CYVERION_FLOW.renderStepper(modNum, "#cyvModuleStepperHost");
      }

      return data;
    } catch (err) {
      logLine(`[Module ${modNum} Error] ${err.message}`, "err");
      setCardState(modNum, "failed", "ERROR");
      setTopStatus("error", `Module ${modNum} error`);
      if (runBtn) runBtn.disabled = false;
      return null;
    }
  }

  // Module 5: CI/CD
  async function runModule5() {
    logLine("▶ Starting Module 5: CI/CD Workflow Generation & GitHub Actions Check...", "cmd");
    const data = await callStageApi(5, "cicd");
    if (!data) return false;

    const resBox = document.getElementById("resMod5");
    if (resBox) {
      resBox.style.display = "block";
      resBox.textContent = `Stack: ${data.stack} | Workflow: ${data.workflow_file} | Duration: ${data.duration_ms}ms\n\n${(data.workflow_yaml || "").slice(0, 750)}`;
    }
    const nextBtn = document.getElementById("btnNextMod5");
    if (nextBtn) nextBtn.style.display = "inline-flex";
    const btn6 = document.getElementById("btnRunMod6");
    if (btn6) btn6.disabled = false;
    return Boolean(data.success);
  }

  // Module 6: Build
  async function runModule6() {
    logLine("▶ Starting Module 6: Real Build & Artifact Packaging...", "cmd");
    const data = await callStageApi(6, "build");
    if (!data) return false;

    const resBox = document.getElementById("resMod6");
    const art = (data.artifacts && data.artifacts[0]) || {};
    if (resBox) {
      resBox.style.display = "block";
      resBox.textContent = `Status: ${data.status.toUpperCase()} | Stack: ${data.stack} | Duration: ${data.duration_ms}ms\nArtifact: ${art.name || "bundle"} (${art.files_included || 0} files, ${art.size_bytes || 0} bytes)\nSHA-256: ${art.sha256 || "N/A"}`;
    }
    const nextBtn = document.getElementById("btnNextMod6");
    if (nextBtn) nextBtn.style.display = "inline-flex";
    const btn7 = document.getElementById("btnRunMod7");
    if (btn7) btn7.disabled = false;
    return Boolean(data.success);
  }

  // Module 7: Test
  async function runModule7() {
    logLine("▶ Starting Module 7: Automated Tests & Security Regression Gate...", "cmd");
    const data = await callStageApi(7, "test");
    if (!data) return false;

    const resBox = document.getElementById("resMod7");
    if (resBox) {
      resBox.style.display = "block";
      resBox.textContent = `Tests Passed: ${data.tests_passed}/${data.tests_run} | Failed: ${data.tests_failed}\nSecurity Regression Gate: ${data.security_gate} (Residual High/Crit: ${data.residual_high_critical})\nDuration: ${data.duration_ms}ms`;
    }
    const nextBtn = document.getElementById("btnNextMod7");
    if (nextBtn) nextBtn.style.display = "inline-flex";
    const btn8 = document.getElementById("btnRunMod8");
    if (btn8) btn8.disabled = false;
    return Boolean(data.success);
  }

  // Module 8: Deploy
  async function runModule8() {
    logLine("▶ Starting Module 8: Production Release & Live Deployment...", "cmd");
    const data = await callStageApi(8, "deploy");
    if (!data) return false;

    const resBox = document.getElementById("resMod8");
    if (resBox) {
      resBox.style.display = "block";
      resBox.textContent = `🚀 DEPLOYMENT LIVE (${data.deployment_id})\nRelease Tag: ${data.release_tag} | Files Deployed: ${data.files_deployed}\nSHA-256: ${data.release_sha256}\nLive URL: ${window.location.origin}${data.deploy_url}`;
    }
    const openBtn = document.getElementById("btnOpenDeployed");
    if (openBtn && data.deploy_url) {
      openBtn.href = data.deploy_url;
      openBtn.style.display = "inline-flex";
    }
    const dlBtn = document.getElementById("btnDownloadRelease");
    if (dlBtn && data.download_release_url) {
      dlBtn.href = `${data.download_release_url}?token=${encodeURIComponent(AUTH_TOKEN || "")}`;
      dlBtn.style.display = "inline-flex";
    }
    return Boolean(data.success);
  }

  // Wire Run buttons
  document.getElementById("btnRunMod5")?.addEventListener("click", runModule5);
  document.getElementById("btnRunMod6")?.addEventListener("click", runModule6);
  document.getElementById("btnRunMod7")?.addEventListener("click", runModule7);
  document.getElementById("btnRunMod8")?.addEventListener("click", runModule8);

  // Wire Next buttons (user clicks Next to advance module-by-module)
  document.getElementById("btnNextMod5")?.addEventListener("click", () => {
    logLine("User clicked Next → Advancing to Module 6 (Build).", "info");
    focusModuleCard(6);
  });
  document.getElementById("btnNextMod6")?.addEventListener("click", () => {
    logLine("User clicked Next → Advancing to Module 7 (Automated Test).", "info");
    focusModuleCard(7);
  });
  document.getElementById("btnNextMod7")?.addEventListener("click", () => {
    logLine("User clicked Next → Advancing to Module 8 (Deploy).", "info");
    focusModuleCard(8);
  });

  // Optional Auto-Run 5 -> 8
  if (autoRunAllBtn) {
    autoRunAllBtn.addEventListener("click", async () => {
      autoRunAllBtn.disabled = true;
      logLine("⚡ Auto-Run Modules 5 → 8 initiated...", "cmd");
      const ok5 = await runModule5();
      if (!ok5) { autoRunAllBtn.disabled = false; return; }
      focusModuleCard(6);
      const ok6 = await runModule6();
      if (!ok6) { autoRunAllBtn.disabled = false; return; }
      focusModuleCard(7);
      const ok7 = await runModule7();
      if (!ok7) { autoRunAllBtn.disabled = false; return; }
      focusModuleCard(8);
      await runModule8();
      autoRunAllBtn.disabled = false;
      logLine("🎉 All 8 Modules Completed Successfully!", "ok");
    });
  }

  // Fallback folder upload if user visits pipeline.html directly
  if (fallbackPickBtn && fallbackFolderInput) {
    fallbackPickBtn.addEventListener("click", () => fallbackFolderInput.click());
    fallbackFolderInput.addEventListener("change", async () => {
      const files = Array.from(fallbackFolderInput.files || []);
      if (!files.length) return;
      const fd = new FormData();
      files.forEach((f) => fd.append("files", f, f.webkitRelativePath || f.name));
      try {
        logLine(`Uploading ${files.length} files to local workspace...`, "cmd");
        const res = await fetch(`${API_BASE}/api/github/upload-project`, {
          method: "POST",
          headers: authHeaders(),
          body: fd,
        });
        const data = await res.json();
        if (!res.ok) throw new Error(data.detail || `HTTP ${res.status}`);
        activeJobId = data.upload_id;
        uploadId = data.upload_id;
        repoName = data.suggested_repo_name || repoName;
        if (window.CYVERION_FLOW) {
          window.CYVERION_FLOW.updateState({ module2JobId: activeJobId, uploadId: activeJobId, folderName: data.folder_name, repoName });
        }
        updateHeaderChips();
        logLine(`✓ Staged "${data.folder_name}" (${data.file_count} files) as ${activeJobId}. Ready for Module 5.`, "ok");
      } catch (err) {
        logLine(`Upload error: ${err.message}`, "err");
      }
    });
  }

  // Also restore from IndexedDB if activeJobId is missing
  async function init() {
    if (!activeJobId && window.CYVERION_FOLDER_STORE && window.CYVERION_FOLDER_STORE.hasStoredFolder()) {
      try {
        const meta = await window.CYVERION_FOLDER_STORE.getStoredMeta();
        if (meta && meta.jobId) activeJobId = meta.jobId;
      } catch {}
    }
    updateHeaderChips();
    if (window.CYVERION_FLOW) {
      window.CYVERION_FLOW.renderStepper(activeStep, "#cyvModuleStepperHost");
    }
    focusModuleCard(activeStep >= 5 && activeStep <= 8 ? activeStep : 5);
  }

  init();
})();
