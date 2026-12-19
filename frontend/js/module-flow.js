/**
 * CYVERION — Shared 8-Module Guided Pipeline Controller
 * Modules:
 *  1: Info Gathering (recon.html)
 *  2: Vuln Scan & Auto-Fix (module2.html / developer.html)
 *  3: Generate Report (view.html)
 *  4: Push to GitHub (github-publish.html)
 *  5: CI/CD (pipeline.html?step=5)
 *  6: Build (pipeline.html?step=6)
 *  7: Test (pipeline.html?step=7)
 *  8: Deployed (pipeline.html?step=8)
 */
(function (window) {
  const STORAGE_KEY = "cyverion_8mod_state";

  const MODULES = [
    { num: 1, key: "1", title: "Info Gather", fullTitle: "Module 1: Information Gathering" },
    { num: 2, key: "2", title: "Scan & Fix", fullTitle: "Module 2: Vuln Scan & Auto-Fix" },
    { num: 3, key: "3", title: "Report", fullTitle: "Module 3: Generate Report" },
    { num: 4, key: "4", title: "GitHub Push", fullTitle: "Module 4: Push to GitHub" },
    { num: 5, key: "5", title: "CI/CD", fullTitle: "Module 5: CI/CD Pipeline" },
    { num: 6, key: "6", title: "Build", fullTitle: "Module 6: Build" },
    { num: 7, key: "7", title: "Test", fullTitle: "Module 7: Automated Test" },
    { num: 8, key: "8", title: "Deployed", fullTitle: "Module 8: Deployed" },
  ];

  function getState() {
    try {
      const raw = localStorage.getItem(STORAGE_KEY);
      const parsed = raw ? JSON.parse(raw) : {};
      return {
        reconJobId: parsed.reconJobId || "",
        targetUrl: parsed.targetUrl || "",
        module2JobId: parsed.module2JobId || sessionStorage.getItem("lastJobId") || "",
        folderName: parsed.folderName || localStorage.getItem("cyverion_stored_folder_name") || "",
        uploadId: parsed.uploadId || "",
        reportMode: parsed.reportMode || "module2",
        repoName: parsed.repoName || localStorage.getItem("github_repo_name") || "",
        repoWebUrl: parsed.repoWebUrl || "",
        branch: parsed.branch || "main",
        commitSha: parsed.commitSha || "",
        completed: parsed.completed || {},
      };
    } catch {
      return { completed: {} };
    }
  }

  function updateState(patch) {
    const cur = getState();
    const next = {
      ...cur,
      ...patch,
      completed: { ...(cur.completed || {}), ...(patch.completed || {}) },
    };
    try {
      localStorage.setItem(STORAGE_KEY, JSON.stringify(next));
    } catch {}
    return next;
  }

  function markModuleComplete(modNum, extraPatch = {}) {
    return updateState({
      ...extraPatch,
      completed: { [String(modNum)]: true },
    });
  }

  function getModuleUrl(modNum) {
    const st = getState();
    const role = (sessionStorage.getItem("userRole") || localStorage.getItem("userRole") || "").toLowerCase();
    const activeJob = st.module2JobId || st.reconJobId || "";
    const devOrigin = role === "developer" ? "developer.html" : "module2.html";

    switch (Number(modNum)) {
      case 1:
        return "recon.html";
      case 2:
        return role === "developer"
          ? `developer.html${st.targetUrl ? `?target=${encodeURIComponent(st.targetUrl)}` : ""}`
          : `module2.html${st.targetUrl ? `?target=${encodeURIComponent(st.targetUrl)}` : ""}`;
      case 3:
        if (st.module2JobId) {
          return `view.html?mode=module2&job_id=${encodeURIComponent(st.module2JobId)}`;
        }
        if (st.reconJobId) {
          return `view.html?job_id=${encodeURIComponent(st.reconJobId)}`;
        }
        return "view.html?mode=module2";
      case 4:
        return `github-publish.html?origin=${encodeURIComponent(devOrigin)}${st.module2JobId ? `&job_id=${encodeURIComponent(st.module2JobId)}` : ""}`;
      case 5:
      case 6:
      case 7:
      case 8:
        return `pipeline.html?step=${modNum}${activeJob ? `&job_id=${encodeURIComponent(activeJob)}` : ""}${st.repoName ? `&repo=${encodeURIComponent(st.repoName)}` : ""}`;
      default:
        return "index.html";
    }
  }

  function renderStepper(activeModuleNum, hostSelectorOrEl) {
    const host = typeof hostSelectorOrEl === "string"
      ? document.querySelector(hostSelectorOrEl)
      : hostSelectorOrEl;
    if (!host) return;

    const st = getState();
    const pillsHtml = MODULES.map((m) => {
      const isDone = Boolean(st.completed && st.completed[m.key]);
      const isActive = Number(activeModuleNum) === m.num;
      const cls = isActive ? "is-active" : (isDone ? "is-done" : "");
      const iconOrNum = isDone && !isActive ? "✓" : String(m.num);
      return `
        <a href="${getModuleUrl(m.num)}" class="cyv-step-pill ${cls}" title="${m.fullTitle}">
          <span class="cyv-step-num">${iconOrNum}</span>
          <span class="cyv-step-label">M${m.num} · ${m.title}</span>
        </a>
      `;
    }).join("");

    host.innerHTML = `
      <div class="cyv-stepper-bar" role="navigation" aria-label="CYVERION 8-Module Workflow">
        <div class="cyv-stepper-head">
          <span class="cyv-stepper-title">
            <i class="fa-solid fa-diagram-project"></i> CYVERION 8-MODULE SECURITY &amp; DELIVERY PIPELINE
          </span>
          <span class="cyv-stepper-sub">
            Step-by-Step Guided Flow · Active: Module ${activeModuleNum} of 8${st.folderName ? ` · Project: ${st.folderName}` : ""}
          </span>
        </div>
        <div class="cyv-stepper-track">${pillsHtml}</div>
      </div>
    `;
  }

  function showNextModuleBanner(containerOrId, currentModNum, summaryText, customNextUrl) {
    const container = typeof containerOrId === "string"
      ? document.getElementById(containerOrId)
      : containerOrId;
    if (!container) return;

    const nextMod = MODULES.find((m) => m.num === Number(currentModNum) + 1);
    if (!nextMod) return;

    const nextUrl = customNextUrl || getModuleUrl(nextMod.num);
    container.style.display = "flex";
    container.className = "cyv-next-banner";
    container.innerHTML = `
      <div class="cyv-next-banner-info">
        <h4><i class="fa-solid fa-circle-check" style="color:#00ff84;"></i> Module ${currentModNum} Completed</h4>
        <p>${summaryText || `Ready to proceed to ${nextMod.fullTitle}.`}</p>
      </div>
      <a href="${nextUrl}" class="cyv-next-btn" id="cyvNextModuleBtn">
        <span>Next → ${nextMod.fullTitle}</span>
        <i class="fa-solid fa-arrow-right"></i>
      </a>
    `;
  }

  window.CYVERION_FLOW = {
    MODULES,
    getState,
    updateState,
    markModuleComplete,
    getModuleUrl,
    renderStepper,
    showNextModuleBanner,
  };
})(window);
