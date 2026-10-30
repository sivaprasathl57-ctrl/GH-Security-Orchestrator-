/* ==========================================================================
   CYVERION — Enterprise Authentication & Session Guard
   Enforces strict token validation, zero-flash unauthenticated blocking,
   role-based access control (RBAC), and automatic Authorization header injection.
   ========================================================================== */

(function (global) {
  "use strict";

  const API_BASE = "";

  // Public pages that do NOT require authentication
  const PUBLIC_PAGES = [
    "login.html",
    "register.html",
    "index.html",
    "about.html",
    "intro.html",
    "maintenance.html",
    "suspended.html",
    ""
  ];

  // Helper to read current page basename
  function getCurrentPageName() {
    const path = window.location.pathname;
    const page = path.substring(path.lastIndexOf("/") + 1).toLowerCase();
    return page || "index.html";
  }

  // Helper to read token from session or local storage
  function getToken() {
    return sessionStorage.getItem("authToken") || localStorage.getItem("authToken") || null;
  }

  function getUser() {
    try {
      const u = sessionStorage.getItem("currentUser") || localStorage.getItem("currentUser");
      return u ? JSON.parse(u) : null;
    } catch (e) {
      return null;
    }
  }

  function getUserRole() {
    const directRole = sessionStorage.getItem("userRole") || localStorage.getItem("userRole");
    if (directRole) return directRole.trim().toLowerCase();
    const u = getUser();
    return (u && u.role ? u.role : "").trim().toLowerCase();
  }

  // Parse JWT token payload safely
  function parseJwt(token) {
    try {
      if (!token || typeof token !== "string") return null;
      const parts = token.split(".");
      if (parts.length !== 3) return null;
      const base64Url = parts[1];
      const base64 = base64Url.replace(/-/g, "+").replace(/_/g, "/");
      const jsonPayload = decodeURIComponent(
        atob(base64)
          .split("")
          .map(c => "%" + ("00" + c.charCodeAt(0).toString(16)).slice(-2))
          .join("")
      );
      return JSON.parse(jsonPayload);
    } catch (e) {
      return null;
    }
  }

  // Check if token is structurally valid and not expired
  function isTokenValid(token) {
    if (!token) return false;
    const payload = parseJwt(token);
    if (!payload) return false;

    // Check exp if present (exp is in seconds)
    if (payload.exp) {
      const now = Math.floor(Date.now() / 1000);
      if (payload.exp < now) {
        return false; // Expired
      }
    }
    return true;
  }

  function isAuthenticated() {
    const token = getToken();
    const loggedIn = (sessionStorage.getItem("loggedIn") === "true") || (localStorage.getItem("loggedIn") === "true");
    return Boolean(token && loggedIn && isTokenValid(token));
  }

  // Clear all auth storage
  function clearSession() {
    sessionStorage.removeItem("authToken");
    sessionStorage.removeItem("loggedIn");
    sessionStorage.removeItem("userEmail");
    sessionStorage.removeItem("userName");
    sessionStorage.removeItem("userRole");
    sessionStorage.removeItem("userId");
    sessionStorage.removeItem("currentUser");

    localStorage.removeItem("authToken");
    localStorage.removeItem("loggedIn");
    localStorage.removeItem("userEmail");
    localStorage.removeItem("userName");
    localStorage.removeItem("userRole");
    localStorage.removeItem("userId");
    localStorage.removeItem("currentUser");
  }

  // Unauthenticated redirect helper with zero content flashing
  function redirectToLogin(reason) {
    const current = getCurrentPageName();
    if (PUBLIC_PAGES.includes(current)) return;

    // Immediately hide page contents
    if (document.documentElement) {
      document.documentElement.style.display = "none";
    }

    let target = "/login.html";
    const params = new URLSearchParams();
    const fullPath = window.location.pathname + window.location.search;
    if (fullPath && !fullPath.includes("login.html") && fullPath !== "/") {
      params.set("redirect", fullPath);
    }
    if (reason) {
      params.set("reason", reason);
    }
    const qs = params.toString();
    if (qs) {
      target += "?" + qs;
    }
    window.location.replace(target);
  }

  // Synchronous session check on initial script evaluation (runs immediately before DOM renders)
  function initSyncGuard() {
    const page = getCurrentPageName();
    if (PUBLIC_PAGES.includes(page)) {
      return;
    }

    if (!isAuthenticated()) {
      clearSession();
      redirectToLogin("auth_required");
    }
  }

  // Asynchronous token verification against backend /api/auth/me
  async function validateSession() {
    const page = getCurrentPageName();
    if (PUBLIC_PAGES.includes(page)) {
      return true;
    }

    const token = getToken();
    if (!token || !isTokenValid(token)) {
      clearSession();
      redirectToLogin("session_expired");
      return false;
    }

    try {
      const res = await fetch(`${API_BASE}/api/auth/me`, {
        headers: {
          "Authorization": `Bearer ${token}`
        }
      });

      if (res.status === 401 || res.status === 403) {
        // Session rejected by server
        clearSession();
        redirectToLogin("session_expired");
        return false;
      }

      if (res.ok) {
        const data = await res.json();
        if (data && data.user) {
          sessionStorage.setItem("loggedIn", "true");
          sessionStorage.setItem("userEmail", data.user.email || "");
          sessionStorage.setItem("userName", data.user.first_name || "");
          sessionStorage.setItem("userRole", data.user.role || "");
          sessionStorage.setItem("userId", String(data.user.id || ""));
          sessionStorage.setItem("currentUser", JSON.stringify(data.user));

          // If on an account with suspended status
          if (data.user.account_status && data.user.account_status.toLowerCase() !== "active") {
            window.location.replace(`/suspended.html?email=${encodeURIComponent(data.user.email || "")}`);
            return false;
          }
          return true;
        }
      }
    } catch (err) {
      console.warn("[AuthGuard] Backend connectivity check failed:", err.message);
    }
    return true;
  }

  // Role enforcement helper
  function enforceRole(allowedRoles = []) {
    const page = getCurrentPageName();
    if (PUBLIC_PAGES.includes(page)) return;

    if (!isAuthenticated()) {
      clearSession();
      redirectToLogin("auth_required");
      return;
    }

    const userRole = getUserRole();
    const isSuperAdmin = userRole === "admin" || userRole === "administrator";
    if (isSuperAdmin) {
      return; // Admins can access any portal
    }

    if (allowedRoles.length > 0) {
      const allowed = allowedRoles.map(r => r.trim().toLowerCase());
      if (!allowed.includes(userRole)) {
        console.warn(`[AuthGuard] Access denied for role '${userRole}' on page '${page}'. Redirecting...`);
        if (document.documentElement) {
          document.documentElement.style.display = "none";
        }
        if (typeof global.getPageForRole === "function") {
          const rolePage = global.getPageForRole(userRole);
          window.location.replace(rolePage.startsWith("/") ? rolePage : "/" + rolePage);
        } else {
          window.location.replace("/recon.html");
        }
      }
    }
  }

  // Logout method
  async function logout() {
    const token = getToken();
    try {
      if (token) {
        await fetch(`${API_BASE}/api/auth/logout`, {
          method: "POST",
          headers: {
            "Authorization": `Bearer ${token}`
          }
        });
      }
    } catch (e) {
      console.warn("Logout error:", e);
    } finally {
      clearSession();
      window.location.replace("/login.html");
    }
  }

  // Intercept global fetch to automatically inject Authorization token
  const originalFetch = global.fetch;
  global.fetch = async function (url, options = {}) {
    const token = getToken();
    const isApiCall = typeof url === "string" && (url.startsWith("/api/") || url.includes("/api/"));

    if (token && isApiCall) {
      const headers = options.headers instanceof Headers
        ? options.headers
        : new Headers(options.headers || {});

      if (!headers.has("Authorization")) {
        headers.set("Authorization", `Bearer ${token}`);
      }
      options.headers = headers;
    }

    const response = await originalFetch(url, options);

    // If API returns 401 Unauthorized, automatically handle session expiry
    if (response.status === 401 && isApiCall && typeof url === "string" && !url.includes("/api/auth/login")) {
      const page = getCurrentPageName();
      if (!PUBLIC_PAGES.includes(page)) {
        clearSession();
        redirectToLogin("session_expired");
      }
    }

    return response;
  };

  // Update UI navigation items based on current auth state
  function updateNavigationUI() {
    const isAuth = isAuthenticated();
    const role = getUserRole();

    // Login & Register links/items
    const navLogin = document.getElementById("navLoginLink");
    const navRegister = document.getElementById("navRegisterLink");
    if (navLogin) {
      if (isAuth) {
        navLogin.style.display = "none";
        if (navLogin.tagName === "LI" || navLogin.parentElement?.tagName === "LI") {
          (navLogin.tagName === "LI" ? navLogin : navLogin.parentElement).style.display = "none";
        }
      } else {
        navLogin.style.display = "";
        if (navLogin.parentElement?.tagName === "LI") navLogin.parentElement.style.display = "";
      }
    }
    if (navRegister) {
      if (isAuth) {
        navRegister.style.display = "none";
        if (navRegister.tagName === "LI" || navRegister.parentElement?.tagName === "LI") {
          (navRegister.tagName === "LI" ? navRegister : navRegister.parentElement).style.display = "none";
        }
      } else {
        navRegister.style.display = "";
        if (navRegister.parentElement?.tagName === "LI") navRegister.parentElement.style.display = "";
      }
    }

    // Admin link
    const adminLink = document.getElementById("adminLink");
    if (adminLink) {
      const isAdmin = role === "admin" || role === "administrator";
      adminLink.style.display = isAdmin ? "" : "none";
      if (adminLink.parentElement?.tagName === "LI") {
        adminLink.parentElement.style.display = isAdmin ? "" : "none";
      }
    }

    // Role badge
    const roleBadge = document.getElementById("roleBadge");
    if (roleBadge && role) {
      roleBadge.textContent = role.toUpperCase();
      roleBadge.style.display = "inline-flex";
    }

    // Wire logout link
    const logoutBtn = document.getElementById("logoutLink");
    if (logoutBtn && !logoutBtn.dataset.boundLogout) {
      logoutBtn.dataset.boundLogout = "true";
      logoutBtn.addEventListener("click", function (e) {
        e.preventDefault();
        logout();
      });
    }
  }

  // Execute initial sync check immediately
  initSyncGuard();

  // On DOM ready, validate session asynchronously and update UI
  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", () => {
      updateNavigationUI();
      validateSession();
    });
  } else {
    updateNavigationUI();
    validateSession();
  }

  // Export to global scope
  global.AuthGuard = {
    getToken,
    getUser,
    getUserRole,
    isAuthenticated,
    validateSession,
    enforceRole,
    logout,
    clearSession,
    redirectToLogin,
    updateNavigationUI,
  };

  global.logoutUser = logout;
})(window);
