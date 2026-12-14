window.EvianApp = (() => {
  let csrfToken = null;
  let currentUser = null;

  const LOGO_SVG = `
    <svg viewBox="0 0 36 36" fill="none" xmlns="http://www.w3.org/2000/svg" aria-hidden="true">
      <defs>
        <linearGradient id="evianMetal" x1="0" y1="0" x2="36" y2="36" gradientUnits="userSpaceOnUse">
          <stop offset="0%" stop-color="#2D3138"/>
          <stop offset="50%" stop-color="#1C1E21"/>
          <stop offset="100%" stop-color="#121316"/>
        </linearGradient>
      </defs>
      <rect x="1.5" y="1.5" width="33" height="33" rx="9" fill="url(#evianMetal)" stroke="#B6BDC8" stroke-opacity="0.45" stroke-width="1.2"/>
      <path d="M11 11.5H25M11 18H21M11 24.5H25" stroke="#E5E9EF" stroke-width="2.2" stroke-linecap="round"/>
      <circle cx="24.5" cy="18" r="1.6" fill="#B6BDC8"/>
    </svg>
  `;

  function injectLogos() {
    document.querySelectorAll("[data-evian-logo]").forEach((el) => {
      el.innerHTML = LOGO_SVG;
    });
  }

  function showToast(msg, isError = false) {
    let el = document.getElementById("evian-toast");
    if (!el) {
      el = document.createElement("div");
      el.id = "evian-toast";
      el.className = "toast";
      document.body.appendChild(el);
    }
    el.textContent = msg;
    el.style.borderColor = isError ? "rgba(248,113,113,0.5)" : "rgba(229,233,239,0.28)";
    el.classList.add("show");
    clearTimeout(el._timer);
    el._timer = setTimeout(() => el.classList.remove("show"), 3600);
  }

  async function api(path, options = {}) {
    const headers = { ...(options.headers || {}) };
    if (options.body && !(options.body instanceof FormData)) {
      headers["Content-Type"] = "application/json";
    }
    if (csrfToken && options.method && options.method !== "GET") {
      headers["X-CSRF-Token"] = csrfToken;
    }
    const resp = await fetch(path, {
      credentials: "same-origin",
      ...options,
      headers,
    });
    const data = await resp.json().catch(() => ({}));
    if (!resp.ok) {
      throw new Error(data.detail || data.message || `Request failed (${resp.status})`);
    }
    return data;
  }

  async function loadMe() {
    const data = await api("/api/auth/me");
    if (data.authenticated) {
      csrfToken = data.csrf_token;
      currentUser = data.user;
      currentUser.current_session_id = data.current_session_id;
    } else {
      csrfToken = null;
      currentUser = null;
    }
    return data;
  }

  function setAuthState(user, token) {
    currentUser = user;
    csrfToken = token;
  }

  function getUser() {
    return currentUser;
  }

  async function copyText(text, label = "Copied to clipboard") {
    try {
      await navigator.clipboard.writeText(text);
      showToast(label);
    } catch {
      showToast("Copy failed—please select and copy manually.", true);
    }
  }

  function esc(str) {
    return String(str ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  }

  function formatDate(iso) {
    if (!iso) return "Never";
    const d = new Date(iso);
    if (Number.isNaN(d.getTime())) return iso;
    return d.toLocaleString(undefined, {
      year: "numeric",
      month: "short",
      day: "numeric",
      hour: "2-digit",
      minute: "2-digit",
    });
  }

  function initMobileNav() {
    // Two-row floating navbar handles mobile links cleanly without a separate drawer
  }

  return {
    injectLogos,
    showToast,
    api,
    loadMe,
    setAuthState,
    getUser,
    copyText,
    esc,
    formatDate,
    initMobileNav,
  };
})();
