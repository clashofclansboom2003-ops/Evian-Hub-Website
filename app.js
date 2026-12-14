window.EvianApp = (() => {
  let csrfToken = null;
  let currentUser = null;

  const LOGO_SVG = `
    <svg viewBox="0 0 32 32" fill="none" xmlns="http://www.w3.org/2000/svg" aria-hidden="true">
      <rect x="2" y="2" width="28" height="28" rx="7" fill="#1C1E21" stroke="#B6BDC8" stroke-width="1.5"/>
      <path d="M9 10H23M9 16H19M9 22H23" stroke="#E5E9EF" stroke-width="2.2" stroke-linecap="round"/>
      <circle cx="22.5" cy="16" r="1.7" fill="#B6BDC8"/>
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
    const btn = document.getElementById("mobile-menu-btn");
    const drawer = document.getElementById("mobile-drawer");
    if (btn && drawer) {
      btn.addEventListener("click", () => {
        drawer.classList.toggle("open");
      });
      drawer.querySelectorAll("a, button").forEach((item) => {
        item.addEventListener("click", () => drawer.classList.remove("open"));
      });
    }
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
