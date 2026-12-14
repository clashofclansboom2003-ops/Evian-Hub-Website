document.addEventListener("DOMContentLoaded", async () => {
  const { injectLogos, loadMe, api, showToast, esc, formatDate } = window.EvianApp;
  injectLogos();

  // Interactive Preview Controls
  document.querySelectorAll("[data-preview-tab]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const target = btn.dataset.previewTab;
      document.querySelectorAll("[data-preview-tab]").forEach((b) => b.classList.toggle("active", b === btn));
      document.querySelectorAll("[data-preview-panel]").forEach((p) => {
        p.style.display = p.dataset.previewPanel === target ? "block" : "none";
      });
    });
  });

  const hoursSlider = document.getElementById("prev-hours-slider");
  const hoursVal = document.getElementById("prev-hours-val");
  if (hoursSlider && hoursVal) {
    hoursSlider.addEventListener("input", () => {
      hoursVal.textContent = hoursSlider.value;
    });
  }

  document.querySelectorAll("[data-prev-toggle]").forEach((btn) => {
    btn.addEventListener("click", () => btn.classList.toggle("on"));
  });

  const authModal = document.getElementById("auth-modal");
  const forms = {
    login: document.getElementById("login-form"),
    register: document.getElementById("register-form"),
    forgot: document.getElementById("forgot-form"),
    reset: document.getElementById("reset-form"),
  };

  function openAuth(mode = "login") {
    Object.entries(forms).forEach(([k, f]) => {
      f.style.display = k === mode ? "block" : "none";
    });
    const titles = {
      login: "Sign In to Evian Hub",
      register: "Create Evian Hub Account",
      forgot: "Reset Password",
      reset: "Choose New Password",
    };
    document.getElementById("auth-modal-title").textContent = titles[mode] || "Account";
    authModal.classList.add("open");
  }

  document.getElementById("close-auth-modal").addEventListener("click", () => {
    authModal.classList.remove("open");
  });
  authModal.addEventListener("click", (e) => {
    if (e.target === authModal) authModal.classList.remove("open");
  });

  document.querySelectorAll("[data-auth-tab]").forEach((btn) => {
    btn.addEventListener("click", () => openAuth(btn.dataset.authTab));
  });

  function renderNavAuth(me) {
    const desktop = document.getElementById("desktop-auth-actions");
    const cta = document.getElementById("hero-cta-btn");
    if (me.authenticated) {
      const adminBtn = me.user.role === "admin" ? `<a href="/admin" class="nav-signin-link">Admin</a>` : "";
      desktop.innerHTML = `${adminBtn}<a href="/dashboard" class="btn btn-secondary btn-sm">Dashboard</a>`;
      cta.textContent = "Open Dashboard";
      cta.onclick = () => (window.location.href = "/dashboard");
    } else {
      desktop.innerHTML = `
        <button class="nav-signin-link" id="d-login">Sign in</button>
        <button class="btn btn-secondary btn-sm" id="d-reg">Create account</button>
      `;
      document.getElementById("d-login").onclick = () => openAuth("login");
      document.getElementById("d-reg").onclick = () => openAuth("register");
      cta.textContent = "Get a key";
      cta.onclick = () => openAuth("register");
    }
  }

  function renderStatus(statusData) {
    const comp = statusData.components || {};
    const dot = document.getElementById("hero-status-dot");
    const heroText = document.getElementById("hero-status-text");
    const snapApi = document.getElementById("snap-api");

    if (statusData.maintenance_mode) {
      dot.className = "status-dot warn";
      heroText.textContent = "Maintenance mode";
      const banner = document.getElementById("maintenance-banner");
      banner.textContent = statusData.maintenance_message || "Platform is in maintenance mode.";
      banner.style.display = "block";
    } else if (comp.website === "operational" && comp.key_validation_api === "operational") {
      dot.className = "status-dot";
      heroText.textContent = "Lumber Tycoon 2 script hub";
    } else {
      dot.className = "status-dot warn";
      heroText.textContent = "Partial service notice";
    }

    if (snapApi) {
      const apiState = (comp.key_validation_api || "unknown").toUpperCase();
      snapApi.textContent = apiState;
      snapApi.className = `badge ${apiState === "OPERATIONAL" ? "badge-ok" : "badge-warn"}`;
    }

    document.getElementById("status-checked-at").textContent = `Last checked: ${formatDate(statusData.checked_at)} (DB ${statusData.db_latency_ms ?? "?"} ms)`;

    const labels = {
      website: "Website",
      authentication: "Authentication",
      key_validation_api: "Key Validation API",
      script_service: "Script Service",
    };

    document.getElementById("status-grid").innerHTML = Object.entries(labels)
      .map(([key, label]) => {
        const val = comp[key] || "unknown";
        const badgeClass = val === "operational" ? "badge-ok" : val === "maintenance" || val === "unreleased" ? "badge-warn" : "badge-danger";
        return `
          <div class="card">
            <div class="stat-label">${esc(label)}</div>
            <div style="margin-top:10px;"><span class="badge ${badgeClass}">${esc(val.toUpperCase())}</span></div>
          </div>
        `;
      })
      .join("");

    const incEl = document.getElementById("incidents-list");
    if (statusData.incidents && statusData.incidents.length) {
      incEl.innerHTML = statusData.incidents
        .map(
          (i) => `
          <div class="card" style="margin-bottom:10px;">
            <div style="display:flex; justify-content:space-between; gap:10px; flex-wrap:wrap;">
              <strong>${esc(i.title)}</strong>
              <span class="badge">${esc(i.status)}</span>
            </div>
            <p style="margin:8px 0 0; color:var(--silver); font-size:14px;">${esc(i.description)}</p>
          </div>
        `
        )
        .join("");
    } else {
      incEl.innerHTML = `<div class="card" style="color:var(--silver); font-size:14px;">No active incidents reported.</div>`;
    }
  }

  function renderOverview(data) {
    if (data.site && data.site.tagline) {
      document.getElementById("hero-tagline").textContent = data.site.tagline;
    }
    if (data.current_release) {
      document.getElementById("hero-version-badge").textContent = `• v${data.current_release.version}`;
      document.getElementById("snap-version").textContent = `v${data.current_release.version}`;
    }

    if (data.announcements && data.announcements.length) {
      document.getElementById("announcements").style.display = "block";
      document.getElementById("announcements-list").innerHTML = data.announcements
        .map(
          (a) => `
          <div class="card">
            <div style="display:flex; justify-content:space-between; align-items:center; gap:8px; margin-bottom:8px;">
              <span class="badge">${esc(a.severity.toUpperCase())}</span>
              <span style="font-size:12px; color:var(--text-muted);">${formatDate(a.created_at)}</span>
            </div>
            <h3 style="margin:0 0 8px; font-size:17px;">${esc(a.title)}</h3>
            <p style="margin:0; color:var(--silver); font-size:14px;">${esc(a.body)}</p>
          </div>
        `
        )
        .join("");
    }

    const features = data.features || [];
    const fc = document.getElementById("features-count");
    if (fc) fc.textContent = `${features.length} modules`;

    document.getElementById("features-grid").innerHTML = features
      .map(
        (f) => `
        <div class="card">
          <div style="display:flex; justify-content:space-between; align-items:center; margin-bottom:10px;">
            <span class="badge">${esc(f.category)}</span>
            <span style="font-size:12px; color:var(--text-muted);">${esc(f.status_label)}</span>
          </div>
          <h3 style="margin:0 0 8px; font-size:17px;">${esc(f.title)}</h3>
          <p style="margin:0; color:var(--silver); font-size:14px;">${esc(f.description)}</p>
        </div>
      `
      )
      .join("");

    const clEl = document.getElementById("changelog-list");
    if (data.changelogs && data.changelogs.length) {
      clEl.innerHTML = data.changelogs
        .map((c) => {
          const listBlock = (label, items) =>
            items && items.length
              ? `<div style="margin-top:10px;"><strong style="font-size:13px; color:var(--silver-accent);">${label}</strong><ul style="margin:6px 0 0; padding-left:18px; color:var(--silver); font-size:14px;">${items.map((x) => `<li>${esc(x)}</li>`).join("")}</ul></div>`
              : "";
          return `
            <div class="card">
              <div style="display:flex; justify-content:space-between; flex-wrap:wrap; gap:10px; align-items:center;">
                <div style="display:flex; align-items:center; gap:10px;">
                  <span class="badge mono">v${esc(c.version)}</span>
                  <h3 style="margin:0; font-size:18px;">${esc(c.title)}</h3>
                </div>
                <span style="font-size:13px; color:var(--text-muted);">${esc(c.release_date)}</span>
              </div>
              ${c.notice ? `<div style="margin-top:10px; padding:10px 12px; background:rgba(251,191,36,0.1); border:1px solid rgba(251,191,36,0.3); border-radius:8px; font-size:13px; color:var(--warn);">${esc(c.notice)}</div>` : ""}
              ${listBlock("New Features", c.new_features)}
              ${listBlock("Improvements", c.improvements)}
              ${listBlock("Bug Fixes", c.bug_fixes)}
            </div>
          `;
        })
        .join("");
    } else {
      clEl.innerHTML = `<div class="card" style="color:var(--silver);">No changelog entries published yet.</div>`;
    }

    renderDocs(data.docs || []);

    document.getElementById("faq-list").innerHTML = (data.faqs || [])
      .map(
        (q) => `
        <div class="card">
          <h3 style="margin:0 0 8px; font-size:16px;">${esc(q.question)}</h3>
          <p style="margin:0; color:var(--silver); font-size:14px;">${esc(q.answer)}</p>
        </div>
      `
      )
      .join("");

    const commEl = document.getElementById("community-actions");
    const discordUrl = data.site && data.site.discord_invite_url ? data.site.discord_invite_url : "";
    commEl.innerHTML = discordUrl
      ? `<a href="${esc(discordUrl)}" target="_blank" rel="noopener noreferrer" class="btn btn-primary">Join Discord Community</a>`
      : `<span class="badge">Discord link configurable in Admin Settings</span>`;

    renderStatus(data.status || {});
  }

  function renderDocs(docs) {
    const el = document.getElementById("docs-grid");
    if (!docs.length) {
      el.innerHTML = `<div class="card" style="color:var(--silver);">No matching documentation found.</div>`;
      return;
    }
    el.innerHTML = docs
      .map(
        (d) => `
        <div class="card">
          <span class="badge" style="margin-bottom:10px;">${esc(d.category)}</span>
          <h3 style="margin:0 0 10px; font-size:17px;">${esc(d.title)}</h3>
          <div style="color:var(--silver); font-size:14px; white-space:pre-line;">${esc(d.content)}</div>
        </div>
      `
      )
      .join("");
  }

  let searchTimer = null;
  document.getElementById("docs-search").addEventListener("input", (e) => {
    clearTimeout(searchTimer);
    const q = e.target.value;
    searchTimer = setTimeout(async () => {
      try {
        const res = await api(`/api/public/docs?q=${encodeURIComponent(q)}`);
        renderDocs(res.docs || []);
      } catch (err) {
        showToast(err.message, true);
      }
    }, 220);
  });

  document.getElementById("refresh-status-btn").addEventListener("click", async () => {
    try {
      const s = await api("/api/public/status");
      renderStatus(s);
      showToast("Service status refreshed.");
    } catch (err) {
      showToast(err.message, true);
    }
  });

  document.getElementById("open-support-btn").addEventListener("click", () => {
    const u = window.EvianApp.getUser();
    if (u) {
      window.location.href = "/dashboard#support";
    } else {
      openAuth("login");
      showToast("Sign in to submit and track support tickets.");
    }
  });

  forms.login.addEventListener("submit", async (e) => {
    e.preventDefault();
    try {
      const res = await api("/api/auth/login", {
        method: "POST",
        body: JSON.stringify({
          identifier: document.getElementById("login-ident").value,
          password: document.getElementById("login-pass").value,
        }),
      });
      showToast("Signed in.");
      window.location.href = res.user.role === "admin" ? "/admin" : "/dashboard";
    } catch (err) {
      showToast(err.message, true);
    }
  });

  forms.register.addEventListener("submit", async (e) => {
    e.preventDefault();
    try {
      await api("/api/auth/register", {
        method: "POST",
        body: JSON.stringify({
          username: document.getElementById("reg-user").value,
          email: document.getElementById("reg-email").value,
          password: document.getElementById("reg-pass").value,
        }),
      });
      showToast("Account created!");
      window.location.href = "/dashboard";
    } catch (err) {
      showToast(err.message, true);
    }
  });

  forms.forgot.addEventListener("submit", async (e) => {
    e.preventDefault();
    try {
      const res = await api("/api/auth/forgot-password", {
        method: "POST",
        body: JSON.stringify({ email: document.getElementById("forgot-email").value }),
      });
      showToast(res.message);
      if (res.dev_reset_token) {
        const box = document.getElementById("dev-token-box");
        box.style.display = "block";
        box.innerHTML = `Development Reset Token: <code class="mono">${esc(res.dev_reset_token)}</code> <button type="button" class="btn btn-secondary btn-sm" id="use-dev-reset">Use Token</button>`;
        document.getElementById("use-dev-reset").onclick = () => {
          document.getElementById("reset-token").value = res.dev_reset_token;
          openAuth("reset");
        };
      }
    } catch (err) {
      showToast(err.message, true);
    }
  });

  forms.reset.addEventListener("submit", async (e) => {
    e.preventDefault();
    try {
      const res = await api("/api/auth/reset-password", {
        method: "POST",
        body: JSON.stringify({
          token: document.getElementById("reset-token").value,
          new_password: document.getElementById("reset-new-pass").value,
        }),
      });
      showToast(res.message);
      openAuth("login");
    } catch (err) {
      showToast(err.message, true);
    }
  });

  const params = new URLSearchParams(window.location.search);
  if (params.get("verify_token")) {
    try {
      const res = await api("/api/auth/verify-email", {
        method: "POST",
        body: JSON.stringify({ token: params.get("verify_token") }),
      });
      showToast(res.message);
    } catch (err) {
      showToast(err.message, true);
    }
  }
  if (params.get("reset_token")) {
    document.getElementById("reset-token").value = params.get("reset_token");
    openAuth("reset");
  }

  const [me, overview] = await Promise.all([loadMe(), api("/api/public/overview")]);
  renderNavAuth(me);
  renderOverview(overview);
});
