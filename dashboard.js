document.addEventListener("DOMContentLoaded", async () => {
  const { injectLogos, loadMe, api, showToast, copyText, esc, formatDate } = window.EvianApp;
  injectLogos();

  const me = await loadMe();
  if (!me.authenticated) {
    window.location.href = "/";
    return;
  }

  const user = me.user;
  if (user.role === "admin") {
    document.getElementById("admin-link").style.display = "inline-flex";
  }

  document.getElementById("logout-btn").addEventListener("click", async () => {
    await api("/api/auth/logout", { method: "POST" });
    window.location.href = "/";
  });

  // Tabs
  function switchTab(name) {
    document.querySelectorAll(".tab-btn").forEach((b) => b.classList.toggle("active", b.dataset.tab === name));
    document.querySelectorAll(".tab-panel").forEach((p) => {
      p.style.display = p.id === `tab-${name}` ? "block" : "none";
    });
  }
  document.querySelectorAll(".tab-btn").forEach((btn) => {
    btn.addEventListener("click", () => switchTab(btn.dataset.tab));
  });
  if (window.location.hash === "#support") switchTab("support");

  // Fill account info
  document.getElementById("welcome-heading").textContent = `Welcome, ${user.username}`;
  document.getElementById("account-meta").textContent = `Status: ${user.status.toUpperCase()} • Member since ${formatDate(user.created_at)}`;
  document.getElementById("acc-username").value = user.username;
  document.getElementById("acc-email").value = user.email;
  document.getElementById("acc-notif").checked = user.preferences?.notifications !== false;
  document.getElementById("acc-expiry").checked = user.preferences?.expiry_warnings !== false;

  const verifyBanner = document.getElementById("verify-banner");
  if (user.email_verified) {
    verifyBanner.innerHTML = `<span class="badge badge-ok">Email Verified</span>`;
  } else {
    verifyBanner.innerHTML = `<button class="btn btn-secondary btn-sm" id="resend-verify-btn">Verify Email</button>`;
    document.getElementById("resend-verify-btn").onclick = async () => {
      try {
        const res = await api("/api/auth/resend-verification", { method: "POST" });
        showToast(res.message);
        if (res.dev_verification_token) {
          const tok = prompt("Development Verification Token (click OK to verify now):", res.dev_verification_token);
          if (tok) {
            const vr = await api("/api/auth/verify-email", { method: "POST", body: JSON.stringify({ token: tok }) });
            showToast(vr.message);
            verifyBanner.innerHTML = `<span class="badge badge-ok">Email Verified</span>`;
          }
        }
      } catch (err) {
        showToast(err.message, true);
      }
    };
  }

  async function refreshOverview() {
    const ov = await api("/api/dashboard/overview");
    if (ov.active_key) {
      document.getElementById("ov-key-status").textContent = "ACTIVE";
      document.getElementById("ov-key-exp").textContent = ov.active_key.expires_at ? formatDate(ov.active_key.expires_at) : "Permanent";
    } else {
      document.getElementById("ov-key-status").textContent = "No Active Key";
      document.getElementById("ov-key-exp").textContent = "—";
    }
    document.getElementById("ov-script-ver").textContent = ov.current_release ? `v${ov.current_release.version}` : "Unreleased";
    document.getElementById("ov-tickets").textContent = String(ov.tickets.open);
    const lvBtn = document.getElementById("lv-key-btn");
    const genBtn = document.getElementById("gen-key-btn");
    if (lvBtn && ov.linkvertise_url) {
      lvBtn.href = ov.linkvertise_url;
      lvBtn.style.display = "inline-flex";
    }
    if (genBtn && !ov.allow_self_key_gen) {
      genBtn.style.display = "none";
    }

    const annEl = document.getElementById("ov-announcements");
    annEl.innerHTML = ov.announcements.length
      ? ov.announcements
          .map(
            (a) => `<div style="padding:10px; background:var(--bg-elevated); border-radius:8px; border:1px solid var(--border);">
              <div style="font-weight:600; font-size:14px;">${esc(a.title)}</div>
              <div style="color:var(--silver); font-size:13px; margin-top:4px;">${esc(a.body)}</div>
            </div>`
          )
          .join("")
      : `<div style="color:var(--silver); font-size:14px;">No announcements.</div>`;

    const actEl = document.getElementById("ov-activity");
    actEl.innerHTML = ov.recent_validations.length
      ? ov.recent_validations
          .map(
            (v) => `<div style="display:flex; justify-content:space-between; font-size:13px; padding:8px 0; border-bottom:1px solid var(--border);">
              <span class="mono">${esc(v.key_prefix)}… (${esc(v.reason)})</span>
              <span style="color:var(--text-muted);">${formatDate(v.created_at)}</span>
            </div>`
          )
          .join("")
      : `<div style="color:var(--silver); font-size:14px;">No key validation activity recorded yet.</div>`;

    // Script access tab
    const scBody = document.getElementById("script-current-body");
    if (ov.current_release) {
      document.getElementById("script-ver-badge").textContent = `v${ov.current_release.version}`;
      scBody.innerHTML = `
        <h3 style="margin:0 0 8px; color:var(--text);">${esc(ov.current_release.title)}</h3>
        <p style="white-space:pre-line;">${esc(ov.current_release.release_notes || "No release notes provided.")}</p>
        ${ov.current_release.loader_instructions ? `
          <div style="margin-top:14px; padding:14px; background:var(--bg-input); border:1px solid var(--border-strong); border-radius:8px;">
            <div style="display:flex; justify-content:space-between; align-items:center; margin-bottom:8px;">
              <strong style="color:var(--silver-accent); font-size:13px;">Access Instructions</strong>
              <button class="btn btn-secondary btn-sm" id="copy-loader-btn">Copy</button>
            </div>
            <pre class="mono" style="margin:0; white-space:pre-wrap; color:var(--text);">${esc(ov.current_release.loader_instructions)}</pre>
          </div>` : ""}
      `;
      const copyBtn = document.getElementById("copy-loader-btn");
      if (copyBtn) copyBtn.onclick = () => copyText(ov.current_release.loader_instructions, "Instructions copied.");
    } else {
      scBody.innerHTML = `<p>No script release has been published by an administrator yet.</p>`;
    }

    const prevEl = document.getElementById("script-prev-list");
    prevEl.innerHTML = ov.previous_releases.length
      ? ov.previous_releases
          .map(
            (r) => `<div style="padding:12px; background:var(--bg-elevated); border-radius:8px; border:1px solid var(--border);">
              <div style="display:flex; justify-content:space-between;">
                <strong>v${esc(r.version)} — ${esc(r.title)}</strong>
                <span style="font-size:12px; color:var(--text-muted);">${formatDate(r.created_at)}</span>
              </div>
              <div style="color:var(--silver); font-size:13px; margin-top:6px;">${esc(r.release_notes)}</div>
            </div>`
          )
          .join("")
      : `<div style="color:var(--silver); font-size:14px;">No previous releases.</div>`;
  }

  async function refreshKeys() {
    const data = await api("/api/keys/mine");
    const tbody = document.getElementById("keys-table-body");
    if (!data.keys.length) {
      tbody.innerHTML = `<tr><td colspan="7" style="color:var(--silver);">No keys yet. Generate or redeem a key above.</td></tr>`;
      return;
    }
    tbody.innerHTML = data.keys
      .map((k) => {
        const badge = k.status === "active" ? "badge-ok" : k.status === "expired" ? "badge-warn" : "badge-danger";
        const acts = k.max_activations > 0 ? `${k.activation_count}/${k.max_activations}` : `${k.activation_count}/∞`;
        const regenBtn = k.status === "active"
          ? `<button class="btn btn-secondary btn-sm" data-regen="${k.id}">Regenerate</button>`
          : "—";
        return `
          <tr>
            <td class="mono">${esc(k.key_display)}</td>
            <td>${esc(k.key_type)}</td>
            <td><span class="badge ${badge}">${esc(k.status)}</span></td>
            <td>${acts}</td>
            <td>${k.expires_at ? formatDate(k.expires_at) : "Permanent"}</td>
            <td>${formatDate(k.created_at)}</td>
            <td>${regenBtn}</td>
          </tr>
        `;
      })
      .join("");

    tbody.querySelectorAll("[data-regen]").forEach((btn) => {
      btn.onclick = async () => {
        try {
          const res = await api(`/api/keys/${btn.dataset.regen}/regenerate`, { method: "POST" });
          showKeyReveal(res.key);
          showToast(res.message);
          await Promise.all([refreshKeys(), refreshOverview()]);
        } catch (err) {
          showToast(err.message, true);
        }
      };
    });
  }

  function showKeyReveal(rawKey) {
    document.getElementById("new-key-reveal").style.display = "block";
    document.getElementById("revealed-key-val").textContent = rawKey;
    document.getElementById("copy-revealed-key").onclick = () => copyText(rawKey, "Key copied to clipboard.");
  }

  document.getElementById("gen-key-btn").addEventListener("click", async () => {
    try {
      const res = await api("/api/keys/generate", { method: "POST" });
      showKeyReveal(res.key);
      showToast("Key generated.");
      await Promise.all([refreshKeys(), refreshOverview()]);
    } catch (err) {
      showToast(err.message, true);
    }
  });

  document.getElementById("redeem-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    try {
      const res = await api("/api/keys/redeem", {
        method: "POST",
        body: JSON.stringify({ key: document.getElementById("redeem-input").value }),
      });
      document.getElementById("redeem-input").value = "";
      showToast(res.message);
      await Promise.all([refreshKeys(), refreshOverview()]);
    } catch (err) {
      showToast(err.message, true);
    }
  });

  async function refreshTickets() {
    const data = await api("/api/support/tickets");
    const el = document.getElementById("my-tickets-list");
    if (!data.tickets.length) {
      el.innerHTML = `<div style="color:var(--silver); font-size:14px;">You have not submitted any support tickets.</div>`;
      return;
    }
    el.innerHTML = data.tickets
      .map(
        (t) => `
        <div style="padding:14px; background:var(--bg-elevated); border:1px solid var(--border); border-radius:10px;">
          <div style="display:flex; justify-content:space-between; gap:10px; flex-wrap:wrap;">
            <strong>#${t.id} — ${esc(t.subject)}</strong>
            <span class="badge">${esc(t.status)} • ${esc(t.category)}</span>
          </div>
          <p style="margin:8px 0; color:var(--silver); font-size:14px;">${esc(t.description)}</p>
          ${(t.replies || [])
            .map(
              (r) => `<div style="margin-top:8px; padding:8px 12px; border-left:2px solid ${r.is_staff ? "var(--silver-accent)" : "var(--border-strong)"}; background:var(--bg-card); font-size:13px;">
                <strong>${esc(r.username)}${r.is_staff ? " (Staff)" : ""}</strong>: ${esc(r.message)}
              </div>`
            )
            .join("")}
          ${t.status !== "closed" ? `
            <form class="ticket-reply-form" data-tid="${t.id}" style="display:flex; gap:8px; margin-top:10px;">
              <input class="form-control" placeholder="Write a reply..." required style="min-height:38px;" />
              <button class="btn btn-secondary btn-sm" type="submit">Reply</button>
            </form>` : ""}
        </div>
      `
      )
      .join("");

    el.querySelectorAll(".ticket-reply-form").forEach((f) => {
      f.addEventListener("submit", async (e) => {
        e.preventDefault();
        const msg = f.querySelector("input").value;
        try {
          await api(`/api/support/tickets/${f.dataset.tid}/reply`, {
            method: "POST",
            body: JSON.stringify({ message: msg }),
          });
          showToast("Reply sent.");
          await refreshTickets();
        } catch (err) {
          showToast(err.message, true);
        }
      });
    });
  }

  document.getElementById("ticket-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    try {
      await api("/api/support/tickets", {
        method: "POST",
        body: JSON.stringify({
          category: document.getElementById("t-category").value,
          priority: document.getElementById("t-priority").value,
          subject: document.getElementById("t-subject").value,
          description: document.getElementById("t-desc").value,
        }),
      });
      e.target.reset();
      showToast("Support ticket submitted.");
      await Promise.all([refreshTickets(), refreshOverview()]);
    } catch (err) {
      showToast(err.message, true);
    }
  });

  document.getElementById("account-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    try {
      const res = await api("/api/auth/account", {
        method: "PATCH",
        body: JSON.stringify({
          username: document.getElementById("acc-username").value,
          email: document.getElementById("acc-email").value,
          notifications: document.getElementById("acc-notif").checked,
          expiry_warnings: document.getElementById("acc-expiry").checked,
        }),
      });
      showToast(res.message);
    } catch (err) {
      showToast(err.message, true);
    }
  });

  document.getElementById("password-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    try {
      const res = await api("/api/auth/change-password", {
        method: "POST",
        body: JSON.stringify({
          current_password: document.getElementById("pw-current").value,
          new_password: document.getElementById("pw-new").value,
        }),
      });
      e.target.reset();
      showToast(res.message);
      await refreshSessions();
    } catch (err) {
      showToast(err.message, true);
    }
  });

  async function refreshSessions() {
    const data = await api("/api/auth/sessions");
    const tbody = document.getElementById("sessions-body");
    tbody.innerHTML = data.sessions
      .map(
        (s) => `
        <tr>
          <td>${esc(s.user_agent)} ${s.is_current ? '<span class="badge badge-ok">Current</span>' : ""}</td>
          <td>${formatDate(s.last_seen_at)}</td>
          <td>${formatDate(s.expires_at)}</td>
          <td>${s.is_current ? "—" : `<button class="btn btn-danger btn-sm" data-rev-sess="${s.id}">Revoke</button>`}</td>
        </tr>
      `
      )
      .join("");
    tbody.querySelectorAll("[data-rev-sess]").forEach((b) => {
      b.onclick = async () => {
        try {
          await api(`/api/auth/sessions/${b.dataset.revSess}`, { method: "DELETE" });
          showToast("Session revoked.");
          await refreshSessions();
        } catch (err) {
          showToast(err.message, true);
        }
      };
    });
  }

  await Promise.all([refreshOverview(), refreshKeys(), refreshTickets(), refreshSessions()]);

  const urlParams = new URLSearchParams(window.location.search);
  const lvHash = urlParams.get("hash");
  if (lvHash) {
    switchTab("keys");
    try {
      const res = await api("/api/keys/linkvertise/claim", {
        method: "POST",
        body: JSON.stringify({ hash: lvHash }),
      });
      showKeyReveal(res.key);
      showToast(res.message);
      window.history.replaceState({}, "", "/dashboard");
      await Promise.all([refreshKeys(), refreshOverview()]);
    } catch (err) {
      showToast(err.message, true);
      window.history.replaceState({}, "", "/dashboard");
    }
  }
});
