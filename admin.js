document.addEventListener("DOMContentLoaded", async () => {
  const { injectLogos, loadMe, api, showToast, copyText, esc, formatDate } = window.EvianApp;
  injectLogos();

  const me = await loadMe();
  if (!me.authenticated || me.user.role !== "admin") {
    window.location.href = "/";
    return;
  }

  document.getElementById("admin-logout-btn").addEventListener("click", async () => {
    await api("/api/auth/logout", { method: "POST" });
    window.location.href = "/";
  });

  document.querySelectorAll(".tab-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      document.querySelectorAll(".tab-btn").forEach((b) => b.classList.toggle("active", b.dataset.tab === btn.dataset.tab));
      document.querySelectorAll(".tab-panel").forEach((p) => {
        p.style.display = p.id === `tab-${btn.dataset.tab}` ? "block" : "none";
      });
    });
  });

  function renderBarChart(title, rows, valueKey) {
    if (!rows.length) {
      return `<div style="margin-bottom:14px;"><div class="stat-label">${esc(title)}</div><div style="font-size:13px; color:var(--text-muted); margin-top:4px;">No activity recorded yet.</div></div>`;
    }
    const maxVal = Math.max(1, ...rows.map((r) => Number(r[valueKey] || 0)));
    const bars = rows
      .map((r) => {
        const val = Number(r[valueKey] || 0);
        const pct = Math.round((val / maxVal) * 100);
        return `
          <div style="flex:1; min-width:24px; text-align:center;">
            <div style="height:76px; display:flex; align-items:flex-end; justify-content:center;">
              <div title="${esc(r.day)}: ${val}" style="width:70%; height:${Math.max(4, pct)}%; background:var(--silver-accent); border-radius:4px 4px 0 0;"></div>
            </div>
            <div style="font-size:10px; color:var(--text-muted); margin-top:4px;">${esc((r.day || "").slice(5))}</div>
          </div>
        `;
      })
      .join("");
    return `<div style="margin-bottom:18px;"><div class="stat-label" style="margin-bottom:8px;">${esc(title)}</div><div style="display:flex; gap:6px; align-items:flex-end;">${bars}</div></div>`;
  }

  async function refreshOverview() {
    const ov = await api("/api/admin/overview");
    const s = ov.stats;
    const kpis = [
      ["Total Users", s.total_users],
      ["Active Users", s.active_users],
      ["New (7d)", s.new_registrations_7d],
      ["Open Tickets", s.open_tickets],
      ["Active Keys", s.active_keys],
      ["Expired Keys", s.expired_keys],
      ["Revoked Keys", s.revoked_keys],
      ["Total Validations", s.total_validations],
    ];
    document.getElementById("admin-kpi-grid").innerHTML = kpis
      .map(([lbl, val]) => `<div class="card"><div class="stat-label">${esc(lbl)}</div><div class="stat-value">${val}</div></div>`)
      .join("");

    document.getElementById("admin-charts-area").innerHTML =
      renderBarChart("User Registrations by Day", ov.charts.registrations_by_day || [], "count") +
      renderBarChart("Successful Key Validations by Day", ov.charts.validations_by_day || [], "success_count");

    const actEl = document.getElementById("admin-recent-activity");
    actEl.innerHTML = ov.recent_activity.length
      ? ov.recent_activity
          .map(
            (a) => `<div style="font-size:13px; padding:8px 0; border-bottom:1px solid var(--border); display:flex; justify-content:space-between; gap:8px;">
              <span><strong>${esc(a.actor_username)}</strong>: ${esc(a.action)}</span>
              <span style="color:var(--text-muted);">${formatDate(a.created_at)}</span>
            </div>`
          )
          .join("")
      : `<div style="color:var(--silver); font-size:14px;">No admin actions logged yet.</div>`;
  }

  async function refreshUsers() {
    const q = document.getElementById("u-search").value;
    const st = document.getElementById("u-status").value;
    const data = await api(`/api/admin/users?q=${encodeURIComponent(q)}&status=${encodeURIComponent(st)}`);
    document.getElementById("admin-users-body").innerHTML = data.users
      .map((u) => {
        const b = u.status === "active" ? "badge-ok" : u.status === "suspended" ? "badge-warn" : "badge-danger";
        return `
          <tr>
            <td><strong>${esc(u.username)}</strong><br><span style="font-size:12px; color:var(--text-muted);">${esc(u.email)}</span></td>
            <td><span class="badge">${esc(u.role)}</span></td>
            <td><span class="badge ${b}">${esc(u.status)}</span></td>
            <td>${formatDate(u.created_at)}</td>
            <td style="display:flex; gap:6px; flex-wrap:wrap;">
              ${u.status !== "active" ? `<button class="btn btn-secondary btn-sm" data-uact="active" data-uid="${u.id}">Restore</button>` : ""}
              ${u.status !== "suspended" ? `<button class="btn btn-secondary btn-sm" data-uact="suspended" data-uid="${u.id}">Suspend</button>` : ""}
              ${u.status !== "banned" ? `<button class="btn btn-danger btn-sm" data-uact="banned" data-uid="${u.id}">Ban</button>` : ""}
            </td>
          </tr>
        `;
      })
      .join("");

    document.querySelectorAll("[data-uact]").forEach((btn) => {
      btn.onclick = async () => {
        try {
          await api(`/api/admin/users/${btn.dataset.uid}`, {
            method: "PATCH",
            body: JSON.stringify({ status: btn.dataset.uact }),
          });
          showToast("User updated.");
          await Promise.all([refreshUsers(), refreshOverview(), refreshLogs()]);
        } catch (err) {
          showToast(err.message, true);
        }
      };
    });
  }
  document.getElementById("u-filter-btn").onclick = refreshUsers;

  async function refreshKeys() {
    const q = document.getElementById("k-search").value;
    const st = document.getElementById("k-status").value;
    const data = await api(`/api/admin/keys?q=${encodeURIComponent(q)}&status=${encodeURIComponent(st)}`);
    document.getElementById("admin-keys-body").innerHTML = data.keys
      .map((k) => {
        const b = k.status === "active" ? "badge-ok" : k.status === "expired" ? "badge-warn" : "badge-danger";
        const uses = k.max_activations > 0 ? `${k.activation_count}/${k.max_activations}` : `${k.activation_count}/∞`;
        return `
          <tr>
            <td class="mono">${esc(k.key_display)}</td>
            <td>${esc(k.username || "Unassigned")}</td>
            <td>${esc(k.key_type)}</td>
            <td><span class="badge ${b}">${esc(k.status)}</span></td>
            <td>${uses}</td>
            <td>${k.expires_at ? formatDate(k.expires_at) : "Permanent"}</td>
            <td style="display:flex; gap:6px;">
              <button class="btn btn-secondary btn-sm" data-kextend="${k.id}">+24h</button>
              <button class="btn btn-secondary btn-sm" data-kreset="${k.id}">Reset</button>
              ${k.status !== "revoked" ? `<button class="btn btn-danger btn-sm" data-krev="${k.id}">Revoke</button>` : ""}
            </td>
          </tr>
        `;
      })
      .join("");

    document.querySelectorAll("[data-kextend]").forEach((b) => {
      b.onclick = async () => {
        await api(`/api/admin/keys/${b.dataset.kextend}/extend`, { method: "POST", body: JSON.stringify({ add_hours: 24 }) });
        showToast("Extended by 24h.");
        refreshKeys();
      };
    });
    document.querySelectorAll("[data-kreset]").forEach((b) => {
      b.onclick = async () => {
        await api(`/api/admin/keys/${b.dataset.kreset}/reset-activations`, { method: "POST" });
        showToast("Activations reset.");
        refreshKeys();
      };
    });
    document.querySelectorAll("[data-krev]").forEach((b) => {
      b.onclick = async () => {
        await api(`/api/admin/keys/${b.dataset.krev}/revoke`, { method: "POST", body: JSON.stringify({ reason: "Admin revoked" }) });
        showToast("Key revoked.");
        await Promise.all([refreshKeys(), refreshOverview()]);
      };
    });
  }
  document.getElementById("k-filter-btn").onclick = refreshKeys;

  document.getElementById("admin-gen-keys-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    try {
      const kType = document.getElementById("ak-type").value;
      const res = await api("/api/admin/keys/generate", {
        method: "POST",
        body: JSON.stringify({
          count: Number(document.getElementById("ak-count").value),
          key_type: kType,
          expires_in_hours: kType === "permanent" ? null : Number(document.getElementById("ak-hours").value),
          max_activations: Number(document.getElementById("ak-max-act").value),
          assign_username: document.getElementById("ak-assign").value || null,
          note: document.getElementById("ak-note").value,
        }),
      });
      const out = document.getElementById("admin-gen-output");
      const rawList = res.keys.map((x) => x.key).join("\n");
      out.style.display = "block";
      out.innerHTML = `
        <div style="display:flex; justify-content:space-between; align-items:center; margin-bottom:6px;">
          <strong style="font-size:13px; color:var(--ok);">Generated Keys (shown once):</strong>
          <button type="button" class="btn btn-secondary btn-sm" id="copy-batch-keys">Copy All</button>
        </div>
        <pre class="mono" style="background:var(--bg-input); padding:12px; border-radius:8px; border:1px solid var(--border); margin:0;">${esc(rawList)}</pre>
      `;
      document.getElementById("copy-batch-keys").onclick = () => copyText(rawList, "Keys copied.");
      showToast(res.message);
      await Promise.all([refreshKeys(), refreshOverview(), refreshLogs()]);
    } catch (err) {
      showToast(err.message, true);
    }
  });

  async function refreshScripts() {
    const data = await api("/api/admin/scripts");
    const el = document.getElementById("admin-scripts-list");
    el.innerHTML = data.releases.length
      ? data.releases
          .map(
            (r) => `<div style="padding:12px; background:var(--bg-elevated); border-radius:8px; border:1px solid var(--border); display:flex; justify-content:space-between; align-items:center; gap:10px; flex-wrap:wrap;">
              <div>
                <strong>v${esc(r.version)} — ${esc(r.title)}</strong>
                ${r.is_current ? '<span class="badge badge-ok" style="margin-left:8px;">CURRENT</span>' : ""}
                <div style="font-size:12px; color:var(--text-muted);">${formatDate(r.created_at)}</div>
              </div>
              <div style="display:flex; gap:8px;">
                ${!r.is_current ? `<button class="btn btn-secondary btn-sm" data-setcurr="${r.id}">Set Current</button>` : ""}
                <button class="btn btn-secondary btn-sm" data-toggavail="${r.id}" data-val="${r.is_available ? 0 : 1}">${r.is_available ? "Disable" : "Enable"}</button>
              </div>
            </div>`
          )
          .join("")
      : `<div style="color:var(--silver);">No releases published yet.</div>`;

    el.querySelectorAll("[data-setcurr]").forEach((b) => {
      b.onclick = async () => {
        await api(`/api/admin/scripts/${b.dataset.setcurr}`, { method: "PATCH", body: JSON.stringify({ is_current: true }) });
        showToast("Current version updated.");
        refreshScripts();
      };
    });
    el.querySelectorAll("[data-toggavail]").forEach((b) => {
      b.onclick = async () => {
        await api(`/api/admin/scripts/${b.dataset.toggavail}`, { method: "PATCH", body: JSON.stringify({ is_available: b.dataset.val === "1" }) });
        showToast("Availability updated.");
        refreshScripts();
      };
    });
  }

  document.getElementById("admin-script-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    try {
      await api("/api/admin/scripts", {
        method: "POST",
        body: JSON.stringify({
          version: document.getElementById("sc-ver").value,
          title: document.getElementById("sc-title").value,
          release_notes: document.getElementById("sc-notes").value,
          loader_instructions: document.getElementById("sc-loader").value,
          set_current: document.getElementById("sc-current").checked,
        }),
      });
      e.target.reset();
      showToast("Script release published.");
      refreshScripts();
    } catch (err) {
      showToast(err.message, true);
    }
  });

  async function refreshCms() {
    const data = await api("/api/admin/cms");
    const items = [];
    data.announcements.forEach((a) => items.push({ type: "announcements", id: a.id, label: `[Announcement] ${a.title}` }));
    data.features.forEach((f) => items.push({ type: "features", id: f.id, label: `[Feature] ${f.category}: ${f.title}` }));
    data.changelogs.forEach((c) => items.push({ type: "changelogs", id: c.id, label: `[Changelog] v${c.version} — ${c.title}` }));
    data.docs.forEach((d) => items.push({ type: "docs", id: d.id, label: `[Doc] ${d.title}` }));
    data.faqs.forEach((q) => items.push({ type: "faqs", id: q.id, label: `[FAQ] ${q.question}` }));

    const el = document.getElementById("cms-existing-list");
    el.innerHTML = items
      .map(
        (i) => `<div style="display:flex; justify-content:space-between; align-items:center; padding:8px 12px; background:var(--bg-elevated); border-radius:8px; border:1px solid var(--border); gap:10px;">
          <span style="font-size:13px;">${esc(i.label)}</span>
          <button class="btn btn-danger btn-sm" data-cmsdel="/api/admin/${i.type}/${i.id}">Delete</button>
        </div>`
      )
      .join("");
    el.querySelectorAll("[data-cmsdel]").forEach((b) => {
      b.onclick = async () => {
        await api(b.dataset.cmsdel, { method: "DELETE" });
        showToast("Item deleted.");
        refreshCms();
      };
    });
  }

  document.getElementById("cms-ann-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    await api("/api/admin/announcements", {
      method: "POST",
      body: JSON.stringify({
        title: document.getElementById("ann-title").value,
        body: document.getElementById("ann-body").value,
        severity: document.getElementById("ann-sev").value,
      }),
    });
    e.target.reset();
    showToast("Announcement published.");
    refreshCms();
  });

  document.getElementById("cms-feat-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    await api("/api/admin/features", {
      method: "POST",
      body: JSON.stringify({
        category: document.getElementById("feat-cat").value,
        title: document.getElementById("feat-title").value,
        description: document.getElementById("feat-desc").value,
      }),
    });
    e.target.reset();
    showToast("Feature added.");
    refreshCms();
  });

  document.getElementById("cms-cl-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const lines = (id) => document.getElementById(id).value.split("\n").map((s) => s.trim()).filter(Boolean);
    await api("/api/admin/changelogs", {
      method: "POST",
      body: JSON.stringify({
        version: document.getElementById("cl-ver").value,
        release_date: document.getElementById("cl-date").value,
        title: document.getElementById("cl-title").value,
        new_features: lines("cl-new"),
        improvements: lines("cl-imp"),
        bug_fixes: lines("cl-fix"),
      }),
    });
    e.target.reset();
    showToast("Changelog published.");
    refreshCms();
  });

  document.getElementById("cms-doc-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    try {
      await api("/api/admin/docs", {
        method: "POST",
        body: JSON.stringify({
          slug: document.getElementById("doc-slug").value,
          category: document.getElementById("doc-cat").value,
          title: document.getElementById("doc-title").value,
          content: document.getElementById("doc-content").value,
        }),
      });
      e.target.reset();
      showToast("Doc saved.");
      refreshCms();
    } catch (err) {
      showToast(err.message, true);
    }
  });

  document.getElementById("cms-faq-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    await api("/api/admin/faqs", {
      method: "POST",
      body: JSON.stringify({
        question: document.getElementById("faq-q").value,
        answer: document.getElementById("faq-a").value,
      }),
    });
    e.target.reset();
    showToast("FAQ added.");
    refreshCms();
  });

  async function refreshTickets() {
    const st = document.getElementById("tk-status-filter").value;
    const data = await api(`/api/admin/tickets?status=${encodeURIComponent(st)}`);
    const el = document.getElementById("admin-tickets-list");
    el.innerHTML = data.tickets.length
      ? data.tickets
          .map(
            (t) => `<div style="padding:14px; background:var(--bg-elevated); border:1px solid var(--border); border-radius:10px;">
              <div style="display:flex; justify-content:space-between; gap:10px; flex-wrap:wrap;">
                <strong>#${t.id} — ${esc(t.subject)} (by ${esc(t.username)})</strong>
                <span class="badge">${esc(t.status)} • ${esc(t.priority)}</span>
              </div>
              <p style="margin:8px 0; color:var(--silver); font-size:14px;">${esc(t.description)}</p>
              ${(t.replies || []).map((r) => `<div style="font-size:13px; margin-top:6px; padding:6px 10px; background:var(--bg-card); border-radius:6px;"><strong>${esc(r.username)}:</strong> ${esc(r.message)}</div>`).join("")}
              <form class="adm-tk-form" data-tid="${t.id}" style="display:flex; gap:8px; flex-wrap:wrap; margin-top:10px;">
                <select class="form-control" style="width:140px; min-height:38px;">
                  <option value="open" ${t.status === "open" ? "selected" : ""}>open</option>
                  <option value="in_progress" ${t.status === "in_progress" ? "selected" : ""}>in_progress</option>
                  <option value="resolved" ${t.status === "resolved" ? "selected" : ""}>resolved</option>
                  <option value="closed" ${t.status === "closed" ? "selected" : ""}>closed</option>
                </select>
                <input class="form-control" placeholder="Staff reply (optional)..." style="flex:1; min-width:180px; min-height:38px;" />
                <button class="btn btn-primary btn-sm" type="submit">Update</button>
              </form>
            </div>`
          )
          .join("")
      : `<div style="color:var(--silver);">No tickets found.</div>`;

    el.querySelectorAll(".adm-tk-form").forEach((f) => {
      f.addEventListener("submit", async (e) => {
        e.preventDefault();
        await api(`/api/admin/tickets/${f.dataset.tid}`, {
          method: "PATCH",
          body: JSON.stringify({
            status: f.querySelector("select").value,
            reply_message: f.querySelector("input").value || null,
          }),
        });
        showToast("Ticket updated.");
        await Promise.all([refreshTickets(), refreshOverview()]);
      });
    });
  }
  document.getElementById("tk-status-filter").onchange = refreshTickets;

  async function refreshLogs() {
    const q = document.getElementById("log-search").value;
    const data = await api(`/api/admin/audit-logs?q=${encodeURIComponent(q)}`);
    document.getElementById("admin-logs-body").innerHTML = data.logs
      .map(
        (l) => `<tr>
          <td>${formatDate(l.created_at)}</td>
          <td>${esc(l.actor_username)}</td>
          <td class="mono">${esc(l.action)}</td>
          <td>${esc(l.target_type)} ${esc(l.target_id)}</td>
          <td>${esc(l.details)}</td>
        </tr>`
      )
      .join("");
  }
  document.getElementById("log-search-btn").onclick = refreshLogs;

  async function refreshSettings() {
    const data = await api("/api/admin/settings");
    const s = data.settings;
    document.getElementById("set-name").value = s.site_name || "";
    document.getElementById("set-discord").value = s.discord_invite_url || "";
    document.getElementById("set-tagline").value = s.site_tagline || "";
    document.getElementById("set-lv-url").value = s.linkvertise_url || "";
    document.getElementById("set-key-hours").value = s.default_key_hours || "24";
    document.getElementById("set-maint-msg").value = s.maintenance_message || "";
    document.getElementById("set-allow-reg").checked = s.allow_registration === "true";
    document.getElementById("set-allow-keygen").checked = s.allow_self_key_gen === "true";
    document.getElementById("set-script-enabled").checked = s.script_service_enabled === "true";
    document.getElementById("set-maint-mode").checked = s.maintenance_mode === "true";
  }

  document.getElementById("admin-settings-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    await api("/api/admin/settings", {
      method: "PUT",
      body: JSON.stringify({
        settings: {
          site_name: document.getElementById("set-name").value,
          discord_invite_url: document.getElementById("set-discord").value,
          site_tagline: document.getElementById("set-tagline").value,
          linkvertise_url: document.getElementById("set-lv-url").value,
          default_key_hours: document.getElementById("set-key-hours").value,
          maintenance_message: document.getElementById("set-maint-msg").value,
          allow_registration: String(document.getElementById("set-allow-reg").checked),
          allow_self_key_gen: String(document.getElementById("set-allow-keygen").checked),
          script_service_enabled: String(document.getElementById("set-script-enabled").checked),
          maintenance_mode: String(document.getElementById("set-maint-mode").checked),
        },
      }),
    });
    showToast("Settings saved.");
    refreshLogs();
  });

  await Promise.all([refreshOverview(), refreshUsers(), refreshKeys(), refreshScripts(), refreshCms(), refreshTickets(), refreshLogs(), refreshSettings()]);
});
