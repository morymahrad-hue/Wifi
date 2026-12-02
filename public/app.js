(() => {
  "use strict";

  const API_HEADERS = { "X-Wifi-Local": "1" };
  const MASK = "••••••••••••";
  const OS_LABELS = { Windows: "ویندوز", Darwin: "مک", Linux: "لینوکس" };

  const AUTH_LABELS = {
    open: "بدون رمز",
    none: "بدون رمز",
    owe: "بدون رمز (OWE)",
    WEP: "WEP",
    WPA: "WPA",
    WPAPSK: "WPA",
    WPA2: "WPA2",
    WPA2PSK: "WPA2",
    WPA3: "WPA3",
    WPA3SAE: "WPA3",
    WPAEAP: "WPA سازمانی",
    WPA2EAP: "WPA2 سازمانی",
    WPA3Enterprise: "WPA3 سازمانی",
    "wpa-psk": "WPA/WPA2",
    "wpa-psk-sha256": "WPA2",
    sae: "WPA3",
    "wpa-none": "WPA",
    "wpa-eap": "سازمانی",
    ieee8021x: "802.1X",
  };

  const els = {
    list: document.getElementById("list"),
    status: document.getElementById("status"),
    spinner: document.getElementById("spinner"),
    notes: document.getElementById("notes"),
    search: document.getElementById("search"),
    toggleAll: document.getElementById("toggle-all"),
    reload: document.getElementById("reload"),
    toast: document.getElementById("toast"),
    osChip: document.getElementById("os-chip"),
    rowTemplate: document.getElementById("net-row"),
    emptyTemplate: document.getElementById("empty-state"),
  };

  const state = {
    networks: [],
    notes: [],
    visible: new Set(),
    query: "",
    loading: false,
    error: null,
    os: "",
  };

  const faNumber = new Intl.NumberFormat("fa-IR");

  /* ---------- data helpers ---------- */

  function normalize(list) {
    if (!Array.isArray(list)) return [];
    const result = [];
    for (const item of list) {
      if (!item || typeof item.ssid !== "string" || item.ssid.length === 0) continue;
      result.push({
        ssid: item.ssid,
        password:
          typeof item.password === "string" && item.password.length > 0 ? item.password : null,
        auth: typeof item.auth === "string" ? item.auth : null,
        encryption: typeof item.encryption === "string" ? item.encryption : null,
        note: typeof item.note === "string" ? item.note : null,
      });
    }
    return result;
  }

  function authLabel(auth) {
    if (!auth) return "";
    return Object.prototype.hasOwnProperty.call(AUTH_LABELS, auth) ? AUTH_LABELS[auth] : auth;
  }

  function setOs(os) {
    state.os = os;
    const label = OS_LABELS[os];
    els.osChip.textContent = label || "";
    els.osChip.hidden = !label;
  }

  function filtered() {
    const query = state.query.trim().toLowerCase();
    const rows = state.networks.map((net, index) => ({ net, index }));
    if (!query) return rows;
    return rows.filter(({ net }) => net.ssid.toLowerCase().includes(query));
  }

  /* ---------- rendering ---------- */

  function setStatus(text, kind) {
    els.status.textContent = text;
    els.status.dataset.kind = kind;
  }

  function buildRow(net, index) {
    const row = els.rowTemplate.content.firstElementChild.cloneNode(true);
    row.dataset.index = String(index);
    row.querySelector('[data-field="ssid"]').textContent = net.ssid;

    const auth = row.querySelector('[data-field="auth"]');
    const authText = authLabel(net.auth);
    if (authText) {
      auth.textContent = authText;
      auth.hidden = false;
    }

    const encryption = row.querySelector('[data-field="encryption"]');
    if (net.encryption) {
      encryption.textContent = net.encryption;
      encryption.hidden = false;
    }

    const note = row.querySelector('[data-field="note"]');
    if (net.note) {
      note.textContent = net.note;
      note.hidden = false;
    }

    const secret = row.querySelector('[data-field="password"]');
    const toggle = row.querySelector('[data-action="toggle"]');
    const copy = row.querySelector('[data-action="copy"]');

    if (net.password === null) {
      secret.textContent = "—";
      secret.classList.add("secret--empty");
      toggle.hidden = true;
      copy.hidden = true;
      return row;
    }

    const shown = state.visible.has(index);
    secret.textContent = shown ? net.password : MASK;
    secret.classList.toggle("secret--shown", shown);
    toggle.classList.toggle("is-on", shown);
    const label = shown ? "پنهان کردن پسورد" : "نمایش پسورد";
    toggle.setAttribute("aria-label", label);
    toggle.title = label;
    return row;
  }

  function buildEmpty(message) {
    const node = els.emptyTemplate.content.firstElementChild.cloneNode(true);
    node.querySelector('[data-field="message"]').textContent = message;
    return node;
  }

  function updateToggleAll(rows) {
    const allShown = rows.length > 0 && rows.every(({ index }) => state.visible.has(index));
    els.toggleAll.textContent = allShown ? "پنهان کردن همه" : "نمایش همه";
  }

  function render() {
    const rows = filtered();

    els.spinner.hidden = !state.loading;
    els.reload.disabled = state.loading;
    els.toggleAll.disabled = state.loading || rows.length === 0;

    if (state.loading) {
      setStatus(
        state.os === "Darwin"
          ? "در حال خواندن شبکه‌ها… اگر پنجرهٔ Keychain ظاهر شد، روی «Always Allow» کلیک کنید."
          : "در حال خواندن پروفایل‌های ذخیره‌شده…",
        "loading"
      );
    } else if (state.error) {
      setStatus(state.error, "error");
    } else if (state.networks.length === 0) {
      setStatus("هیچ شبکهٔ وای‌فای ذخیره‌شده‌ای روی این سیستم پیدا نشد.", "empty");
    } else if (rows.length === 0) {
      setStatus(`هیچ شبکه‌ای با عبارت «${state.query.trim()}» پیدا نشد.`, "empty");
    } else if (rows.length < state.networks.length) {
      const text = `${faNumber.format(rows.length)} از ${faNumber.format(state.networks.length)} شبکه`;
      setStatus(text, "ok");
    } else {
      setStatus(`${faNumber.format(state.networks.length)} شبکهٔ ذخیره‌شده`, "ok");
    }

    els.notes.replaceChildren();
    for (const note of state.notes) {
      const item = document.createElement("li");
      item.textContent = note;
      els.notes.appendChild(item);
    }
    els.notes.hidden = state.loading || state.notes.length === 0;

    const nodes = [];
    if (!state.loading && rows.length === 0) {
      nodes.push(
        buildEmpty(state.error ? "اطلاعاتی برای نمایش وجود ندارد." : "فهرست خالی است.")
      );
    } else {
      for (const { net, index } of rows) nodes.push(buildRow(net, index));
    }
    els.list.replaceChildren(...nodes);

    updateToggleAll(rows);
  }

  /* ---------- actions ---------- */

  let toastTimer = 0;

  function toast(message) {
    els.toast.textContent = message;
    els.toast.classList.add("is-visible");
    window.clearTimeout(toastTimer);
    toastTimer = window.setTimeout(() => {
      els.toast.classList.remove("is-visible");
    }, 1600);
  }

  async function copyText(text) {
    try {
      if (!navigator.clipboard || !window.isSecureContext) throw new Error("unavailable");
      await navigator.clipboard.writeText(text);
      toast("کپی شد");
      return;
    } catch {
      // Fall back to the legacy selection-based copy below.
    }

    const area = document.createElement("textarea");
    area.value = text;
    area.className = "clipboard-helper";
    area.setAttribute("readonly", "");
    document.body.appendChild(area);
    area.select();
    let copied = false;
    try {
      copied = document.execCommand("copy");
    } catch {
      copied = false;
    }
    area.remove();
    toast(copied ? "کپی شد" : "کپی ممکن نشد");
  }

  async function load() {
    if (state.loading) return;
    state.loading = true;
    state.error = null;
    state.networks = [];
    state.notes = [];
    state.visible.clear();
    render();

    let response;
    try {
      response = await fetch("/api/networks", {
        headers: API_HEADERS,
        cache: "no-store",
      });
    } catch {
      state.error =
        "ارتباط با سرور محلی برقرار نشد. مطمئن شوید «python server.py» در حال اجراست.";
      state.loading = false;
      render();
      return;
    }

    try {
      let data = null;
      try {
        data = await response.json();
      } catch {
        data = null;
      }
      if (!response.ok) {
        throw new Error((data && data.error) || `خطای سرور (${response.status})`);
      }
      if (data && typeof data.error === "string" && data.error) state.error = data.error;
      state.networks = normalize(data && data.networks);
      state.notes =
        data && Array.isArray(data.notes)
          ? data.notes.filter((note) => typeof note === "string")
          : [];
      if (data && typeof data.os === "string" && data.os) setOs(data.os);
    } catch (error) {
      state.error = error && error.message ? error.message : "خطای نامشخص.";
    } finally {
      state.loading = false;
      render();
    }
  }

  async function init() {
    if (window.location.protocol === "file:") {
      state.error =
        "این صفحه باید از طریق سرور محلی باز شود: ابتدا «python server.py» را اجرا کنید و سپس آدرس http://127.0.0.1:8765 را باز کنید.";
      render();
      return;
    }

    try {
      const response = await fetch("/api/info", { headers: API_HEADERS, cache: "no-store" });
      if (response.ok) {
        const info = await response.json();
        if (info && typeof info.os === "string") setOs(info.os);
      }
    } catch {
      // load() reports the real problem.
    }

    await load();
  }

  /* ---------- events ---------- */

  els.list.addEventListener("click", (event) => {
    const button = event.target.closest("[data-action]");
    if (!button) return;
    const row = button.closest(".net");
    if (!row) return;

    const index = Number(row.dataset.index);
    const net = state.networks[index];
    if (!net || net.password === null) return;

    if (button.dataset.action === "toggle") {
      if (state.visible.has(index)) state.visible.delete(index);
      else state.visible.add(index);

      const fresh = buildRow(net, index);
      row.replaceWith(fresh);
      const toggle = fresh.querySelector('[data-action="toggle"]');
      if (toggle) toggle.focus();
      updateToggleAll(filtered());
    } else if (button.dataset.action === "copy") {
      copyText(net.password);
    }
  });

  els.toggleAll.addEventListener("click", () => {
    const rows = filtered();
    const allShown = rows.every(({ index }) => state.visible.has(index));
    for (const { index } of rows) {
      if (allShown) state.visible.delete(index);
      else state.visible.add(index);
    }
    render();
  });

  els.search.addEventListener("input", () => {
    state.query = els.search.value;
    render();
  });

  els.reload.addEventListener("click", () => {
    load();
  });

  init();
})();
