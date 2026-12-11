"use strict";

const VIEW_META = {
  dashboard: {
    title: "داشبورد وضعیت شبکه",
    subtitle: "نمای کلی ترافیک، دستگاه‌های فعال، کنترل سرعت و وضعیت فیلترینگ",
  },
  devices: {
    title: "دستگاه‌ها و کنترل سرعت",
    subtitle: "قطع کامل اینترنت یا تعیین حداکثر سرعت دانلود و آپلود برای هر دستگاه",
  },
  history: {
    title: "تاریخچه سایت‌ها",
    subtitle: "جستجو، فیلتر زمانی و گزارش لحظه‌ای وب‌سایت‌های بازدیدشده",
  },
  blocker: {
    title: "مسدودکننده سایت",
    subtitle: "تعریف الگوهای Wildcard (مثل *.porn.*) و مشاهده تلاش‌های مسدودشده",
  },
};

const state = {
  authenticated: false,
  username: "",
  activeTab: "dashboard",
  devices: [],
  rows: [],
  rulesCount: 0,
  mode: "sites",
  timer: null,
  rulePatternEdited: false,
};

const el = {
  bootScreen: document.getElementById("boot-screen"),
  loginView: document.getElementById("login-view"),
  loginForm: document.getElementById("login-form"),
  loginUsername: document.getElementById("login-username"),
  loginUsernameError: document.getElementById("login-username-error"),
  loginPassword: document.getElementById("login-password"),
  loginPasswordError: document.getElementById("login-password-error"),
  togglePasswordBtn: document.getElementById("toggle-password-btn"),
  loginSubmitBtn: document.getElementById("login-submit-btn"),
  loginStatus: document.getElementById("login-status"),
  loginThemeToggle: document.getElementById("login-theme-toggle"),

  appShell: document.getElementById("app-shell"),
  authUserName: document.getElementById("auth-user-name"),
  logoutBtn: document.getElementById("logout-btn"),
  mobileLogoutBtn: document.getElementById("mobile-logout-btn"),
  themeToggle: document.getElementById("theme-toggle"),
  mobileThemeToggle: document.getElementById("mobile-theme-toggle"),

  viewTitle: document.getElementById("view-title"),
  viewSubtitle: document.getElementById("view-subtitle"),
  navDevicesBadge: document.getElementById("nav-devices-badge"),
  navHistoryBadge: document.getElementById("nav-history-badge"),
  navBlockerBadge: document.getElementById("nav-blocker-badge"),

  captureBadge: document.getElementById("capture-badge"),
  blockerBadge: document.getElementById("blocker-badge"),
  shaperBadge: document.getElementById("shaper-badge"),
  autoRefresh: document.getElementById("auto-refresh"),
  exportLink: document.getElementById("export-csv-link"),

  // Dashboard & KPIs
  statSites: document.getElementById("stat-sites"),
  statHits: document.getElementById("stat-hits"),
  statDevices: document.getElementById("stat-devices"),
  statPolicies: document.getElementById("stat-policies"),
  statRules: document.getElementById("stat-rules"),
  statDb: document.getElementById("stat-db"),
  dashDevicesSub: document.getElementById("dash-devices-sub"),
  dashSitesSub: document.getElementById("dash-sites-sub"),
  dashPoliciesSub: document.getElementById("dash-policies-sub"),
  dashRulesSub: document.getElementById("dash-rules-sub"),
  dashTopDevice: document.getElementById("dash-top-device"),
  dashTopSort: document.getElementById("dash-top-sort"),
  dashTopDomains: document.getElementById("dash-top-domains"),
  dashDevicesList: document.getElementById("dash-devices-list"),
  dashRecentList: document.getElementById("dash-recent-list"),
  dashBlockedList: document.getElementById("dash-blocked-list"),

  // History
  lastUpdated: document.getElementById("last-updated"),
  deviceChips: document.getElementById("device-chips"),
  filterForm: document.getElementById("filter-form"),
  filterDevice: document.getElementById("filter-device"),
  filterHours: document.getElementById("filter-hours"),
  filterMode: document.getElementById("filter-mode"),
  filterQ: document.getElementById("filter-q"),
  filterNoise: document.getElementById("filter-noise"),
  colHitsLabel: document.getElementById("col-hits-label"),
  table: document.getElementById("visits-table"),
  tbody: document.getElementById("visits-tbody"),
  sortStatus: document.getElementById("sort-status"),

  // Dialogs
  detailDialog: document.getElementById("detail-dialog"),
  detailTitle: document.getElementById("detail-dialog-title"),
  detailBody: document.getElementById("detail-dialog-body"),
  clearDialog: document.getElementById("clear-dialog"),
  clearDesc: document.getElementById("clear-dialog-desc"),
  openClearBtn: document.getElementById("open-clear-btn"),

  // Blocker controls
  ruleForm: document.getElementById("rule-form"),
  rulePattern: document.getElementById("rule-pattern"),
  rulePatternError: document.getElementById("rule-pattern-error"),
  ruleTarget: document.getElementById("rule-target"),
  ruleNote: document.getElementById("rule-note"),
  ruleSubmitBtn: document.getElementById("rule-submit-btn"),
  ruleStatus: document.getElementById("rule-status"),
  rulesTbody: document.getElementById("rules-tbody"),
  blockedEventsCount: document.getElementById("blocked-events-count"),
  blockedLogsTbody: document.getElementById("blocked-logs-tbody"),
  clearBlockedLogsBtn: document.getElementById("clear-blocked-logs-btn"),

  // Device policies (speed / full block)
  policyForm: document.getElementById("policy-form"),
  policyMac: document.getElementById("policy-mac"),
  policyMacError: document.getElementById("policy-mac-error"),
  policyBlockedAll: document.getElementById("policy-blocked-all"),
  policyDownKbps: document.getElementById("policy-down-kbps"),
  policyDownError: document.getElementById("policy-down-error"),
  policyUpKbps: document.getElementById("policy-up-kbps"),
  policyUpError: document.getElementById("policy-up-error"),
  policyNote: document.getElementById("policy-note"),
  policySubmitBtn: document.getElementById("policy-submit-btn"),
  policyStatus: document.getElementById("policy-status"),
  policiesTbody: document.getElementById("policies-tbody"),
};

// ---------------------------------------------------------------------------
// Dark Mode Toggle
// ---------------------------------------------------------------------------
function getSystemScheme() {
  return window.matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light";
}

function getEffectiveScheme() {
  const meta = document.querySelector('meta[name="color-scheme"]');
  const cur = meta?.content || "light dark";
  return cur === "light dark" ? getSystemScheme() : cur;
}

function toggleColorScheme() {
  const meta = document.querySelector('meta[name="color-scheme"]');
  const next = getEffectiveScheme() === "dark" ? "light" : "dark";
  const apply = () => {
    meta.content = next;
    try {
      localStorage.setItem("color-scheme", next);
    } catch (_) {}
  };
  if (document.startViewTransition && !window.matchMedia("(prefers-reduced-motion: reduce)").matches) {
    document.startViewTransition(apply);
  } else {
    apply();
  }
}

for (const btn of [el.themeToggle, el.mobileThemeToggle, el.loginThemeToggle]) {
  btn?.addEventListener("click", toggleColorScheme);
}

// ---------------------------------------------------------------------------
// Auth & Protected Fetch Wrapper
// ---------------------------------------------------------------------------
function showBoot(visible) {
  el.bootScreen.hidden = !visible;
}

function showLoginScreen(message = "", isError = false) {
  state.authenticated = false;
  if (state.timer) {
    clearInterval(state.timer);
    state.timer = null;
  }
  el.loginForm?.reset();
  dirtyFields.delete(el.loginUsername);
  dirtyFields.delete(el.loginPassword);
  setFieldValidation(el.loginUsername, el.loginUsernameError, "");
  setFieldValidation(el.loginPassword, el.loginPasswordError, "");
  showBoot(false);
  el.appShell.hidden = true;
  el.loginView.hidden = false;
  el.loginStatus.classList.toggle("is-error", Boolean(isError));
  el.loginStatus.textContent = message;
  el.loginUsername.focus();
}

function showAppShell(username) {
  state.authenticated = true;
  state.username = username || "admin";
  if (el.authUserName) el.authUserName.textContent = state.username;
  showBoot(false);
  el.loginView.hidden = true;
  el.appShell.hidden = false;
  const initialHash = (window.location.hash || "").replace(/^#/, "");
  const startTab = VIEW_META[initialHash] ? initialHash : "dashboard";
  switchTab(startTab, false);
}

async function apiFetch(url, options = {}) {
  const res = await fetch(url, options);
  if (res.status === 401 && url !== "/api/login") {
    showLoginScreen("نشست شما منقضی شده است. لطفاً دوباره وارد شوید.", true);
    throw new Error("Unauthorized");
  }
  return res;
}

// Accessible form error helper (supports :has() + :user-invalid fallback)
const dirtyFields = new WeakSet();
const supportsHasSelector = typeof CSS !== "undefined" && CSS.supports && CSS.supports("selector(:has(a))");
const supportsUserInvalid = typeof CSS !== "undefined" && CSS.supports && CSS.supports("selector(:user-invalid)");

function linkFieldError(fieldEl, shown) {
  const errId = fieldEl?.dataset?.error;
  if (!errId) return;
  const ids = (fieldEl.getAttribute("aria-describedby") || "")
    .split(/\s+/)
    .filter((id) => id && id !== errId);
  if (shown) ids.push(errId);
  if (ids.length) fieldEl.setAttribute("aria-describedby", ids.join(" "));
  else fieldEl.removeAttribute("aria-describedby");
}

function setFieldValidation(fieldEl, errSpan, msg) {
  errSpan.textContent = msg;
  fieldEl.setCustomValidity(msg);
  fieldEl.setAttribute("aria-invalid", msg ? "true" : "false");
  linkFieldError(fieldEl, Boolean(msg));
  if (!supportsUserInvalid) {
    fieldEl.classList.toggle("user-invalid-fallback", Boolean(msg));
  }
  if (!supportsHasSelector || !supportsUserInvalid) {
    const parentField = fieldEl.closest(".field");
    if (parentField) parentField.classList.toggle("has-error-fallback", Boolean(msg));
  }
}

// Login form interactions
for (const inp of [el.loginUsername, el.loginPassword]) {
  inp?.setAttribute("aria-invalid", "false");
}

el.togglePasswordBtn?.addEventListener("click", () => {
  const shown = el.loginPassword.type === "text";
  el.loginPassword.type = shown ? "password" : "text";
  el.togglePasswordBtn.setAttribute("aria-pressed", shown ? "false" : "true");
  el.togglePasswordBtn.setAttribute("aria-label", shown ? "نمایش رمز عبور" : "مخفی کردن رمز عبور");
  el.togglePasswordBtn.textContent = shown ? "نمایش" : "مخفی";
});

function validateLoginUser() {
  return (el.loginUsername.value || "").trim() ? "" : "لطفاً نام کاربری را وارد کنید.";
}

function validateLoginPass() {
  return (el.loginPassword.value || "") ? "" : "لطفاً رمز عبور را وارد کنید.";
}

el.loginUsername?.addEventListener("input", () => {
  dirtyFields.add(el.loginUsername);
  if (el.loginUsernameError.textContent) setFieldValidation(el.loginUsername, el.loginUsernameError, "");
});
el.loginUsername?.addEventListener("blur", () => {
  if (dirtyFields.has(el.loginUsername)) setFieldValidation(el.loginUsername, el.loginUsernameError, validateLoginUser());
});
el.loginPassword?.addEventListener("input", () => {
  dirtyFields.add(el.loginPassword);
  if (el.loginPasswordError.textContent) setFieldValidation(el.loginPassword, el.loginPasswordError, "");
});
el.loginPassword?.addEventListener("blur", () => {
  if (dirtyFields.has(el.loginPassword)) setFieldValidation(el.loginPassword, el.loginPasswordError, validateLoginPass());
});

el.loginForm?.addEventListener("submit", async (e) => {
  e.preventDefault();
  const uErr = validateLoginUser();
  const pErr = validateLoginPass();
  setFieldValidation(el.loginUsername, el.loginUsernameError, uErr);
  setFieldValidation(el.loginPassword, el.loginPasswordError, pErr);
  if (uErr) {
    el.loginUsername.focus();
    return;
  }
  if (pErr) {
    el.loginPassword.focus();
    return;
  }

  el.loginStatus.classList.remove("is-error");
  el.loginStatus.textContent = "";
  el.loginSubmitBtn.disabled = true;
  try {
    const res = await fetch("/api/login", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        username: el.loginUsername.value.trim(),
        password: el.loginPassword.value,
      }),
    });
    const data = await res.json();
    if (!res.ok || !data.ok) {
      el.loginStatus.classList.add("is-error");
      el.loginStatus.textContent = data.error || "ورود ناموفق بود.";
      el.loginPassword.select();
      el.loginPassword.focus();
      return;
    }
    el.loginForm.reset();
    showAppShell(data.username);
    await refreshData();
    scheduleRefresh();
  } catch (err) {
    el.loginStatus.classList.add("is-error");
    el.loginStatus.textContent = "خطا در برقراری ارتباط با روتر.";
  } finally {
    el.loginSubmitBtn.disabled = false;
  }
});

async function performLogout() {
  try {
    await fetch("/api/logout", { method: "POST", headers: { "Content-Type": "application/json" }, body: "{}" });
  } catch (_) {}
  showLoginScreen("با موفقیت خارج شدید.", false);
}

for (const btn of [el.logoutBtn, el.mobileLogoutBtn]) {
  btn?.addEventListener("click", performLogout);
}

// ---------------------------------------------------------------------------
// Menu / Tab Navigation
// ---------------------------------------------------------------------------
function switchTab(tabName, updateHash = true) {
  const target = VIEW_META[tabName] ? tabName : "dashboard";
  state.activeTab = target;

  document.querySelectorAll(".view-section").forEach((sec) => {
    sec.hidden = sec.dataset.view !== target;
  });

  document.querySelectorAll(".nav-tab[data-nav]").forEach((btn) => {
    const active = btn.dataset.nav === target;
    if (active) btn.setAttribute("aria-current", "page");
    else btn.removeAttribute("aria-current");
  });

  const meta = VIEW_META[target];
  if (el.viewTitle) el.viewTitle.textContent = meta.title;
  if (el.viewSubtitle) el.viewSubtitle.textContent = meta.subtitle;

  if (updateHash && window.location.hash !== `#${target}`) {
    history.replaceState(null, "", `#${target}`);
  }
}

document.querySelectorAll(".nav-tab[data-nav]").forEach((btn) => {
  btn.addEventListener("click", () => {
    switchTab(btn.dataset.nav, true);
  });
});

document.querySelectorAll("[data-jump]").forEach((btn) => {
  btn.addEventListener("click", () => {
    switchTab(btn.dataset.jump, true);
  });
});

window.addEventListener("hashchange", () => {
  if (!state.authenticated) return;
  const h = (window.location.hash || "").replace(/^#/, "");
  if (VIEW_META[h]) switchTab(h, false);
});

// ---------------------------------------------------------------------------
// Native Dialog Support (Clear History + Details)
// ---------------------------------------------------------------------------
if (!("command" in HTMLButtonElement.prototype)) {
  el.openClearBtn?.addEventListener("click", () => el.clearDialog?.showModal());
}

el.clearDialog?.addEventListener("close", async () => {
  if (el.clearDialog.returnValue !== "confirm") return;
  const mac = el.filterDevice.value;
  try {
    await apiFetch("/api/clear", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ mac }),
    });
    await refreshOverviewOnly();
  } catch (err) {
    console.error("Failed to clear history:", err);
  }
});

el.openClearBtn?.addEventListener("click", () => {
  const mac = el.filterDevice.value;
  const devName = mac ? el.filterDevice.options[el.filterDevice.selectedIndex]?.textContent : "همه دستگاه‌ها";
  el.clearDesc.textContent = mac
    ? `آیا تاریخچه بازدیدهای «${devName}» پاک شود؟ قوانین مسدودسازی و محدودیت سرعت حفظ خواهند شد.`
    : "آیا کل تاریخچه سایت‌های ثبت‌شده پاک شود؟ این عملیات قابل بازگشت نیست.";
});

// ---------------------------------------------------------------------------
// Sortable Visits Table
// ---------------------------------------------------------------------------
function sortRows(rows, colIdx, type, direction) {
  const mul = direction === "ascending" ? 1 : -1;
  return rows.sort((a, b) => {
    const ca = a.children[colIdx];
    const cb = b.children[colIdx];
    const va = ca?.dataset.sort ?? ca?.textContent.trim() ?? "";
    const vb = cb?.dataset.sort ?? cb?.textContent.trim() ?? "";
    if (type === "number") {
      return (Number(va) - Number(vb)) * mul;
    }
    return va.localeCompare(vb, "fa") * mul;
  });
}

function reorderRows(tbody, orderedRows) {
  const frag = document.createDocumentFragment();
  for (const r of orderedRows) frag.appendChild(r);
  tbody.appendChild(frag);
}

function sortByHeaderButton(button, toggleDirection = true) {
  const th = button.closest("th");
  const table = button.closest("table");
  const tbody = table?.querySelector("tbody");
  if (!th || !tbody) return;

  const headers = [...th.parentElement.children];
  const colIdx = headers.indexOf(th);
  const type = th.dataset.type || "text";
  const current = th.getAttribute("aria-sort");
  const nextDir = toggleDirection ? (current === "ascending" ? "descending" : "ascending") : current;
  if (!nextDir) return;

  for (const h of headers) {
    if (h !== th) h.removeAttribute("aria-sort");
  }
  th.setAttribute("aria-sort", nextDir);

  const dataRows = [...tbody.rows].filter((r) => !r.querySelector(".empty-cell"));
  if (!dataRows.length) return;

  reorderRows(tbody, sortRows(dataRows, colIdx, type, nextDir));
  const label = button.textContent.trim();
  const dirFa = nextDir === "ascending" ? "صعودی" : "نزولی";
  el.sortStatus.textContent = `مرتب‌سازی بر اساس ${label} (${dirFa})`;
}

if (el.table) {
  for (const button of el.table.querySelectorAll('thead button[command="--sort"]')) {
    button.addEventListener("click", () => sortByHeaderButton(button, true));
  }
}

// ---------------------------------------------------------------------------
// Blocker Rule Form Validation & API Actions
// ---------------------------------------------------------------------------
function validateRulePatternValue(raw) {
  const v = (raw || "").trim().toLowerCase();
  if (!v) return "لطفاً الگوی دامنه یا سایت را وارد کنید.";
  if (v.length < 3) return "الگو باید حداقل ۳ کاراکتر داشته باشد.";
  const cleaned = v.includes("://") ? v.split("://", 2)[1].split("/", 1)[0] : v;
  if (!/^[a-z0-9*._-]+$/.test(cleaned)) {
    return "فقط حروف انگلیسی، اعداد، نقطه، خط‌تیره و ستاره (*) مجاز است.";
  }
  const core = cleaned.replace(/[*.\-_]/g, "");
  if (core.length < 2) {
    return "الگو بیش از حد کلی است (حداقل ۲ حرف/عدد واقعی لازم است).";
  }
  return "";
}

function setPatternError(msg) {
  el.rulePatternError.textContent = msg;
  el.rulePattern.setCustomValidity(msg);
  el.rulePattern.setAttribute("aria-invalid", msg ? "true" : "false");
}

el.rulePattern?.addEventListener("input", () => {
  state.rulePatternEdited = true;
  if (el.rulePatternError.textContent) {
    setPatternError("");
  }
});

el.rulePattern?.addEventListener("blur", () => {
  if (!state.rulePatternEdited) return;
  setPatternError(validateRulePatternValue(el.rulePattern.value));
});

async function addBlockRule(pattern, targetMac, note) {
  el.ruleStatus.classList.remove("is-error");
  el.ruleStatus.textContent = "";
  el.ruleSubmitBtn.disabled = true;
  try {
    const res = await apiFetch("/api/rules", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ pattern, target_mac: targetMac, note }),
    });
    const data = await res.json();
    if (!res.ok || !data.ok) {
      el.ruleStatus.classList.add("is-error");
      el.ruleStatus.textContent = data.error || "ثبت محدودیت با خطا مواجه شد.";
      return false;
    }
    el.ruleStatus.textContent = `محدودیت «${pattern}» با موفقیت فعال شد.`;
    renderRules(data);
    await refreshOverviewOnly();
    return true;
  } catch (err) {
    if (err.message !== "Unauthorized") {
      el.ruleStatus.classList.add("is-error");
      el.ruleStatus.textContent = "خطا در ارتباط با روتر.";
    }
    return false;
  } finally {
    el.ruleSubmitBtn.disabled = false;
  }
}

el.ruleForm?.addEventListener("submit", async (e) => {
  e.preventDefault();
  const err = validateRulePatternValue(el.rulePattern.value);
  setPatternError(err);
  if (err) {
    el.rulePattern.focus();
    return;
  }
  const ok = await addBlockRule(el.rulePattern.value.trim(), el.ruleTarget.value, el.ruleNote.value.trim());
  if (ok) {
    el.rulePattern.value = "";
    el.ruleNote.value = "";
    state.rulePatternEdited = false;
    setPatternError("");
  }
});

el.clearBlockedLogsBtn?.addEventListener("click", async () => {
  try {
    const res = await apiFetch("/api/rules/clear_logs", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: "{}",
    });
    if (res.ok) {
      const data = await res.json();
      renderRules(data);
      await refreshOverviewOnly();
    }
  } catch (err) {
    console.error(err);
  }
});

// ---------------------------------------------------------------------------
// Per-Device Full Block & Speed Limit Controls
// ---------------------------------------------------------------------------
if (el.policyBlockedAll && !("switch" in HTMLInputElement.prototype)) {
  el.policyBlockedAll.setAttribute("role", "switch");
  el.policyBlockedAll.classList.add("switch-polyfill");
}

for (const initEl of [el.policyMac, el.policyDownKbps, el.policyUpKbps]) {
  initEl?.setAttribute("aria-invalid", "false");
}

function validatePolicyMacField() {
  return el.policyMac.value ? "" : "لطفاً یک دستگاه را از فهرست انتخاب کنید.";
}

function validateSpeedField(inputEl, labelFa) {
  if (inputEl.disabled) return "";
  const raw = (inputEl.value ?? "").trim();
  if (raw === "") return `مقدار ${labelFa} را وارد کنید (۰ برای نامحدود).`;
  if (!/^\d+$/.test(raw)) return `${labelFa} باید یک عدد صحیح نامنفی باشد.`;
  const n = Number(raw);
  if (n < 0 || n > 1000000) return `${labelFa} باید بین ۰ تا ۱,۰۰۰,۰۰۰ کیلوبیت بر ثانیه باشد.`;
  if (n > 0 && n < 64) return `حداقل ${labelFa} مجاز ۶۴ کیلوبیت بر ثانیه است (یا ۰ برای نامحدود).`;
  return "";
}

function syncPolicySpeedDisabledState() {
  const blk = el.policyBlockedAll.checked;
  el.policyDownKbps.disabled = blk;
  el.policyUpKbps.disabled = blk;
  if (blk) {
    setFieldValidation(el.policyDownKbps, el.policyDownError, "");
    setFieldValidation(el.policyUpKbps, el.policyUpError, "");
    el.policySubmitBtn.textContent = "قطع کامل اینترنت";
  } else {
    el.policySubmitBtn.textContent = "اعمال محدودیت";
  }
}

el.policyMac?.addEventListener("change", () => {
  dirtyFields.add(el.policyMac);
  setFieldValidation(el.policyMac, el.policyMacError, validatePolicyMacField());
  const selected = state.devices.find((d) => d.mac === el.policyMac.value);
  if (selected && selected.policy) {
    el.policyBlockedAll.checked = Boolean(selected.policy.blocked_all);
    el.policyDownKbps.value = String(selected.policy.down_kbps || 0);
    el.policyUpKbps.value = String(selected.policy.up_kbps || 0);
    el.policyNote.value = selected.policy.note || "";
    syncPolicySpeedDisabledState();
  }
});

el.policyMac?.addEventListener("blur", () => {
  if (dirtyFields.has(el.policyMac)) {
    setFieldValidation(el.policyMac, el.policyMacError, validatePolicyMacField());
  }
});

for (const [inp, errEl, label] of [
  [el.policyDownKbps, el.policyDownError, "سقف دانلود"],
  [el.policyUpKbps, el.policyUpError, "سقف آپلود"],
]) {
  inp?.addEventListener("input", () => {
    dirtyFields.add(inp);
    if (errEl.textContent) setFieldValidation(inp, errEl, "");
  });
  inp?.addEventListener("blur", () => {
    if (!dirtyFields.has(inp)) return;
    setFieldValidation(inp, errEl, validateSpeedField(inp, label));
  });
}

el.policyBlockedAll?.addEventListener("change", syncPolicySpeedDisabledState);

document.querySelectorAll(".preset-btn").forEach((btn) => {
  btn.addEventListener("click", () => {
    const isBlk = btn.dataset.block === "1";
    el.policyBlockedAll.checked = isBlk;
    if (!isBlk) {
      el.policyDownKbps.value = btn.dataset.down || "0";
      el.policyUpKbps.value = btn.dataset.up || "0";
    }
    syncPolicySpeedDisabledState();
    if (!el.policyMac.value) {
      el.policyStatus.classList.remove("is-error");
      el.policyStatus.textContent = "دستگاه مورد نظر را انتخاب کنید و سپس دکمه «اعمال محدودیت» را بزنید.";
      el.policyMac.focus();
    }
  });
});

function formatKbps(kbps) {
  const n = Number(kbps || 0);
  if (!n) return "نامحدود";
  if (n >= 1024 && n % 1024 === 0) return `${n / 1024} Mbps (${n} Kbps)`;
  if (n >= 1024) return `${(n / 1024).toFixed(1)} Mbps (${n} Kbps)`;
  return `${n} Kbps`;
}

async function saveDevicePolicy(mac, blockedAll, downKbps, upKbps, note, deviceLabel = "") {
  el.policyStatus.classList.remove("is-error");
  el.policyStatus.textContent = "";
  el.policySubmitBtn.disabled = true;
  try {
    const res = await apiFetch("/api/policies", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        mac,
        blocked_all: Boolean(blockedAll),
        down_kbps: Number(downKbps || 0),
        up_kbps: Number(upKbps || 0),
        note: note || "",
      }),
    });
    const data = await res.json();
    if (!res.ok || !data.ok) {
      el.policyStatus.classList.add("is-error");
      el.policyStatus.textContent = data.error || "ذخیره تنظیمات دستگاه ناموفق بود.";
      return false;
    }
    const label = deviceLabel || mac;
    if (blockedAll) {
      el.policyStatus.textContent = `اینترنت دستگاه «${label}» به‌طور کامل قطع شد.`;
    } else if (downKbps > 0 || upKbps > 0) {
      el.policyStatus.textContent = `محدودیت سرعت برای «${label}» ذخیره و فعال شد.`;
    } else {
      el.policyStatus.textContent = `محدودیت‌های دستگاه «${label}» برداشته شد و سرعت آزاد است.`;
    }
    await refreshOverviewOnly();
    return true;
  } catch (err) {
    if (err.message !== "Unauthorized") {
      el.policyStatus.classList.add("is-error");
      el.policyStatus.textContent = "خطا در ارتباط با روتر.";
    }
    return false;
  } finally {
    el.policySubmitBtn.disabled = false;
  }
}

el.policyForm?.addEventListener("submit", async (e) => {
  e.preventDefault();
  const macErr = validatePolicyMacField();
  const downErr = validateSpeedField(el.policyDownKbps, "سقف دانلود");
  const upErr = validateSpeedField(el.policyUpKbps, "سقف آپلود");
  setFieldValidation(el.policyMac, el.policyMacError, macErr);
  setFieldValidation(el.policyDownKbps, el.policyDownError, downErr);
  setFieldValidation(el.policyUpKbps, el.policyUpError, upErr);
  if (macErr) {
    el.policyMac.focus();
    return;
  }
  if (downErr) {
    el.policyDownKbps.focus();
    return;
  }
  if (upErr) {
    el.policyUpKbps.focus();
    return;
  }
  const mac = el.policyMac.value;
  const devObj = state.devices.find((d) => d.mac === mac);
  const devName = devObj ? devObj.name : mac;
  const blk = el.policyBlockedAll.checked;
  const downVal = blk ? 0 : Number(el.policyDownKbps.value || 0);
  const upVal = blk ? 0 : Number(el.policyUpKbps.value || 0);
  await saveDevicePolicy(mac, blk, downVal, upVal, el.policyNote.value.trim(), devName);
});

function focusDevicePolicyEditor(d) {
  const pol = d.policy || { blocked_all: false, down_kbps: 0, up_kbps: 0, note: "" };
  switchTab("devices", true);
  el.policyMac.value = d.mac;
  el.policyBlockedAll.checked = false;
  el.policyDownKbps.value = String(pol.down_kbps || 1024);
  el.policyUpKbps.value = String(pol.up_kbps || 512);
  el.policyNote.value = pol.note || "";
  syncPolicySpeedDisabledState();
  el.policyForm.scrollIntoView({ behavior: "smooth", block: "nearest" });
  el.policyDownKbps.focus();
}

function renderDevicePoliciesTable(devices) {
  if (!el.policiesTbody) return;
  el.policiesTbody.textContent = "";
  if (!devices || !devices.length) {
    const tr = document.createElement("tr");
    const td = document.createElement("td");
    td.colSpan = 5;
    td.className = "empty-cell";
    td.textContent = "هنوز دستگاهی شناسایی نشده است.";
    tr.appendChild(td);
    el.policiesTbody.appendChild(tr);
    return;
  }

  for (const d of devices) {
    const pol = d.policy || { blocked_all: false, down_kbps: 0, up_kbps: 0, note: "" };
    const tr = document.createElement("tr");

    const devTh = document.createElement("th");
    devTh.scope = "row";
    const nameWrap = document.createElement("span");
    nameWrap.className = "device-chip-title";
    const dot = document.createElement("span");
    dot.className = d.online ? "dot online" : "dot";
    dot.setAttribute("aria-hidden", "true");
    const nm = document.createElement("span");
    nm.textContent = d.name;
    nameWrap.append(dot, nm);
    const sub = document.createElement("span");
    sub.className = "sub-meta ltr-token";
    sub.dir = "ltr";
    sub.textContent = d.ip ? `${d.ip} · ${d.mac}` : d.mac;
    devTh.append(nameWrap, sub);
    tr.appendChild(devTh);

    const statusTd = document.createElement("td");
    const stBadge = document.createElement("span");
    if (pol.blocked_all) {
      stBadge.className = "badge badge-blocked";
      stBadge.textContent = "اینترنت کاملاً مسدود";
    } else if (pol.down_kbps > 0 || pol.up_kbps > 0) {
      stBadge.className = "badge badge-limited";
      stBadge.textContent = "محدودیت سرعت فعال";
    } else {
      stBadge.className = "badge badge-active";
      stBadge.textContent = "آزاد (نامحدود)";
    }
    statusTd.appendChild(stBadge);
    if (pol.note) {
      const noteSpan = document.createElement("span");
      noteSpan.className = "sub-meta";
      noteSpan.textContent = pol.note;
      statusTd.appendChild(noteSpan);
    }
    tr.appendChild(statusTd);

    const downTd = document.createElement("td");
    downTd.className = "ltr-token";
    downTd.dir = "ltr";
    downTd.textContent = pol.blocked_all ? "0 Kbps" : formatKbps(pol.down_kbps);
    tr.appendChild(downTd);

    const upTd = document.createElement("td");
    upTd.className = "ltr-token";
    upTd.dir = "ltr";
    upTd.textContent = pol.blocked_all ? "0 Kbps" : formatKbps(pol.up_kbps);
    tr.appendChild(upTd);

    const actTd = document.createElement("td");
    const actWrap = document.createElement("div");
    actWrap.className = "row-actions";

    const blkBtn = document.createElement("button");
    blkBtn.type = "button";
    blkBtn.className = pol.blocked_all ? "btn-small btn-secondary" : "btn-small btn-danger";
    blkBtn.textContent = pol.blocked_all ? "وصل اینترنت" : "قطع اینترنت";
    blkBtn.addEventListener("click", async () => {
      if (pol.blocked_all) {
        await saveDevicePolicy(d.mac, false, pol.down_kbps || 0, pol.up_kbps || 0, pol.note || "", d.name);
      } else {
        await saveDevicePolicy(d.mac, true, 0, 0, pol.note || "", d.name);
      }
    });
    actWrap.appendChild(blkBtn);

    const editBtn = document.createElement("button");
    editBtn.type = "button";
    editBtn.className = "btn-small btn-secondary";
    editBtn.textContent = "تنظیم سرعت";
    editBtn.addEventListener("click", () => focusDevicePolicyEditor(d));
    actWrap.appendChild(editBtn);

    const histBtn = document.createElement("button");
    histBtn.type = "button";
    histBtn.className = "btn-small btn-secondary";
    histBtn.textContent = "سایت‌ها";
    histBtn.addEventListener("click", async () => {
      el.filterDevice.value = d.mac;
      switchTab("history", true);
      await refreshOverviewOnly();
    });
    actWrap.appendChild(histBtn);

    if (pol.blocked_all || pol.down_kbps > 0 || pol.up_kbps > 0) {
      const clearBtn = document.createElement("button");
      clearBtn.type = "button";
      clearBtn.className = "btn-small btn-secondary";
      clearBtn.textContent = "حذف محدودیت";
      clearBtn.addEventListener("click", async () => {
        await saveDevicePolicy(d.mac, false, 0, 0, "", d.name);
      });
      actWrap.appendChild(clearBtn);
    }

    actTd.appendChild(actWrap);
    tr.appendChild(actTd);
    el.policiesTbody.appendChild(tr);
  }
}

// ---------------------------------------------------------------------------
// Blocker Rules & Logs Rendering
// ---------------------------------------------------------------------------
function renderRules(data) {
  const activeCount = (data.rules || []).filter((r) => r.enabled).length;
  state.rulesCount = activeCount;
  if (el.navBlockerBadge) el.navBlockerBadge.textContent = activeCount.toLocaleString("fa-IR");
  if (el.statRules) el.statRules.textContent = `${activeCount.toLocaleString("fa-IR")} قانون`;

  el.blockerBadge.textContent = activeCount
    ? `سپر دامنه فعال (${activeCount.toLocaleString("fa-IR")} قانون)`
    : "سپر دامنه غیرفعال";
  el.blockerBadge.classList.toggle("is-shield", activeCount > 0);

  el.rulesTbody.textContent = "";
  const rules = data.rules || [];
  if (!rules.length) {
    const tr = document.createElement("tr");
    const td = document.createElement("td");
    td.colSpan = 6;
    td.className = "empty-cell";
    td.textContent = "هنوز هیچ محدودیتی تعریف نشده است.";
    tr.appendChild(td);
    el.rulesTbody.appendChild(tr);
  } else {
    for (const r of rules) {
      const tr = document.createElement("tr");

      const patTh = document.createElement("th");
      patTh.scope = "row";
      const code = document.createElement("code");
      code.className = "ltr-token";
      code.dir = "ltr";
      code.textContent = r.pattern;
      patTh.appendChild(code);
      tr.appendChild(patTh);

      const targetTd = document.createElement("td");
      targetTd.textContent = r.target_name;
      tr.appendChild(targetTd);

      const noteTd = document.createElement("td");
      noteTd.textContent = r.note || "-";
      tr.appendChild(noteTd);

      const hitsTd = document.createElement("td");
      hitsTd.textContent = r.hit_count.toLocaleString("fa-IR");
      if (r.last_blocked_str && r.last_blocked_str !== "-") {
        const sub = document.createElement("span");
        sub.className = "sub-meta ltr-token";
        sub.dir = "ltr";
        sub.textContent = r.last_blocked_str;
        hitsTd.appendChild(sub);
      }
      tr.appendChild(hitsTd);

      const stTd = document.createElement("td");
      const badge = document.createElement("span");
      badge.className = r.enabled ? "badge badge-active" : "badge";
      badge.textContent = r.enabled ? "فعال" : "غیرفعال";
      stTd.appendChild(badge);
      tr.appendChild(stTd);

      const actTd = document.createElement("td");
      const wrap = document.createElement("div");
      wrap.className = "row-actions";

      const toggleBtn = document.createElement("button");
      toggleBtn.type = "button";
      toggleBtn.className = "btn-small btn-secondary";
      toggleBtn.textContent = r.enabled ? "توقف" : "فعال‌سازی";
      toggleBtn.addEventListener("click", async () => {
        const res = await apiFetch("/api/rules/toggle", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ id: r.id, enabled: !r.enabled }),
        });
        if (res.ok) {
          renderRules(await res.json());
          await refreshOverviewOnly();
        }
      });

      const delBtn = document.createElement("button");
      delBtn.type = "button";
      delBtn.className = "btn-small btn-danger";
      delBtn.textContent = "حذف";
      delBtn.addEventListener("click", async () => {
        const res = await apiFetch("/api/rules/delete", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ id: r.id }),
        });
        if (res.ok) {
          renderRules(await res.json());
          await refreshOverviewOnly();
        }
      });

      wrap.append(toggleBtn, delBtn);
      actTd.appendChild(wrap);
      tr.appendChild(actTd);
      el.rulesTbody.appendChild(tr);
    }
  }

  const events = data.blocked_events || [];
  el.blockedEventsCount.textContent = events.length.toLocaleString("fa-IR");
  el.blockedLogsTbody.textContent = "";
  if (!events.length) {
    const tr = document.createElement("tr");
    const td = document.createElement("td");
    td.colSpan = 5;
    td.className = "empty-cell";
    td.textContent = "هنوز تلاش مسدودشده‌ای ثبت نشده است.";
    tr.appendChild(td);
    el.blockedLogsTbody.appendChild(tr);
    return;
  }

  for (const ev of events) {
    const tr = document.createElement("tr");

    const tTd = document.createElement("td");
    tTd.className = "ltr-token";
    tTd.dir = "ltr";
    tTd.textContent = ev.time_str;
    tr.appendChild(tTd);

    const dTd = document.createElement("td");
    dTd.textContent = ev.device_name;
    tr.appendChild(dTd);

    const hTd = document.createElement("td");
    const hc = document.createElement("code");
    hc.className = "ltr-token";
    hc.dir = "ltr";
    hc.textContent = ev.host;
    hTd.appendChild(hc);
    tr.appendChild(hTd);

    const pTd = document.createElement("td");
    const pc = document.createElement("code");
    pc.className = "ltr-token";
    pc.dir = "ltr";
    pc.textContent = ev.pattern;
    pTd.appendChild(pc);
    tr.appendChild(pTd);

    const prTd = document.createElement("td");
    const pb = document.createElement("span");
    pb.className = "badge badge-blocked";
    pb.textContent = ev.proto;
    prTd.appendChild(pb);
    tr.appendChild(prTd);

    el.blockedLogsTbody.appendChild(tr);
  }
}

async function refreshRulesOnly() {
  if (!state.authenticated) return;
  try {
    const res = await apiFetch("/api/rules");
    if (res.ok) renderRules(await res.json());
  } catch (err) {
    if (err.message !== "Unauthorized") console.error(err);
  }
}

function formatBytes(bytes) {
  const n = Number(bytes || 0);
  if (n <= 0) return "0 B";
  if (n < 1024) return `${n} B`;
  if (n < 1048576) return `${(n / 1024).toFixed(1)} KB`;
  if (n < 1073741824) return `${(n / 1048576).toFixed(2)} MB`;
  return `${(n / 1073741824).toFixed(2)} GB`;
}

// ---------------------------------------------------------------------------
// Dashboard Rendering
// ---------------------------------------------------------------------------
function renderDashboard(data) {
  const devices = data.devices || [];
  const blockedDevs = devices.filter((d) => d.policy?.blocked_all).length;
  const shapedDevs = devices.filter((d) => !d.policy?.blocked_all && (d.policy?.down_kbps > 0 || d.policy?.up_kbps > 0)).length;
  const onlineCount = devices.filter((d) => d.online).length;
  const sumBytes = Number(data.summary.total_bytes || 0);

  el.statDevices.textContent = `${onlineCount.toLocaleString("fa-IR")} آنلاین / ${devices.length.toLocaleString("fa-IR")} کل`;
  el.statSites.textContent = `${data.summary.unique_sites.toLocaleString("fa-IR")} سایت`;
  el.dashSitesSub.textContent = `${data.summary.total_hits.toLocaleString("fa-IR")} بازدید · ${formatBytes(sumBytes)} ترافیک ←`;
  el.statPolicies.textContent = `${(blockedDevs + shapedDevs).toLocaleString("fa-IR")} دستگاه محدود`;
  el.dashPoliciesSub.textContent = `${blockedDevs.toLocaleString("fa-IR")} مسدود کامل · ${shapedDevs.toLocaleString("fa-IR")} محدودیت سرعت ←`;
  el.statRules.textContent = `${Number(data.rule_count || state.rulesCount).toLocaleString("fa-IR")} قانون فعال`;

  // Top domains chart
  const activeTopMac = el.dashTopDevice?.value || "";
  const useByteSort = data.top_sort === "bytes" && Number(data.top_total_bytes || 0) > 0;
  el.dashTopDomains.textContent = "";
  const top = data.top_domains || [];
  if (!top.length) {
    const empty = document.createElement("p");
    empty.className = "empty-cell";
    empty.textContent = activeTopMac ? "هنوز سایتی برای این دستگاه ثبت نشده است." : "هنوز داده‌ای در این بازه ثبت نشده است.";
    el.dashTopDomains.appendChild(empty);
  } else {
    const maxMetric = Math.max(
      1,
      ...top.map((t) => Number((useByteSort ? t.total_bytes : t.hits) || 0))
    );
    for (const item of top) {
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "top-domain-row";
      btn.addEventListener("click", async () => {
        el.filterDevice.value = activeTopMac;
        el.filterQ.value = item.root_domain;
        switchTab("history", true);
        await refreshOverviewOnly();
      });

      const head = document.createElement("div");
      head.className = "top-domain-head";

      const title = document.createElement("span");
      title.className = "ltr-token";
      title.dir = "ltr";
      title.textContent = item.service_label ? `${item.root_domain} (${item.service_label})` : item.root_domain;

      const meta = document.createElement("span");
      meta.className = "muted-text top-domain-meta";

      const shareBadge = document.createElement("span");
      shareBadge.className = "pct-badge";
      const shareNum = Number(item.share_pct ?? 0);
      shareBadge.textContent = `${shareNum.toLocaleString("fa-IR", { maximumFractionDigits: 1 })}٪`;

      const volBadge = document.createElement("span");
      volBadge.className = "vol-badge ltr-token";
      volBadge.dir = "ltr";
      volBadge.textContent = `↓ ${formatBytes(item.rx_bytes)} · ↑ ${formatBytes(item.tx_bytes)}`;

      const countsText = document.createElement("span");
      countsText.textContent = activeTopMac
        ? `${Number(item.hits).toLocaleString("fa-IR")} بازدید`
        : `${Number(item.hits).toLocaleString("fa-IR")} بازدید · ${Number(item.device_count).toLocaleString("fa-IR")} دستگاه`;

      meta.append(shareBadge, volBadge, countsText);
      head.append(title, meta);

      const track = document.createElement("div");
      track.className = "domain-bar-track";
      track.setAttribute("aria-hidden", "true");
      const fill = document.createElement("div");
      fill.className = "domain-bar-fill";
      const curVal = Number((useByteSort ? item.total_bytes : item.hits) || 0);
      const pct = Math.max(8, Math.round((curVal / maxMetric) * 100));
      fill.style.inlineSize = `${pct}%`;
      track.appendChild(fill);

      btn.append(head, track);
      el.dashTopDomains.appendChild(btn);
    }
  }

  // Device status quick cards (top 6)
  el.dashDevicesList.textContent = "";
  if (!devices.length) {
    const empty = document.createElement("p");
    empty.className = "empty-cell";
    empty.textContent = "دستگاهی یافت نشد.";
    el.dashDevicesList.appendChild(empty);
  } else {
    for (const d of devices.slice(0, 6)) {
      const card = document.createElement("div");
      card.className = "dash-device-card";

      const info = document.createElement("div");
      info.className = "dash-device-info";

      const title = document.createElement("span");
      title.className = "device-chip-title";
      const dot = document.createElement("span");
      dot.className = d.online ? "dot online" : "dot";
      dot.setAttribute("aria-hidden", "true");
      const nm = document.createElement("span");
      nm.textContent = d.name;
      title.append(dot, nm);

      const sub = document.createElement("span");
      sub.className = "muted-text";
      const devVol = d.total_bytes > 0 ? ` · ↓ ${formatBytes(d.rx_bytes)} ↑ ${formatBytes(d.tx_bytes)}` : "";
      sub.textContent = `${d.ip || d.mac} · ${d.unique_sites.toLocaleString("fa-IR")} سایت${devVol}`;

      info.append(title, sub);

      const right = document.createElement("div");
      right.className = "row-actions";
      const st = document.createElement("span");
      if (d.policy?.blocked_all) {
        st.className = "badge badge-blocked";
        st.textContent = "مسدود";
      } else if (d.policy && (d.policy.down_kbps > 0 || d.policy.up_kbps > 0)) {
        st.className = "badge badge-limited";
        st.textContent = `${d.policy.down_kbps || "∞"}↓ Kbps`;
      } else {
        st.className = "badge badge-active";
        st.textContent = "آزاد";
      }

      const topBtn = document.createElement("button");
      topBtn.type = "button";
      topBtn.className = "btn-small btn-secondary";
      topBtn.textContent = "پربازدیدها";
      topBtn.addEventListener("click", async () => {
        if (el.dashTopDevice) {
          el.dashTopDevice.value = d.mac;
          await refreshOverviewOnly();
          el.dashTopDomains.scrollIntoView({ behavior: "smooth", block: "nearest" });
        }
      });

      const manageBtn = document.createElement("button");
      manageBtn.type = "button";
      manageBtn.className = "btn-small btn-secondary";
      manageBtn.textContent = "کنترل";
      manageBtn.addEventListener("click", () => focusDevicePolicyEditor(d));

      right.append(st, topBtn, manageBtn);
      card.append(info, right);
      el.dashDevicesList.appendChild(card);
    }
  }

  // Recent visits snapshot
  el.dashRecentList.textContent = "";
  const recentRows = (data.rows || []).slice(0, 5);
  if (!recentRows.length) {
    const empty = document.createElement("p");
    empty.className = "empty-cell";
    empty.textContent = "هنوز بازدیدی ثبت نشده است.";
    el.dashRecentList.appendChild(empty);
  } else {
    for (const r of recentRows) {
      const item = document.createElement("div");
      item.className = "mini-event-item";

      const info = document.createElement("div");
      info.className = "mini-event-info";
      const sBtn = document.createElement("button");
      sBtn.type = "button";
      sBtn.className = "site-btn ltr-token";
      sBtn.dir = "ltr";
      sBtn.style.textAlign = "right";
      sBtn.textContent = r.root_domain;
      sBtn.addEventListener("click", () => openSiteDetails(r));
      const sub = document.createElement("span");
      sub.className = "muted-text";
      sub.textContent = `${r.device_name} · ${r.last_seen_str || r.time_str}`;
      info.append(sBtn, sub);

      const badge = document.createElement("span");
      badge.className = r.is_blocked ? "badge badge-blocked" : "badge";
      badge.textContent = r.is_blocked ? "مسدود" : r.proto;

      item.append(info, badge);
      el.dashRecentList.appendChild(item);
    }
  }

  // Recent blocked snapshot
  el.dashBlockedList.textContent = "";
  const recentBlk = data.recent_blocked || [];
  if (!recentBlk.length) {
    const empty = document.createElement("p");
    empty.className = "empty-cell";
    empty.textContent = "هنوز تلاش مسدودشده‌ای ثبت نشده است.";
    el.dashBlockedList.appendChild(empty);
  } else {
    for (const ev of recentBlk) {
      const item = document.createElement("div");
      item.className = "mini-event-item";
      const info = document.createElement("div");
      info.className = "mini-event-info";
      const h = document.createElement("strong");
      h.className = "ltr-token";
      h.dir = "ltr";
      h.textContent = ev.host;
      const sub = document.createElement("span");
      sub.className = "muted-text";
      sub.textContent = `${ev.device_name} · قانون ${ev.pattern}`;
      info.append(h, sub);
      const b = document.createElement("span");
      b.className = "badge badge-blocked";
      b.textContent = ev.time_str;
      item.append(info, b);
      el.dashBlockedList.appendChild(item);
    }
  }
}

// ---------------------------------------------------------------------------
// Overview / History / Devices Sync
// ---------------------------------------------------------------------------
function buildQueryParams() {
  const p = new URLSearchParams();
  p.set("hours", el.filterHours.value);
  if (el.filterDevice.value) p.set("mac", el.filterDevice.value);
  if (el.dashTopDevice?.value) p.set("top_mac", el.dashTopDevice.value);
  if (el.dashTopSort?.value) p.set("top_sort", el.dashTopSort.value);
  if (el.filterQ.value.trim()) p.set("q", el.filterQ.value.trim());
  p.set("hide_noise", el.filterNoise.checked ? "1" : "0");
  p.set("mode", el.filterMode.value);
  return p.toString();
}

function syncSelectDevices(selectEl, defaultVal, defaultLabel, devices) {
  if (!selectEl) return;
  const prevVal = selectEl.value;
  const prevKey = [...selectEl.options].map((o) => `${o.value}:${o.textContent}`).join("|");
  const nextKey = [`${defaultVal}:${defaultLabel}`, ...devices.map((d) => `${d.mac}:${d.ip ? `${d.name} (${d.ip})` : d.name}`)].join("|");
  if (prevKey === nextKey) return;

  selectEl.textContent = "";
  const defOpt = document.createElement("option");
  defOpt.value = defaultVal;
  defOpt.textContent = defaultLabel;
  selectEl.appendChild(defOpt);
  for (const d of devices) {
    const opt = document.createElement("option");
    opt.value = d.mac;
    opt.textContent = d.ip ? `${d.name} (${d.ip})` : d.name;
    selectEl.appendChild(opt);
  }
  if (prevVal) selectEl.value = prevVal;
}

function renderDevices(devices) {
  state.devices = devices;
  const selectedMac = el.filterDevice.value;

  syncSelectDevices(el.filterDevice, "", "همه دستگاه‌ها", devices);
  syncSelectDevices(el.ruleTarget, "all", "همه دستگاه‌ها", devices);
  syncSelectDevices(el.policyMac, "", "انتخاب دستگاه...", devices);
  syncSelectDevices(el.dashTopDevice, "", "همه دستگاه‌ها (کل شبکه)", devices);

  const activePoliciesCount = devices.filter(
    (d) => d.policy && (d.policy.blocked_all || d.policy.down_kbps > 0 || d.policy.up_kbps > 0)
  ).length;
  if (el.shaperBadge) {
    el.shaperBadge.textContent = activePoliciesCount
      ? `کنترل سرعت/دسترسی (${activePoliciesCount.toLocaleString("fa-IR")})`
      : "سرعت عادی";
    el.shaperBadge.classList.toggle("is-shield", activePoliciesCount > 0);
  }
  if (el.navDevicesBadge) el.navDevicesBadge.textContent = devices.length.toLocaleString("fa-IR");

  el.deviceChips.textContent = "";
  const allBtn = document.createElement("button");
  allBtn.type = "button";
  allBtn.className = "device-chip";
  allBtn.setAttribute("aria-pressed", selectedMac === "" ? "true" : "false");
  allBtn.setAttribute("role", "listitem");
  const allTitle = document.createElement("span");
  allTitle.className = "device-chip-title";
  allTitle.textContent = "همه دستگاه‌ها";
  const allMeta = document.createElement("span");
  allMeta.className = "device-chip-meta";
  allMeta.textContent = `${devices.length} دستگاه ثبت‌شده`;
  allBtn.append(allTitle, allMeta);
  allBtn.addEventListener("click", () => {
    el.filterDevice.value = "";
    refreshOverviewOnly();
  });
  el.deviceChips.appendChild(allBtn);

  for (const d of devices) {
    const chip = document.createElement("button");
    chip.type = "button";
    chip.className = "device-chip";
    chip.setAttribute("role", "listitem");
    chip.setAttribute("aria-pressed", selectedMac === d.mac ? "true" : "false");

    const title = document.createElement("span");
    title.className = "device-chip-title";
    const dot = document.createElement("span");
    dot.className = d.online ? "dot online" : "dot";
    dot.setAttribute("aria-hidden", "true");
    const nameSpan = document.createElement("span");
    nameSpan.textContent = d.name;
    title.append(dot, nameSpan);

    const meta = document.createElement("span");
    meta.className = "device-chip-meta";
    const ipTxt = d.ip || d.mac;
    let polTag = "";
    if (d.policy?.blocked_all) polTag = " · ⛔ مسدود";
    else if (d.policy && (d.policy.down_kbps > 0 || d.policy.up_kbps > 0)) {
      polTag = ` · ⚡ ${d.policy.down_kbps ? `${d.policy.down_kbps}K↓` : ""}${d.policy.up_kbps ? ` ${d.policy.up_kbps}K↑` : ""}`;
    }
    meta.textContent = `${ipTxt} · ${d.unique_sites} سایت (${d.total_hits} بازدید)${polTag}`;

    chip.append(title, meta);
    chip.addEventListener("click", () => {
      el.filterDevice.value = selectedMac === d.mac ? "" : d.mac;
      refreshOverviewOnly();
    });
    el.deviceChips.appendChild(chip);
  }
  renderDevicePoliciesTable(devices);
}

function openSiteDetails(row) {
  el.detailTitle.textContent = row.root_domain;
  el.detailBody.textContent = "";

  const metaP = document.createElement("p");
  metaP.textContent = `دستگاه: ${row.device_name} (${row.ip || row.mac})`;
  el.detailBody.appendChild(metaP);

  if (row.service_label) {
    const svcP = document.createElement("p");
    svcP.textContent = `سرویس شناسایی‌شده: ${row.service_label}`;
    el.detailBody.appendChild(svcP);
  }

  const protoP = document.createElement("p");
  protoP.textContent = `پروتکل تشخیص: ${row.proto} · آخرین ثبت: ${row.last_seen_str || row.time_str}`;
  el.detailBody.appendChild(protoP);

  if (row.total_bytes !== undefined) {
    const volP = document.createElement("p");
    volP.textContent = `حجم مصرفی: ${formatBytes(row.total_bytes)} (دانلود: ${formatBytes(row.rx_bytes)} · آپلود: ${formatBytes(row.tx_bytes)})`;
    el.detailBody.appendChild(volP);
  }

  const subs = row.subdomains && row.subdomains.length ? row.subdomains : [row.host];
  const subTitle = document.createElement("p");
  subTitle.textContent = "دامنه‌ها / زیردامنه‌های مشاهده‌شده:";
  el.detailBody.appendChild(subTitle);

  const ul = document.createElement("ul");
  ul.className = "detail-list";
  for (const s of subs) {
    const li = document.createElement("li");
    li.className = "ltr-token";
    li.dir = "ltr";
    li.textContent = s;
    ul.appendChild(li);
  }
  el.detailBody.appendChild(ul);

  const quickBox = document.createElement("div");
  quickBox.className = "dialog-block-actions";

  const blkDevBtn = document.createElement("button");
  blkDevBtn.type = "button";
  blkDevBtn.className = "btn-danger btn-small";
  blkDevBtn.textContent = `مسدودکردن *${row.root_domain} برای این دستگاه`;
  blkDevBtn.addEventListener("click", async () => {
    await addBlockRule(`*.${row.root_domain}`, row.mac, `مسدودسازی سریع (${row.device_name})`);
    el.detailDialog.close();
  });

  const blkAllBtn = document.createElement("button");
  blkAllBtn.type = "button";
  blkAllBtn.className = "btn-danger btn-small";
  blkAllBtn.textContent = `مسدودکردن *${row.root_domain} برای کل شبکه`;
  blkAllBtn.addEventListener("click", async () => {
    await addBlockRule(`*.${row.root_domain}`, "all", "مسدودسازی سریع کل شبکه");
    el.detailDialog.close();
  });

  quickBox.append(blkDevBtn, blkAllBtn);
  el.detailBody.appendChild(quickBox);

  el.detailDialog.showModal();
}

function renderTable(rows, mode) {
  state.rows = rows;
  state.mode = mode;
  el.colHitsLabel.textContent = mode === "timeline" ? "آی‌پی" : "تعداد بازدید";
  if (el.navHistoryBadge) el.navHistoryBadge.textContent = rows.length.toLocaleString("fa-IR");
  el.tbody.textContent = "";

  if (!rows.length) {
    const tr = document.createElement("tr");
    const td = document.createElement("td");
    td.colSpan = 7;
    td.className = "empty-cell";
    td.textContent = "هیچ سایتی مطابق فیلتر فعلی ثبت نشده است.";
    tr.appendChild(td);
    el.tbody.appendChild(tr);
    return;
  }

  for (const r of rows) {
    const tr = document.createElement("tr");

    const devTh = document.createElement("th");
    devTh.scope = "row";
    devTh.dataset.sort = r.device_name;
    devTh.textContent = r.device_name;
    if (r.ip) {
      const subIp = document.createElement("span");
      subIp.className = "sub-meta ltr-token";
      subIp.dir = "ltr";
      subIp.textContent = r.ip;
      devTh.appendChild(subIp);
    }
    tr.appendChild(devTh);

    const siteTd = document.createElement("td");
    siteTd.dataset.sort = r.root_domain;
    const siteBtn = document.createElement("button");
    siteBtn.type = "button";
    siteBtn.className = "site-btn ltr-token";
    siteBtn.dir = "ltr";
    siteBtn.textContent = r.root_domain;
    siteBtn.addEventListener("click", () => openSiteDetails(r));
    siteTd.appendChild(siteBtn);
    if (r.is_blocked) {
      const blkTag = document.createElement("span");
      blkTag.className = "badge badge-blocked";
      blkTag.textContent = "مسدود";
      siteTd.appendChild(blkTag);
    }
    if (r.host && r.host !== r.root_domain) {
      const subHost = document.createElement("span");
      subHost.className = "sub-meta ltr-token";
      subHost.dir = "ltr";
      subHost.textContent = r.host;
      siteTd.appendChild(subHost);
    }
    tr.appendChild(siteTd);

    const svcTd = document.createElement("td");
    svcTd.dataset.sort = r.service_label || r.root_domain;
    if (r.service_label) {
      const badge = document.createElement("span");
      badge.className = "badge";
      badge.textContent = r.service_label;
      svcTd.appendChild(badge);
    } else {
      svcTd.textContent = "-";
    }
    tr.appendChild(svcTd);

    const valTd = document.createElement("td");
    if (mode === "timeline") {
      valTd.dataset.sort = "1";
      valTd.className = "ltr-token";
      valTd.dir = "ltr";
      valTd.textContent = r.ip || "-";
    } else {
      valTd.dataset.sort = String(r.hits);
      valTd.textContent = r.hits.toLocaleString("fa-IR");
    }
    tr.appendChild(valTd);

    const volTd = document.createElement("td");
    if (mode === "timeline") {
      volTd.dataset.sort = "0";
      volTd.textContent = "-";
    } else {
      const tb = Number(r.total_bytes || 0);
      volTd.dataset.sort = String(tb);
      const mainVol = document.createElement("span");
      mainVol.className = "ltr-token";
      mainVol.dir = "ltr";
      mainVol.textContent = formatBytes(tb);
      volTd.appendChild(mainVol);
      const splitVol = document.createElement("span");
      splitVol.className = "sub-meta ltr-token";
      splitVol.dir = "ltr";
      splitVol.textContent = `↓ ${formatBytes(r.rx_bytes || 0)} · ↑ ${formatBytes(r.tx_bytes || 0)}`;
      volTd.appendChild(splitVol);
    }
    tr.appendChild(volTd);

    const protoTd = document.createElement("td");
    protoTd.dataset.sort = r.proto;
    const pBadge = document.createElement("span");
    pBadge.className = "badge";
    pBadge.textContent = r.proto;
    protoTd.appendChild(pBadge);
    tr.appendChild(protoTd);

    const tsVal = mode === "timeline" ? r.ts : r.last_seen;
    const tsText = mode === "timeline" ? r.time_str : r.last_seen_str;
    const timeTd = document.createElement("td");
    timeTd.dataset.sort = String(tsVal);
    timeTd.className = "ltr-token";
    timeTd.dir = "ltr";
    timeTd.textContent = tsText;
    tr.appendChild(timeTd);

    el.tbody.appendChild(tr);
  }

  const activeSortBtn = el.table.querySelector('thead th[aria-sort] button');
  if (activeSortBtn) sortByHeaderButton(activeSortBtn, false);
}

async function refreshOverviewOnly() {
  if (!state.authenticated) return;
  const qs = buildQueryParams();
  el.exportLink.href = `/api/export.csv?${qs}`;
  try {
    const res = await apiFetch(`/api/overview?${qs}`);
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const data = await res.json();

    el.captureBadge.textContent = `پایش فعال (${data.captured_packets.toLocaleString("fa-IR")} بسته)`;
    el.captureBadge.classList.add("is-live");
    el.statHits.textContent = data.summary.total_hits.toLocaleString("fa-IR");
    el.statDb.textContent = `${data.summary.db_size_kb} KB`;
    el.lastUpdated.textContent = "آخرین بروزرسانی: ";
    const tsSpan = document.createElement("span");
    tsSpan.className = "ltr-token";
    tsSpan.dir = "ltr";
    tsSpan.textContent = data.now;
    el.lastUpdated.appendChild(tsSpan);

    renderDevices(data.devices);
    renderTable(data.rows, data.mode);
    renderDashboard(data);
  } catch (err) {
    if (err.message !== "Unauthorized") {
      el.captureBadge.textContent = "خطا در ارتباط با روتر";
      el.captureBadge.classList.remove("is-live");
      console.error(err);
    }
  }
}

async function refreshData() {
  if (!state.authenticated) return;
  await Promise.all([refreshOverviewOnly(), refreshRulesOnly()]);
}

function scheduleRefresh() {
  if (state.timer) {
    clearInterval(state.timer);
    state.timer = null;
  }
  if (state.authenticated && el.autoRefresh.checked) {
    state.timer = setInterval(refreshData, 5000);
  }
}

el.filterForm?.addEventListener("submit", (e) => {
  e.preventDefault();
  refreshOverviewOnly();
});

for (const ctrl of [el.filterDevice, el.filterHours, el.filterMode, el.filterNoise, el.dashTopDevice, el.dashTopSort]) {
  ctrl?.addEventListener("change", refreshOverviewOnly);
}

el.autoRefresh?.addEventListener("change", scheduleRefresh);

// Boot authentication check
async function bootstrapApp() {
  try {
    const res = await fetch("/api/auth/me");
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const info = await res.json();
    if (info.authenticated) {
      showAppShell(info.username);
      await refreshData();
      scheduleRefresh();
    } else {
      showLoginScreen();
    }
  } catch (err) {
    showLoginScreen("خطا در اتصال اولیه به روتر.", true);
  }
}

bootstrapApp();
