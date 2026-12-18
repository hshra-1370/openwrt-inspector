"use strict";

// ---------------------------------------------------------------------------
// 1. Color Scheme Toggle (Two-State: System Default vs Override)
// ---------------------------------------------------------------------------
const schemeMeta = document.querySelector('meta[name="color-scheme"]');
const themeToggleBtn = document.getElementById("theme-toggle");
const darkQuery = window.matchMedia("(prefers-color-scheme: dark)");

function getSystemScheme() {
  return darkQuery.matches ? "dark" : "light";
}

function getRenderedScheme() {
  const stored = (() => {
    try {
      return localStorage.getItem("color-scheme");
    } catch (_) {
      return null;
    }
  })();
  return stored === "light" || stored === "dark" ? stored : getSystemScheme();
}

function syncThemeUi() {
  const rendered = getRenderedScheme();
  if (themeToggleBtn) {
    themeToggleBtn.setAttribute(
      "aria-label",
      rendered === "dark" ? "تغییر پوسته به حالت روشن" : "تغییر پوسته به حالت تاریک"
    );
  }
}

themeToggleBtn?.addEventListener("click", () => {
  const target = getRenderedScheme() === "dark" ? "light" : "dark";
  const sys = getSystemScheme();
  let nextMeta = "light dark";
  try {
    if (target === sys) {
      localStorage.removeItem("color-scheme");
      nextMeta = "light dark";
    } else {
      localStorage.setItem("color-scheme", target);
      nextMeta = target;
    }
  } catch (_) {
    nextMeta = target;
  }
  if (schemeMeta) schemeMeta.content = nextMeta;
  syncThemeUi();
});

window.addEventListener("storage", (e) => {
  if (e.key === "color-scheme" && schemeMeta) {
    schemeMeta.content = e.newValue ?? "light dark";
    syncThemeUi();
  }
});

darkQuery.addEventListener("change", syncThemeUi);
syncThemeUi();

// ---------------------------------------------------------------------------
// 2. Accessible RTL Tabs + hidden="until-found" Support
// ---------------------------------------------------------------------------
const tabButtons = Array.from(document.querySelectorAll('.tablist [role="tab"]'));
const tabPanels = Array.from(document.querySelectorAll('.panels-stack [role="tabpanel"]'));

function activateTab(selectedTab, moveFocus = false) {
  for (const tab of tabButtons) {
    const isSel = tab === selectedTab;
    tab.setAttribute("aria-selected", isSel ? "true" : "false");
    tab.tabIndex = isSel ? 0 : -1;
  }
  for (const panel of tabPanels) {
    const isOwner = panel.getAttribute("aria-labelledby") === selectedTab.id;
    if (isOwner) {
      panel.removeAttribute("hidden");
      panel.tabIndex = 0;
    } else {
      panel.setAttribute("hidden", "until-found");
      panel.removeAttribute("tabindex");
    }
  }
  if (moveFocus) {
    selectedTab.focus();
    selectedTab.scrollIntoView({ block: "nearest", inline: "nearest" });
  }
}

tabButtons.forEach((tab, idx) => {
  tab.addEventListener("click", () => activateTab(tab, false));
  tab.addEventListener("keydown", (e) => {
    // In RTL, ArrowLeft advances to the next tab and ArrowRight moves to the previous tab
    let nextIdx = -1;
    if (e.key === "ArrowLeft") nextIdx = (idx + 1) % tabButtons.length;
    else if (e.key === "ArrowRight") nextIdx = (idx - 1 + tabButtons.length) % tabButtons.length;
    else if (e.key === "Home") nextIdx = 0;
    else if (e.key === "End") nextIdx = tabButtons.length - 1;

    if (nextIdx >= 0) {
      e.preventDefault();
      activateTab(tabButtons[nextIdx], true);
    }
  });
});

for (const panel of tabPanels) {
  panel.addEventListener("beforematch", () => {
    const owner = document.getElementById(panel.getAttribute("aria-labelledby") || "");
    if (owner) activateTab(owner, false);
  });
}

// ---------------------------------------------------------------------------
// 3. Copy-to-Clipboard (Invoker Commands + Fallback, Single Registration)
// ---------------------------------------------------------------------------
const copyTimers = new WeakMap();
let lastAnnouncement = "";

function reportCopy(button, ok) {
  const tip = button.nextElementSibling;
  clearTimeout(copyTimers.get(button));
  button.removeAttribute("data-copied");
  button.removeAttribute("data-failed");

  let message = ok ? "کپی شد" : "کپی ناموفق";
  if (message === lastAnnouncement) message += "\u00A0";
  lastAnnouncement = message;

  if (tip) tip.textContent = "";
  void button.offsetWidth;
  button.setAttribute(ok ? "data-copied" : "data-failed", "");
  requestAnimationFrame(() => {
    if (tip) tip.textContent = message;
  });

  copyTimers.set(
    button,
    setTimeout(() => {
      button.removeAttribute("data-copied");
      button.removeAttribute("data-failed");
      if (tip) tip.textContent = "";
    }, 2000)
  );
}

function legacyCopy(text) {
  const prevFocus = document.activeElement;
  const field = Object.assign(document.createElement("textarea"), { value: text });
  field.setAttribute("readonly", "");
  field.style.cssText = "position:fixed;inset-block-start:0;opacity:0";
  document.body.append(field);
  field.select();
  try {
    return document.execCommand("copy");
  } finally {
    field.remove();
    prevFocus?.focus({ preventScroll: true });
  }
}

async function copyTargetText(button, target) {
  if (!button || !target) return;
  const text = target.matches("input, textarea") ? target.value : target.innerText.trim();
  if (!text) return;
  try {
    if (!navigator.clipboard) throw new Error("Clipboard unavailable");
    await navigator.clipboard.writeText(text);
    reportCopy(button, true);
  } catch {
    const ok = legacyCopy(text);
    reportCopy(button, ok);
  }
}

if ("CommandEvent" in window) {
  document.addEventListener(
    "command",
    (event) => {
      if (event.command === "--copy") {
        copyTargetText(event.source, event.target);
      }
    },
    true
  );
} else {
  document.addEventListener("click", (event) => {
    if (event.defaultPrevented) return;
    const button = event.target.closest('button[command="--copy"]');
    if (!button) return;
    const target = document.getElementById(button.getAttribute("commandfor") || "");
    if (target) copyTargetText(button, target);
  });
}
