// Runs inside each page: asks the background script about it, and shows a warning if it's flagged.

function showWarning(verdict) {
  const brands = [...new Set(verdict.reasons.map((r) => r.brand.toUpperCase()))].join(" or ");

  const host = document.createElement("div");
  // The page's own styles must not hide or change the warning: "all: initial" clears them,
  // "!important" beats any rule the page wrote, and the shadow root below shields what's inside.
  host.style.cssText = ["all: initial", "display: block", "position: fixed", "top: 0", "left: 0", "right: 0",
    "z-index: 2147483647"].map((rule) => `${rule} !important;`).join(" ");
  const bar = document.createElement("div");
  bar.setAttribute("role", "alert");            // screen readers announce it
  bar.style.cssText = "display: flex; gap: 16px; align-items: center; padding: 14px 20px;"
    + "background: #b3261e; color: white; font: 15px/1.4 system-ui, sans-serif;";

  const text = document.createElement("div");
  text.style.cssText = "flex: 1;";
  const title = document.createElement("strong");
  // textContent, never innerHTML: whatever the API sends is shown as text and can't run as code
  title.textContent = `This site may be imitating ${brands}.`;
  const detail = document.createElement("div");
  detail.textContent = "Don't enter a password or card number unless you're sure it's real. "
    + `Why: ${verdict.reasons[0].evidence} (${verdict.matched}).`;
  text.append(title, detail);

  const button = document.createElement("button");
  button.textContent = "Dismiss";
  button.style.cssText = "padding: 8px 14px; border: 1px solid white; border-radius: 6px;"
    + "background: transparent; color: white; font: inherit; cursor: pointer;";
  button.addEventListener("click", () => host.remove());

  bar.append(text, button);
  host.attachShadow({ mode: "open" }).append(bar);
  document.documentElement.append(host);
}

chrome.runtime.sendMessage("check").then((verdict) => {
  if (verdict?.flagged) {
    showWarning(verdict);
  }
}).catch(() => {});                             // the extension was just reloaded: ignore