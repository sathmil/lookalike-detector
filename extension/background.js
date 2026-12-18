// Runs in the background, separate from any web page. Pages ask it to check them.

import { check, shouldCheck } from "./lookup.js";

async function setBadge(tabId, text, color, title) {
  try {
    await chrome.action.setBadgeBackgroundColor({ tabId, color });
    await chrome.action.setBadgeText({ tabId, text });
    await chrome.action.setTitle({ tabId, title });
  } catch {
    // the tab was closed while we were checking: nothing to update
  }
}

async function handle(sender) {
  // sender.url comes from the browser, so a page can't lie about which site it is
  const { hostname } = new URL(sender.url);
  if (!shouldCheck(hostname)) {
    return null;
  }
  const verdict = await check(hostname, chrome.storage.session);
  if (verdict === null) {
    await setBadge(sender.tab.id, "?", "#777777", "Couldn't check this site");
  } else if (verdict.flagged) {
    await setBadge(sender.tab.id, "!", "#c5221f", "This site's name may be imitating a brand");
  }
  return verdict;
}

chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  handle(sender).then(sendResponse, () => sendResponse(null));
  return true;                                  // tells Chrome the answer will come later
});