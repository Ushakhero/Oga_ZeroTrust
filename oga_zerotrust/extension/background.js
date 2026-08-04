// Oga_ZeroTrust background service worker.
// Watches top-level page navigations in real time and checks each URL
// against the backend. Shows a badge on the extension icon and a browser
// notification if a page looks dangerous.

const DEFAULT_API_BASE = 'https://oga-zerotrust-api.onrender.com'; // update after backend deploy

// Simple in-memory cache to avoid re-checking the same URL repeatedly.
// Note: service workers can be terminated/restarted by the browser at any
// time, so this cache is best-effort, not guaranteed persistent.
const urlCache = new Map();
const CACHE_TTL_MS = 5 * 60 * 1000; // 5 minutes

async function getApiBase() {
  const stored = await chrome.storage.local.get('apiBase');
  return stored.apiBase || DEFAULT_API_BASE;
}

async function getAuthToken() {
  const stored = await chrome.storage.local.get('token');
  return stored.token || null;
}

async function checkUrl(url) {
  const cached = urlCache.get(url);
  if (cached && (Date.now() - cached.time) < CACHE_TTL_MS) {
    return cached.result;
  }

  const apiBase = await getApiBase();
  const token = await getAuthToken();
  const headers = { 'Content-Type': 'application/json' };
  if (token) headers['Authorization'] = 'Bearer ' + token;

  try {
    const resp = await fetch(apiBase + '/api/check-url', {
      method: 'POST',
      headers,
      body: JSON.stringify({ url })
    });
    if (!resp.ok) return null;
    const result = await resp.json();
    urlCache.set(url, { result, time: Date.now() });
    return result;
  } catch (e) {
    // Network failure or backend down - fail open (don't block browsing),
    // but don't cache the failure so we retry next time.
    return null;
  }
}

function setBadge(tabId, verdict) {
  const badges = {
    dangerous: { text: '!', color: '#ef4444' },
    suspicious: { text: '?', color: '#f59e0b' },
    safe: { text: '', color: '#10b981' },
    unknown: { text: '', color: '#7a9bc4' }
  };
  const badge = badges[verdict] || badges.unknown;
  chrome.action.setBadgeText({ tabId, text: badge.text });
  chrome.action.setBadgeBackgroundColor({ tabId, color: badge.color });
}

function notifyDanger(url, reasons) {
  chrome.notifications.create({
    type: 'basic',
    iconUrl: 'icons/icon128.png',
    title: '\u26A0\uFE0F Oga_ZeroTrust: Dangerous site detected',
    message: (reasons && reasons[0]) ? reasons[0] : 'This site matches known scam patterns. Be careful.',
    priority: 2
  });
}

// Only check top-level frame navigations (frameId === 0), not every
// sub-resource/iframe load on a page - that would be excessive and slow.
chrome.webNavigation.onCommitted.addListener(async (details) => {
  if (details.frameId !== 0) return;
  if (!details.url || !details.url.startsWith('http')) return;

  const result = await checkUrl(details.url);
  if (!result) {
    setBadge(details.tabId, 'unknown');
    return;
  }

  setBadge(details.tabId, result.verdict);
  if (result.verdict === 'dangerous') {
    notifyDanger(details.url, result.reasons);
    chrome.tabs.sendMessage(details.tabId, {
      type: 'OGA0TRUST_WARNING',
      reasons: result.reasons
    }).catch(() => {
      // Content script may not be ready yet (e.g. very fast navigation) -
      // the badge and OS notification still cover the user in that case.
    });
  }

  // Store last result for the popup to display
  chrome.storage.local.set({
    ['lastResult_' + details.tabId]: { url: details.url, ...result }
  });
});

chrome.tabs.onRemoved.addListener((tabId) => {
  chrome.storage.local.remove('lastResult_' + tabId);
});
