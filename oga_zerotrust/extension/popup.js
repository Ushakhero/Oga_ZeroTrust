const DEFAULT_API_BASE = 'https://oga-zerotrust-api.onrender.com'; // update after backend deploy

async function getApiBase() {
  const stored = await chrome.storage.local.get('apiBase');
  return stored.apiBase || DEFAULT_API_BASE;
}

async function apiRequest(path, options = {}) {
  const apiBase = await getApiBase();
  const stored = await chrome.storage.local.get('token');
  const headers = { 'Content-Type': 'application/json', ...(options.headers || {}) };
  if (stored.token) headers['Authorization'] = 'Bearer ' + stored.token;

  const resp = await fetch(apiBase + path, { ...options, headers });
  const data = await resp.json().catch(() => ({}));
  return { ok: resp.ok, status: resp.status, data };
}

function showView(viewId) {
  ['loginView', 'signupView'].forEach(id => {
    document.getElementById(id).style.display = (id === viewId) ? 'block' : 'none';
  });
}

async function handleLogin() {
  const email = document.getElementById('loginEmail').value.trim();
  const password = document.getElementById('loginPassword').value;
  const errorEl = document.getElementById('loginError');
  errorEl.textContent = '';

  const { ok, data } = await apiRequest('/api/auth/login', {
    method: 'POST',
    body: JSON.stringify({ email, password })
  });

  if (!ok) {
    errorEl.textContent = data.error || 'Login failed';
    return;
  }
  await chrome.storage.local.set({ token: data.token, email: data.email });
  initMainView();
}

async function handleSignup() {
  const email = document.getElementById('signupEmail').value.trim();
  const password = document.getElementById('signupPassword').value;
  const errorEl = document.getElementById('signupError');
  errorEl.textContent = '';

  const { ok, data } = await apiRequest('/api/auth/signup', {
    method: 'POST',
    body: JSON.stringify({ email, password })
  });

  if (!ok) {
    errorEl.textContent = data.error || 'Signup failed';
    return;
  }
  await chrome.storage.local.set({ token: data.token, email: data.email });
  initMainView();
}

async function handleLogout() {
  await chrome.storage.local.remove(['token', 'email']);
  document.getElementById('mainSection').style.display = 'none';
  document.getElementById('authSection').style.display = 'block';
  showView('loginView');
}

function renderSiteStatus(result) {
  const card = document.getElementById('siteStatus');
  const title = card.querySelector('.status-title');
  const detail = card.querySelector('.status-detail');

  card.className = 'status-card status-' + (result ? result.verdict : 'unknown');

  const labels = {
    safe: '\u2705 This site looks safe',
    suspicious: '\u26A0\uFE0F This site has some warning signs',
    dangerous: '\uD83D\uDEA8 This site matches known scam patterns',
    unknown: '\u2753 Could not check this site'
  };
  title.textContent = result ? (labels[result.verdict] || labels.unknown) : labels.unknown;
  detail.textContent = (result && result.reasons && result.reasons.length)
    ? result.reasons.join(' \u2022 ')
    : (result ? 'No issues detected.' : 'No data yet - try reloading the page.');
}

async function loadCurrentTabStatus() {
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  if (!tab) return;
  const stored = await chrome.storage.local.get('lastResult_' + tab.id);
  const result = stored['lastResult_' + tab.id];
  renderSiteStatus(result || null);
}

async function handleAnalyzeMessage() {
  const message = document.getElementById('messageInput').value.trim();
  const resultEl = document.getElementById('messageResult');
  const btn = document.getElementById('analyzeBtn');
  if (!message) return;

  btn.disabled = true;
  btn.textContent = 'Analyzing...';
  resultEl.innerHTML = '';

  const { ok, data } = await apiRequest('/api/analyze-message', {
    method: 'POST',
    body: JSON.stringify({ message })
  });

  btn.disabled = false;
  btn.textContent = 'Analyze';

  if (!ok) {
    resultEl.innerHTML = `<div class="error-text">${data.error || 'Analysis failed'}</div>`;
    return;
  }

  const sevColors = { CRITICAL: '#ef4444', HIGH: '#ef4444', MEDIUM: '#f59e0b', LOW: '#10b981', NONE: '#10b981' };
  const color = sevColors[data.severity] || '#7a9bc4';

  resultEl.innerHTML = `
    <div class="status-card" style="border-color:${color};background:${color}1a;margin-top:8px;">
      <div class="status-title" style="color:${color}">${data.threat_type || 'Analysis complete'}</div>
      <div class="status-detail">${data.recommended_action || ''}</div>
    </div>
  `;
}

function initMainView() {
  document.getElementById('authSection').style.display = 'none';
  document.getElementById('mainSection').style.display = 'block';
  chrome.storage.local.get('email').then(({ email }) => {
    document.getElementById('userEmail').textContent = email || '';
  });
  loadCurrentTabStatus();
}

document.addEventListener('DOMContentLoaded', async () => {
  document.getElementById('loginBtn').addEventListener('click', handleLogin);
  document.getElementById('signupBtn').addEventListener('click', handleSignup);
  document.getElementById('logoutLink').addEventListener('click', (e) => { e.preventDefault(); handleLogout(); });
  document.getElementById('showSignup').addEventListener('click', (e) => { e.preventDefault(); showView('signupView'); });
  document.getElementById('showLogin').addEventListener('click', (e) => { e.preventDefault(); showView('loginView'); });
  document.getElementById('analyzeBtn').addEventListener('click', handleAnalyzeMessage);

  const stored = await chrome.storage.local.get('token');
  if (stored.token) {
    initMainView();
  } else {
    document.getElementById('authSection').style.display = 'block';
  }
});
