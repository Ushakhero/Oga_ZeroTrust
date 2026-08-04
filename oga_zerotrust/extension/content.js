// Oga_ZeroTrust content script.
// Listens for a warning message from background.js and injects a visible,
// dismissible banner at the top of the page - this is the "in your face"
// real-time alert, separate from the badge icon and OS notification.

function injectWarningBanner(reasons) {
  if (document.getElementById('oga-zerotrust-warning-banner')) return; // already shown

  const banner = document.createElement('div');
  banner.id = 'oga-zerotrust-warning-banner';
  banner.setAttribute('style', [
    'position:fixed', 'top:0', 'left:0', 'right:0', 'z-index:2147483647',
    'background:#7f1d1d', 'color:#fff', 'font-family:sans-serif',
    'font-size:14px', 'padding:12px 16px', 'display:flex',
    'align-items:center', 'justify-content:space-between',
    'box-shadow:0 2px 8px rgba(0,0,0,0.3)'
  ].join(';'));

  const text = document.createElement('div');
  const reasonText = (reasons && reasons.length) ? reasons[0] : 'This site matches known scam patterns.';
  text.textContent = '\u26A0\uFE0F Oga_ZeroTrust warning: ' + reasonText + ' Be careful with any personal information or payments here.';
  text.style.flex = '1';

  const closeBtn = document.createElement('button');
  closeBtn.textContent = '\u2715';
  closeBtn.setAttribute('style', 'background:none;border:none;color:#fff;font-size:16px;cursor:pointer;margin-left:12px;');
  closeBtn.onclick = () => banner.remove();

  banner.appendChild(text);
  banner.appendChild(closeBtn);

  if (document.body) {
    document.body.prepend(banner);
  } else {
    document.addEventListener('DOMContentLoaded', () => document.body.prepend(banner));
  }
}

chrome.runtime.onMessage.addListener((message) => {
  if (message.type === 'OGA0TRUST_WARNING') {
    injectWarningBanner(message.reasons);
  }
});
