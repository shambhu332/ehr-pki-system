/**
 * EHR PKI System — Shared JS Utilities
 * Loaded by all portal pages.
 */

const API = 'http://127.0.0.1:5000';

// ── HTTP helpers ──────────────────────────────────────────────────
async function apiPost(endpoint, body) {
  const res = await fetch(API + endpoint, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body)
  });
  return res.json();
}

async function apiGet(endpoint) {
  const res = await fetch(API + endpoint);
  return res.json();
}

// ── UI helpers ────────────────────────────────────────────────────
function showResult(boxId, type, title, details = []) {
  const box = document.getElementById(boxId);
  if (!box) return;
  box.className = `result-box ${type}`;
  box.style.display = 'block';
  const detailHtml = details.map(d => `<div class="detail">• ${d}</div>`).join('');
  box.innerHTML = `<strong>${title}</strong>${detailHtml}`;
  box.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
}

function setLoading(btnId, loading) {
  const btn = document.getElementById(btnId);
  if (!btn) return;
  btn.classList.toggle('loading', loading);
  btn.disabled = loading;
}

function copyToClipboard(text, label = 'Copied!') {
  navigator.clipboard.writeText(text).then(() => {
    alert(`✅ ${label}`);
  });
}

// ── Validation ────────────────────────────────────────────────────
function validateEmail(email) {
  return /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email);
}

function validatePassphrase(pass) {
  return pass && pass.length >= 8;
}

// ── Date formatting ───────────────────────────────────────────────
function formatDate(isoStr) {
  if (!isoStr) return '—';
  return new Date(isoStr).toLocaleString('en-GB', {
    year: 'numeric', month: 'short', day: 'numeric',
    hour: '2-digit', minute: '2-digit'
  });
}

// ── Event type badges ─────────────────────────────────────────────
function eventBadge(type) {
  const map = {
    CERT_ISSUED:  ['info',    '📜 Issued'],
    CERT_REVOKED: ['error',   '🚫 Revoked'],
    DOC_SIGNED:   ['success', '✍️ Signed'],
    VERIFY_SUCCESS: ['success', '✅ Verified'],
    VERIFY_FAILED:  ['error',   '❌ Verify Fail'],
    VERIFY_TAMPERED:['error',   '⚠️ Tampered'],
    VERIFY_REVOKED: ['error',   '🚫 Revoked Cert'],
    CA_INITIALIZED: ['info',    '🔑 CA Init'],
  };
  const [cls, label] = map[type] || ['info', type];
  return `<span class="tag ${cls}">${label}</span>`;
}

// ── Truncate long strings ─────────────────────────────────────────
function truncate(str, n = 40) {
  if (!str) return '';
  return str.length > n ? str.slice(0, n) + '…' : str;
}
