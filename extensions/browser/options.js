'use strict';

const DEFAULT_SERVER_URL = 'https://colophon.m-a8f.workers.dev';

const form = document.querySelector('#settings');
const serverInput = document.querySelector('#serverUrl');
const namespaceInput = document.querySelector('#namespaceKey');
const resetButton = document.querySelector('#reset');
const statusEl = document.querySelector('#status');

function storageGet(defaults) {
  if (globalThis.browser?.storage?.local) {
    return globalThis.browser.storage.local.get(defaults);
  }
  return new Promise((resolve) => {
    chrome.storage.local.get(defaults, resolve);
  });
}

function storageSet(values) {
  if (globalThis.browser?.storage?.local) {
    return globalThis.browser.storage.local.set(values);
  }
  return new Promise((resolve, reject) => {
    chrome.storage.local.set(values, () => {
      const error = chrome.runtime.lastError;
      if (error) reject(new Error(error.message || 'storage error'));
      else resolve();
    });
  });
}

function normalizeServerUrl(raw) {
  const trimmed = String(raw || '').trim();
  if (!trimmed) return { ok: true, value: DEFAULT_SERVER_URL };
  let url;
  try {
    url = new URL(trimmed);
  } catch {
    return {
      ok: false,
      error: 'Enter a valid URL (for example https://colophon.m-a8f.workers.dev)',
    };
  }
  if (url.protocol !== 'https:' && url.protocol !== 'http:') {
    return { ok: false, error: 'Server URL must use https:// or http://' };
  }
  return { ok: true, value: trimmed.replace(/\/+$/u, '') };
}

function setStatus(text, kind) {
  statusEl.textContent = text;
  statusEl.className = `status${kind ? ` ${kind}` : ''}`;
}

async function loadSettings() {
  try {
    const stored = await storageGet({ serverUrl: DEFAULT_SERVER_URL, namespaceKey: '' });
    serverInput.value =
      typeof stored.serverUrl === 'string' && stored.serverUrl.trim()
        ? stored.serverUrl
        : DEFAULT_SERVER_URL;
    namespaceInput.value = typeof stored.namespaceKey === 'string' ? stored.namespaceKey : '';
  } catch (err) {
    setStatus(err instanceof Error ? err.message : 'Could not load settings', 'error');
  }
}

form.addEventListener('submit', async (event) => {
  event.preventDefault();
  const normalized = normalizeServerUrl(serverInput.value);
  if (!normalized.ok) {
    setStatus(normalized.error, 'error');
    serverInput.focus();
    return;
  }
  const serverUrl = normalized.value;
  const namespaceKey = namespaceInput.value.trim();
  try {
    await storageSet({ serverUrl, namespaceKey });
    serverInput.value = serverUrl;
    namespaceInput.value = namespaceKey;
    setStatus('Saved', 'ok');
  } catch (err) {
    setStatus(err instanceof Error ? err.message : 'Could not save settings', 'error');
  }
});

resetButton.addEventListener('click', async () => {
  try {
    await storageSet({ serverUrl: DEFAULT_SERVER_URL, namespaceKey: '' });
    serverInput.value = DEFAULT_SERVER_URL;
    namespaceInput.value = '';
    setStatus('Reset to defaults', 'ok');
  } catch (err) {
    setStatus(err instanceof Error ? err.message : 'Could not reset settings', 'error');
  }
});

await loadSettings();
