/**
 * Colophon content script for GitHub.
 *
 * - Detects PR, issue, comment, commit, and commit-list artifacts.
 * - Hashes canonical Colophon subject URIs locally with WebCrypto
 *   (SHA-256, or HMAC-SHA256 when a namespace key is configured).
 * - Asks the background worker to look up and verify entries, then injects
 *   subtle GitHub-native provenance pills with hover tooltips.
 */

(() => {
  'use strict';

  const LOOKUP_BATCH_MS = 20;
  const RESCAN_DEBOUNCE_MS = 250;

  const RESERVED_LOGINS = new Set([
    'about',
    'account',
    'apps',
    'blog',
    'business',
    'codespaces',
    'collections',
    'contact',
    'customer-stories',
    'dashboard',
    'enterprise',
    'events',
    'explore',
    'features',
    'join',
    'login',
    'logout',
    'marketplace',
    'new',
    'notifications',
    'organizations',
    'orgs',
    'packages',
    'pricing',
    'pulls',
    'search',
    'security',
    'settings',
    'signup',
    'site',
    'sponsors',
    'topics',
    'trending',
    'users',
    'welcome',
    'workspaces',
  ]);

  const encoder = new TextEncoder();

  // -------------------------------------------------------------------------
  // Config / storage / runtime messaging
  // -------------------------------------------------------------------------

  const DEFAULT_SERVER_URL = 'https://colophon.m-a8f.workers.dev';
  let config = { namespaceKey: '', serverUrl: DEFAULT_SERVER_URL };

  function storageGet(defaults) {
    if (globalThis.browser?.storage?.local) {
      return globalThis.browser.storage.local.get(defaults);
    }
    return new Promise((resolve) => {
      chrome.storage.local.get(defaults, resolve);
    });
  }

  function normalizeServerUrl(raw) {
    const value = typeof raw === 'string' ? raw.trim() : '';
    if (!value) return DEFAULT_SERVER_URL;
    try {
      const url = new URL(value);
      if (url.protocol !== 'https:' && url.protocol !== 'http:') return DEFAULT_SERVER_URL;
      return value.replace(/\/+$/u, '');
    } catch {
      return DEFAULT_SERVER_URL;
    }
  }

  async function loadConfig() {
    let stored = {};
    try {
      stored = await storageGet({ namespaceKey: '', serverUrl: DEFAULT_SERVER_URL });
    } catch {
      stored = {};
    }
    return {
      namespaceKey: typeof stored?.namespaceKey === 'string' ? stored.namespaceKey : '',
      serverUrl: normalizeServerUrl(stored?.serverUrl),
    };
  }

  function sendRuntimeMessage(message) {
    try {
      if (globalThis.browser?.runtime?.sendMessage) {
        return Promise.resolve(globalThis.browser.runtime.sendMessage(message));
      }
      return new Promise((resolve, reject) => {
        chrome.runtime.sendMessage(message, (reply) => {
          const error = chrome.runtime.lastError;
          if (error) reject(new Error(error.message || 'runtime error'));
          else resolve(reply);
        });
      });
    } catch (err) {
      return Promise.reject(err);
    }
  }

  // -------------------------------------------------------------------------
  // Client-side subject hashing
  // -------------------------------------------------------------------------

  // `${namespaceKey}\0${uri}` -> 64-hex digest.
  const hashCache = new Map();
  let hmacCache = { raw: null, key: null };

  function toHex(bytes) {
    let out = '';
    for (const b of bytes) out += b.toString(16).padStart(2, '0');
    return out;
  }

  async function hashSubject(uri) {
    const cacheKey = `${config.namespaceKey}\u0000${uri}`;
    const cached = hashCache.get(cacheKey);
    if (cached) return cached;

    const bytes = encoder.encode(uri);
    let digest;
    if (config.namespaceKey) {
      let cryptoKey = hmacCache.key;
      if (!cryptoKey || hmacCache.raw !== config.namespaceKey) {
        cryptoKey = await crypto.subtle.importKey(
          'raw',
          encoder.encode(config.namespaceKey),
          { name: 'HMAC', hash: 'SHA-256' },
          false,
          ['sign'],
        );
        hmacCache = { raw: config.namespaceKey, key: cryptoKey };
      }
      digest = new Uint8Array(await crypto.subtle.sign('HMAC', cryptoKey, bytes));
    } else {
      digest = new Uint8Array(await crypto.subtle.digest('SHA-256', bytes));
    }
    const hex = toHex(digest);
    hashCache.set(cacheKey, hex);
    return hex;
  }

  // -------------------------------------------------------------------------
  // State
  // -------------------------------------------------------------------------

  let generation = 0;
  let lastPathname = location.pathname;
  // Anchor element -> state.
  let anchorStates = new WeakMap();
  // `${hash}|${author}` -> pending lookup.
  const lookups = new Map();
  // `${hash}|${author}` -> verified entries[].
  const resultCache = new Map();
  let nextItemId = 1;
  let lookupTimer = null;
  let scanTimer = null;

  function resetPage() {
    generation += 1;
    lookups.clear();
    if (lookupTimer !== null) {
      clearTimeout(lookupTimer);
      lookupTimer = null;
    }
    anchorStates = new WeakMap();
    document.querySelectorAll('.colophon-badge-group').forEach((el) => el.remove());
  }

  // -------------------------------------------------------------------------
  // GitHub DOM helpers
  // -------------------------------------------------------------------------

  function isLogin(value) {
    if (typeof value !== 'string') return false;
    return (
      /^[A-Za-z0-9](?:[A-Za-z0-9-]{0,37}[A-Za-z0-9])?$/u.test(value) &&
      !RESERVED_LOGINS.has(value.toLowerCase())
    );
  }

  function loginFromLink(el) {
    if (!el) return null;

    const href = el.getAttribute ? el.getAttribute('href') || '' : '';
    let pathname = '';
    let search = '';
    if (href) {
      try {
        const url = new URL(href, 'https://github.com');
        if (url.hostname === 'github.com') {
          pathname = url.pathname;
          search = url.search;
        } else {
          pathname = href;
        }
      } catch {
        pathname = href;
      }
    }

    if (search) {
      const authorParam = new URLSearchParams(search).get('author');
      if (authorParam && isLogin(authorParam)) return authorParam;
    }

    const pathMatch = pathname.match(/^\/([A-Za-z0-9](?:[A-Za-z0-9-]{0,37}[A-Za-z0-9])?)(?:\/|$)/u);
    if (pathMatch && isLogin(pathMatch[1])) return pathMatch[1];

    const aria = el.getAttribute ? el.getAttribute('aria-label') || '' : '';
    const commitsMatch = aria.match(/^commits by ([A-Za-z0-9-]+)$/iu);
    if (commitsMatch && isLogin(commitsMatch[1])) return commitsMatch[1];
    const profileMatch = aria.match(/^@([A-Za-z0-9-]+)'s profile$/iu);
    if (profileMatch && isLogin(profileMatch[1])) return profileMatch[1];

    const text = (el.textContent || '').trim().replace(/^@/u, '');
    if (isLogin(text)) return text;

    return null;
  }

  const AUTHOR_LINK_SELECTORS = [
    'a[data-testid="issue-author-link"]',
    'a[data-testid="issue-body-header-author"]',
    'a[data-testid="pull-request-body-header-author"]',
    'a[data-testid="comment-author"]',
    '[data-testid="comment-author"] a',
    'a[data-testid="avatar-link"]',
    'a[data-testid="actor-link"]',
    'a[data-testid="avatar-icon-link"]',
    'a[aria-label^="commits by "]',
    'a[href*="?author="]',
    `a[aria-label$="'s profile"]`,
    'a.author',
    'a[data-hovercard-type="user"]',
    'a[data-hovercard-url*="/users/"]',
  ];

  function findAuthorLink(root) {
    if (!root || typeof root.querySelectorAll !== 'function') return null;
    for (const selector of AUTHOR_LINK_SELECTORS) {
      const candidates = root.querySelectorAll(selector);
      for (const link of candidates) {
        const login = loginFromLink(link);
        if (login) return { login, link };
      }
    }
    return null;
  }

  function findIssueAuthor() {
    const headerScopes = ['[data-testid="issue-header"]', '.gh-header-meta', '.gh-header'];
    for (const selector of headerScopes) {
      const info = findAuthorLink(document.querySelector(selector));
      if (info) return info.login;
    }

    const directSelectors = [
      'a[data-testid="issue-author-link"]',
      'a[data-testid="issue-body-header-author"]',
      'a[data-testid="pull-request-body-header-author"]',
      '.gh-header-meta a.author',
      'a.author.Link--primary',
    ];
    for (const selector of directSelectors) {
      for (const link of document.querySelectorAll(selector)) {
        const login = loginFromLink(link);
        if (login) return login;
      }
    }

    for (const selector of ['[data-testid="issue-body"]', '[data-testid="pull-request-body"]']) {
      const info = findAuthorLink(document.querySelector(selector));
      if (info) return info.login;
    }

    const bodyAuthorSelectors = [
      '.pull-discussion-timeline .timeline-comment-header a.author',
      '.js-discussion .timeline-comment-header a.author',
      '.timeline-comment-header a.author',
      '.timeline-comment-header a[data-hovercard-type="user"]',
      '[data-testid="comment-header"] a[data-testid="avatar-link"]',
      '[data-testid="comment-header"] a.author',
      '[data-testid="comment-header"] a[data-hovercard-type="user"]',
    ];
    for (const selector of bodyAuthorSelectors) {
      for (const link of document.querySelectorAll(selector)) {
        const login = loginFromLink(link);
        if (login) return login;
      }
    }

    // New GitHub React PR/Issue header: author link sits in the header container near h1.
    const titleEl = findTitleAnchor();
    const headerContainer =
      titleEl?.closest('header, [data-testid*="header"], [class*="Header"]') ||
      titleEl?.parentElement?.parentElement;
    if (headerContainer) {
      const info = findAuthorLink(headerContainer);
      if (info) return info.login;
    }

    const firstComment = document.querySelector('[id^="issuecomment-"]');
    if (firstComment) {
      const isHeader = firstComment.matches(
        '[data-testid="comment-header"], .timeline-comment-header, .comment-header',
      );
      const header = isHeader
        ? firstComment
        : firstComment.querySelector(
            '[data-testid="comment-header"], .timeline-comment-header, .comment-header, header',
          );
      const info = findAuthorLink(header || firstComment);
      if (info) return info.login;
    }

    return null;
  }

  function findCommitAuthor() {
    const scopes = [
      '[data-testid="author-avatar"]',
      '.commit-meta',
      '[data-testid="commit-header"]',
      'main',
    ];
    for (const selector of scopes) {
      const info = findAuthorLink(document.querySelector(selector));
      if (info) return info.login;
    }

    const directSelectors = [
      'a.commit-author',
      '[data-testid="commit-author"]',
      'a[data-testid="avatar-icon-link"]',
      'a[aria-label^="commits by "]',
      'a[href*="?author="]',
    ];
    for (const selector of directSelectors) {
      for (const link of document.querySelectorAll(selector)) {
        const login = loginFromLink(link);
        if (login) return login;
      }
    }

    return null;
  }

  function findTitleAnchor() {
    const selectors = [
      '[data-testid="issue-title"]',
      'h1 .js-issue-title',
      '.gh-header-title .js-issue-title',
      '.js-issue-title',
      '.gh-header-title',
      '[data-testid="commit-header"] h1',
      '[data-testid="commit-title"]',
      '.commit-title',
      'main h1',
      'h1',
    ];
    for (const selector of selectors) {
      const el = document.querySelector(selector);
      if (!el || !el.isConnected) continue;
      return el.closest('h1') || el;
    }
    return null;
  }

  function resolveCommitSha(rawSha) {
    const lower = rawSha.toLowerCase();
    if (lower.length === 40 || lower.length === 64) return lower;
    if (!/^[0-9a-f]{7,39}$/u.test(lower)) return null;

    const candidateRe = /\b[0-9a-f]{64}\b|\b[0-9a-f]{40}\b/giu;
    const findIn = (text) => {
      if (!text || text.length > 5_000_000) return null;
      const matches = text.match(candidateRe);
      if (!matches) return null;
      for (const match of matches) {
        const candidate = match.toLowerCase();
        if (candidate.startsWith(lower)) return candidate;
      }
      return null;
    };

    const elements = document.querySelectorAll(
      '.commit-sha, [data-testid="commit-sha"], [data-clipboard-text]',
    );
    for (const el of elements) {
      const found = findIn(el.dataset.clipboardText || el.textContent || '');
      if (found) return found;
    }
    for (const link of document.querySelectorAll('a[href*="/commit/"]')) {
      const found = findIn(link.getAttribute('href') || '');
      if (found) return found;
    }
    for (const script of document.querySelectorAll('script[type="application/json"]')) {
      const found = findIn(script.textContent || '');
      if (found) return found;
    }
    return null;
  }

  // -------------------------------------------------------------------------
  // Page detection + target collection
  // -------------------------------------------------------------------------

  function detectPage() {
    const path = location.pathname;

    const ref = path.match(/^\/([^/]+)\/([^/]+)\/(pull|issues)\/(\d+)(?:\/|$)/iu);
    if (ref) {
      return {
        kind: ref[3].toLowerCase() === 'pull' ? 'pr' : 'issue',
        repoKey: `${ref[1]}/${ref[2]}`.toLowerCase(),
        number: ref[4],
      };
    }

    const commit = path.match(/^\/([^/]+)\/([^/]+)\/commit\/([0-9a-f]{7,64})(?:\/|$)/iu);
    if (commit) {
      return {
        kind: 'commit',
        repoKey: `${commit[1]}/${commit[2]}`.toLowerCase(),
        sha: commit[3].toLowerCase(),
      };
    }

    const commits = path.match(/^\/([^/]+)\/([^/]+)\/commits(?:\/|$)/iu);
    if (commits) {
      return {
        kind: 'commit-list',
        repoKey: `${commits[1]}/${commits[2]}`.toLowerCase(),
      };
    }

    return null;
  }

  function collectCommitRowTargets() {
    const targets = [];
    const seenRows = new Set();
    const links = document.querySelectorAll('a[href*="/commit/"]');

    for (const link of links) {
      // Never inject badges onto inline commit links inside markdown prose or code blocks.
      if (link.closest('.markdown-body, .comment-body, pre, code')) continue;

      const href = link.getAttribute('href') || '';
      const match = href.match(
        /^(?:https?:\/\/github\.com)?\/([^/]+)\/([^/]+)\/commit\/([0-9a-f]{40}|[0-9a-f]{64})(?:[/?#]|$)/iu,
      );
      if (!match) continue;

      const row =
        link.closest('li, tr, [role="listitem"], [data-testid="commit-row-item"], .Box-row') ||
        link.parentElement;
      if (!row || seenRows.has(row)) continue;
      seenRows.add(row);

      const authorInfo = findAuthorLink(row);
      targets.push({
        key: `git:commit:${match[3].toLowerCase()}`,
        author: authorInfo ? authorInfo.login : null,
        anchorEl: link,
        placement: 'after',
      });
    }
    return targets;
  }

  function collectTargets(page) {
    const targets = [];

    if (page.kind === 'pr' || page.kind === 'issue') {
      const titleAnchor = findTitleAnchor();
      if (titleAnchor) {
        targets.push({
          key: `github:${page.kind}:${page.repoKey}#${page.number}`,
          author: findIssueAuthor(),
          anchorEl: titleAnchor,
          placement: 'append',
        });
      }

      for (const comment of document.querySelectorAll(
        '[id^="issuecomment-"], [id^="pullrequestreview-"], [id^="discussion_r"]',
      )) {
        if (!/^(DIV|ARTICLE|LI|SECTION)$/u.test(comment.tagName)) continue;
        const fragment = comment.id;
        let kind = null;
        if (/^issuecomment-[A-Za-z0-9_-]+$/u.test(fragment)) {
          kind = 'comment';
        } else if (/^pullrequestreview-[A-Za-z0-9_-]+$/u.test(fragment)) {
          kind = 'review';
        } else if (/^discussion_r[0-9]+$/u.test(fragment)) {
          kind = 'comment';
        }
        if (!kind) continue;

        const isHeader = comment.matches(
          '[data-testid="comment-header"], .timeline-comment-header, .comment-header',
        );
        const header = isHeader
          ? comment
          : comment.querySelector(
              '[data-testid="comment-header"], .timeline-comment-header, .comment-header, header',
            );
        const authorInfo = findAuthorLink(header || comment);

        let anchorEl = header || comment;
        let placement = 'append';
        if (authorInfo && authorInfo.link && authorInfo.link.isConnected) {
          anchorEl = authorInfo.link;
          placement = 'after';
        }

        targets.push({
          key: `github:${kind}:${page.repoKey}#${page.number}:${fragment}`,
          author: authorInfo ? authorInfo.login : null,
          anchorEl,
          placement,
        });
      }
    } else if (page.kind === 'commit') {
      const fullSha = resolveCommitSha(page.sha);
      if (fullSha) {
        const titleAnchor = findTitleAnchor();
        const anchorEl =
          titleAnchor ||
          document.querySelector(
            '[data-testid="commit-header"], .commit-meta, .commit-title, .commit',
          );
        if (anchorEl) {
          targets.push({
            key: `git:commit:${fullSha}`,
            author: findCommitAuthor(),
            anchorEl,
            placement: 'append',
          });
        }
      }
    }

    if (page.kind !== 'commit') {
      targets.push(...collectCommitRowTargets());
    }

    return targets;
  }

  // -------------------------------------------------------------------------
  // Lookup batching + rendering
  // -------------------------------------------------------------------------

  function scheduleLookupFlush() {
    if (lookupTimer !== null) return;
    lookupTimer = setTimeout(() => {
      lookupTimer = null;
      flushLookups();
    }, LOOKUP_BATCH_MS);
  }

  async function registerTarget(target) {
    const anchor = target.anchorEl;
    if (!anchor || !anchor.isConnected || !target.key) return;

    const existing = anchorStates.get(anchor);
    if (
      existing &&
      existing.key === target.key &&
      (existing.author || null) === (target.author || null)
    ) {
      return;
    }
    if (existing && existing.badgeEl && existing.badgeEl.isConnected) {
      existing.badgeEl.remove();
    }

    const state = {
      key: target.key,
      author: target.author || null,
      status: 'pending',
      hash: null,
      badgeEl: null,
      generation,
    };
    anchorStates.set(anchor, state);

    let hash;
    try {
      hash = await hashSubject(target.key);
    } catch {
      state.status = 'failed';
      return;
    }
    if (state.generation !== generation || anchorStates.get(anchor) !== state) return;
    state.hash = hash;

    const author = target.author || null;
    const cacheKey = `${hash}|${author || ''}`;

    if (resultCache.has(cacheKey)) {
      renderTarget(target, state, resultCache.get(cacheKey));
      return;
    }

    let lookup = lookups.get(cacheKey);
    if (!lookup) {
      lookup = {
        cacheKey,
        itemId: String(nextItemId++),
        hash,
        author,
        targets: [],
        sent: false,
        generation,
      };
      lookups.set(cacheKey, lookup);
      scheduleLookupFlush();
    }
    lookup.targets.push({ target, state });
  }

  async function flushLookups() {
    const sent = [];
    for (const lookup of lookups.values()) {
      if (!lookup.sent) {
        lookup.sent = true;
        sent.push(lookup);
      }
    }
    if (sent.length === 0) return;

    const items = sent.map((lookup) => ({
      id: lookup.itemId,
      hash: lookup.hash,
      author: lookup.author,
    }));
    const requestGeneration = generation;

    try {
      const response = await sendRuntimeMessage({ type: 'colophon:lookup', items });
      const ok =
        response &&
        response.ok === true &&
        response.results &&
        typeof response.results === 'object';

      for (const lookup of sent) {
        if (lookup.generation !== generation || requestGeneration !== generation) continue;
        if (lookups.get(lookup.cacheKey) !== lookup) continue;

        if (ok) {
          const entries = response.results[lookup.itemId];
          const list = Array.isArray(entries) ? entries : [];
          resultCache.set(lookup.cacheKey, list);
          for (const { target, state } of lookup.targets) {
            renderTarget(target, state, list);
          }
        } else {
          for (const { state } of lookup.targets) state.status = 'failed';
        }
        lookups.delete(lookup.cacheKey);
      }
    } catch {
      for (const lookup of sent) {
        if (lookup.generation !== generation) continue;
        if (lookups.get(lookup.cacheKey) !== lookup) continue;
        for (const { state } of lookup.targets) state.status = 'failed';
        lookups.delete(lookup.cacheKey);
      }
    }
  }

  function keyStatusText(entry, author) {
    const login = author || entry.author || 'author';
    switch (entry.keyStatus) {
      case 'verified':
        return `Signed by @${login}`;
      case 'mismatch':
        return `Key not in @${login}.keys`;
      case 'check-failed':
        return `Could not verify @${login}.keys`;
      case 'non-ssh':
        return 'Signed (non-SSH key)';
      default:
        return 'Signed (author unknown)';
    }
  }

  let floatingTooltip = null;

  function ensureFloatingTooltip() {
    if (floatingTooltip && floatingTooltip.isConnected) return floatingTooltip;
    floatingTooltip = document.createElement('div');
    floatingTooltip.id = 'colophon-floating-tooltip';
    floatingTooltip.className = 'colophon-tooltip';
    floatingTooltip.setAttribute('role', 'tooltip');
    document.body.append(floatingTooltip);
    return floatingTooltip;
  }

  function shortTimestamp(ts) {
    if (!ts || typeof ts !== 'string') return '';
    return ts.replace('T', ' ').replace(/:\d\d(?:\.\d+)?Z$/u, ' UTC');
  }

  function shortKeyType(keyType) {
    if (!keyType || typeof keyType !== 'string') return '';
    return keyType
      .replace(/^ssh-/u, '')
      .replace(/^ecdsa-sha2-nistp/u, 'ecdsa-p')
      .replace(/^sk-/u, '');
  }

  function shortModelName(model) {
    if (!model || typeof model !== 'string') return '';
    const trimmed = model.trim();
    const slash = trimmed.lastIndexOf('/');
    return slash >= 0 && slash < trimmed.length - 1 ? trimmed.slice(slash + 1) : trimmed;
  }

  function selectPrimaryEntry(entries) {
    const valid = entries.filter((e) => e && typeof e === 'object');
    if (valid.length === 0) return null;
    valid.sort((a, b) => {
      const aVer = a.keyMatch === true ? 1 : 0;
      const bVer = b.keyMatch === true ? 1 : 0;
      if (aVer !== bVer) return bVer - aVer;
      const aHasExt = a.ext && Object.keys(a.ext).length > 0 ? 1 : 0;
      const bHasExt = b.ext && Object.keys(b.ext).length > 0 ? 1 : 0;
      if (aHasExt !== bHasExt) return bHasExt - aHasExt;
      return String(b.ts || '').localeCompare(String(a.ts || ''));
    });
    return { primary: valid[0], count: valid.length };
  }

  function showTooltip(badge, entry, author, totalCount) {
    const tip = ensureFloatingTooltip();
    tip.textContent = '';

    const verified = entry.keyMatch === true;
    const head = document.createElement('div');
    head.className = 'colophon-tooltip__head';

    const statusSpan = document.createElement('span');
    statusSpan.className = verified
      ? 'colophon-tooltip__status--verified'
      : 'colophon-tooltip__status--unverified';
    statusSpan.textContent = verified
      ? author
        ? `✓ Signed by @${author}`
        : '✓ Verified signature'
      : keyStatusText(entry, author);
    head.append(statusSpan);

    const algo = shortKeyType(entry.keyType);
    if (algo) {
      const algoSpan = document.createElement('span');
      algoSpan.className = 'colophon-tooltip__algo';
      algoSpan.textContent = algo;
      head.append(algoSpan);
    }
    tip.append(head);

    const ext = entry.ext && typeof entry.ext === 'object' ? entry.ext : null;
    const rows = [];
    if (ext) {
      if (ext.agent) rows.push(['Agent', String(ext.agent)]);
      if (ext.model) rows.push(['Model', String(ext.model)]);
      if (ext.name) rows.push(['Name', String(ext.name)]);
      for (const [k, v] of Object.entries(ext)) {
        if (k === 'agent' || k === 'model' || k === 'name') continue;
        rows.push([k, String(v)]);
      }
    }
    if (entry.sealed && rows.length === 0) {
      rows.push(['Session', 'Sealed (encrypted)']);
    }
    if (totalCount > 1) {
      rows.push(['Attestations', `${totalCount} entries`]);
    }

    if (rows.length > 0) {
      const meta = document.createElement('div');
      meta.className = 'colophon-tooltip__meta';
      for (const [k, v] of rows) {
        const row = document.createElement('div');
        row.className = 'colophon-tooltip__kv';
        const keyEl = document.createElement('span');
        keyEl.className = 'colophon-tooltip__k';
        keyEl.textContent = k;
        const valEl = document.createElement('span');
        valEl.className = 'colophon-tooltip__v';
        valEl.textContent = v;
        row.append(keyEl, valEl);
        meta.append(row);
      }
      tip.append(meta);
    }

    const foot = document.createElement('div');
    foot.className = 'colophon-tooltip__foot';
    const footParts = [
      shortTimestamp(entry.ts || entry.ingestedAt),
      entry.id ? entry.id.slice(0, 12) : '',
    ].filter(Boolean);
    foot.textContent = footParts.join(' · ');
    if (entry.id) {
      const hint = document.createElement('span');
      hint.className = 'colophon-tooltip__hint';
      hint.textContent = 'Click for proof ↗';
      foot.append(hint);
    }
    tip.append(foot);

    tip.classList.add('colophon-tooltip--visible');
    const rect = badge.getBoundingClientRect();
    const tipRect = tip.getBoundingClientRect();
    let left = rect.left + rect.width / 2 - tipRect.width / 2;
    left = Math.max(8, Math.min(left, window.innerWidth - tipRect.width - 8));
    let top = rect.bottom + 6;
    if (top + tipRect.height > window.innerHeight - 8) {
      top = Math.max(8, rect.top - tipRect.height - 6);
    }
    tip.style.left = `${Math.round(left)}px`;
    tip.style.top = `${Math.round(top)}px`;
  }

  function hideTooltip() {
    if (floatingTooltip) {
      floatingTooltip.classList.remove('colophon-tooltip--visible');
    }
  }

  function badgeLabelText(entry, verified, totalCount) {
    const ext = entry.ext && typeof entry.ext === 'object' ? entry.ext : null;
    const prefix = verified ? '✓ ' : '';
    const suffix = totalCount > 1 ? ` +${totalCount - 1}` : '';
    if (ext && (ext.agent || ext.model)) {
      const parts = [
        ext.agent ? String(ext.agent) : '',
        ext.model ? shortModelName(String(ext.model)) : '',
      ].filter(Boolean);
      return `${prefix}${parts.join(' · ')}${suffix}`;
    }
    return `${prefix}agent${suffix}`;
  }

  function createBadge(entry, author, totalCount) {
    const verified = entry.keyMatch === true;
    const hasLink = typeof entry.id === 'string' && entry.id.length >= 12;
    const badge = document.createElement(hasLink ? 'a' : 'span');
    badge.className = verified
      ? 'colophon-badge colophon-badge--verified'
      : 'colophon-badge colophon-badge--unverified';
    if (hasLink) {
      badge.href = `${config.serverUrl}/e/${entry.id.slice(0, 12)}`;
      badge.target = '_blank';
      badge.rel = 'noopener noreferrer';
    } else {
      badge.tabIndex = 0;
      badge.setAttribute('role', 'note');
    }

    const label = document.createElement('span');
    label.className = 'colophon-badge__label';
    const labelText = badgeLabelText(entry, verified, totalCount);
    label.textContent = labelText;
    badge.append(label);

    badge.addEventListener('mouseenter', () => showTooltip(badge, entry, author, totalCount));
    badge.addEventListener('mouseleave', hideTooltip);
    badge.addEventListener('focus', () => showTooltip(badge, entry, author, totalCount));
    badge.addEventListener('blur', hideTooltip);

    badge.setAttribute('aria-label', `Colophon provenance: ${labelText}`);
    return badge;
  }

  function renderTarget(target, state, entries) {
    if (state.generation !== generation) return;
    if (!target.anchorEl || !target.anchorEl.isConnected) return;
    if (anchorStates.get(target.anchorEl) !== state) return;

    if (state.badgeEl && state.badgeEl.isConnected) state.badgeEl.remove();
    state.badgeEl = null;
    state.status = 'done';

    if (!Array.isArray(entries) || entries.length === 0) return;

    const selected = selectPrimaryEntry(entries);
    if (!selected) return;

    const group = document.createElement('span');
    group.className = 'colophon-badge-group';
    group.dataset.colophonKey = target.key;
    group.append(createBadge(selected.primary, target.author || null, selected.count));

    if (target.placement === 'after') {
      target.anchorEl.insertAdjacentElement('afterend', group);
    } else {
      target.anchorEl.append(group);
    }
    state.badgeEl = group;
  }

  // -------------------------------------------------------------------------
  // Scanning + SPA navigation
  // -------------------------------------------------------------------------

  function scanPage() {
    if (location.pathname !== lastPathname) {
      lastPathname = location.pathname;
      resetPage();
    }
    const page = detectPage();
    if (!page) return;

    for (const target of collectTargets(page)) {
      registerTarget(target).catch(() => {});
    }
  }

  function scheduleScan() {
    if (scanTimer !== null) return;
    scanTimer = setTimeout(() => {
      scanTimer = null;
      scanPage();
    }, RESCAN_DEBOUNCE_MS);
  }

  function onNavigation() {
    if (scanTimer !== null) {
      clearTimeout(scanTimer);
      scanTimer = null;
    }
    scanPage();
    scheduleScan();
  }

  function isRelevantMutation(mutation) {
    if (mutation.type !== 'childList') return false;
    const targetEl =
      mutation.target.nodeType === 1 ? mutation.target : mutation.target.parentElement;
    if (targetEl && targetEl.closest && targetEl.closest('.colophon-badge-group')) {
      return false;
    }
    for (const list of [mutation.addedNodes, mutation.removedNodes]) {
      if (list.length === 0) continue;
      let allOurs = true;
      for (const node of list) {
        if (!(
          node.nodeType === 1 &&
          node.classList &&
          node.classList.contains('colophon-badge-group')
        )) {
          allOurs = false;
          break;
        }
      }
      if (!allOurs) return true;
    }
    return false;
  }

  async function onStorageChanged(changes, areaName) {
    if (areaName && areaName !== 'local') return;
    if (!('namespaceKey' in changes) && !('serverUrl' in changes)) return;
    config = await loadConfig();
    hashCache.clear();
    resultCache.clear();
    resetPage();
    scanPage();
  }

  function addStorageChangeListener() {
    if (globalThis.browser?.storage?.onChanged) {
      globalThis.browser.storage.onChanged.addListener(onStorageChanged);
    } else if (globalThis.chrome?.storage?.onChanged) {
      chrome.storage.onChanged.addListener(onStorageChanged);
    }
  }

  async function init() {
    config = await loadConfig();
    lastPathname = location.pathname;

    const observer = new MutationObserver((mutations) => {
      for (const mutation of mutations) {
        if (isRelevantMutation(mutation)) {
          scheduleScan();
          return;
        }
      }
    });
    observer.observe(document.documentElement, { childList: true, subtree: true });

    document.addEventListener('turbo:load', onNavigation);
    document.addEventListener('turbo:render', onNavigation);
    document.addEventListener('pjax:end', onNavigation);
    window.addEventListener('popstate', onNavigation);
    window.addEventListener('scroll', hideTooltip, { passive: true, capture: true });
    window.addEventListener('resize', hideTooltip, { passive: true });
    document.addEventListener('keydown', (e) => {
      if (e.key === 'Escape') hideTooltip();
    });
    addStorageChangeListener();

    scanPage();
  }

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', () => init().catch(() => {}), { once: true });
  } else {
    init().catch(() => {});
  }
})();
