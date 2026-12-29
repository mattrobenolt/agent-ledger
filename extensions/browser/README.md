# Colophon GitHub Browser Extension

Zero-build Manifest V3 extension for Chrome and Firefox. It shows subtle provenance pills on GitHub pull requests, issues, comments, and commits:

- **`✓ Agent-authored`** — the DSSE signature is valid and the signing key is listed in `github.com/<author>.keys` for the artifact's GitHub author.
- **`Agent-authored (unverified key)`** — the signature is valid, but the key is not bound to the artifact's GitHub author (or the author could not be determined).

Hover a pill for the entry ID, timestamp, signer fingerprint, and whether metadata is age-sealed.

Subject URIs (`github:pr:owner/repo#N`, `github:issue:owner/repo#N`, `github:comment:...`, `git:commit:<sha>`) are hashed in the content script with WebCrypto. Only the 64-hex digest leaves the page; the server never sees repository names, titles, or usernames. Signatures are verified locally with WebCrypto (Ed25519, ECDSA P-384/P-521, RSA ≥ 3072; P-256 and RSA < 3072 are rejected).

## Install (zero build step)

1. Clone this repository (or copy the `extensions/browser/` directory).
2. Load the unpacked extension:
   - **Chrome**: open `chrome://extensions`, enable **Developer mode**, click **Load unpacked**, and select `extensions/browser/`.
   - **Firefox**: open `about:debugging#/runtime/this-firefox`, click **Load Temporary Add-on…**, and select `extensions/browser/manifest.json`.
3. Open a GitHub pull request (`/owner/repo/pull/N`), issue (`/owner/repo/issues/N`), commit (`/owner/repo/commit/<sha>`), or commit list. A pill appears next to the title, comment author, or commit when a valid Colophon entry exists.
4. Open the extension's options page to set a custom Colophon server URL or the optional namespace HMAC key (`COLOPHON_NAMESPACE_KEY`). In Chrome: **Details → Extension options**; in Firefox: **Add-ons Manager → Colophon → Preferences**.

## Notes

- The default server is `https://colophon.m-a8f.workers.dev`. Custom servers must send `Access-Control-Allow-Origin: *` and handle `OPTIONS` preflights.
- The namespace HMAC key only affects client-side hashing; it is stored in `chrome.storage.local` and never sent to the server.
- GitHub SSH keys are fetched from `https://github.com/<author>.keys` and cached in the background worker's memory for 1 hour.
- For Firefox, the temporary add-on is removed when the browser restarts (reload it via `about:debugging`).
- Files are plain JS/CSS/HTML with no bundler or npm dependencies; `background.js` loads `sshsig.js` as an ES module (`"type": "module"`).
