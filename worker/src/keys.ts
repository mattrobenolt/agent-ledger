/**
 * Principal key authority resolver.
 * - `ssh:SHA256:<fp>` -> self-certifying (matches pubkey fingerprint directly)
 * - `github:<user>`   -> fetches https://github.com/<user>.keys + /users/<user>/ssh_signing_keys
 */

import { sshPubkeyFingerprint } from "./sshsig.ts";

export interface KeyCache {
  get(principal: string): string[] | null;
  set(principal: string, keys: string[], ttlSeconds: number): void;
}

function normalizePubkeyLine(line: string): string | null {
  const parts = line.trim().split(/\s+/);
  if (parts.length < 2) return null;
  return `${parts[0]} ${parts[1]}`;
}

async function fetchGithubKeys(username: string): Promise<string[]> {
  if (!/^[a-zA-Z0-9-]{1,39}$/.test(username)) {
    return [];
  }
  const keys = new Set<string>();

  // 1. Auth keys (.keys)
  const authRes = await fetch(`https://github.com/${username}.keys`, {
    headers: { "User-Agent": "agent-ledger/0.1" },
  });
  if (authRes.ok) {
    const text = await authRes.text();
    for (const line of text.split(/\r?\n/)) {
      const norm = normalizePubkeyLine(line);
      if (norm) keys.add(norm);
    }
  }

  // 2. Dedicated SSH signing keys API
  const signRes = await fetch(`https://api.github.com/users/${username}/ssh_signing_keys`, {
    headers: {
      "User-Agent": "agent-ledger/0.1",
      Accept: "application/vnd.github+json",
    },
  });
  if (signRes.ok) {
    const items = (await signRes.json()) as Array<{ key?: string }>;
    for (const item of items) {
      if (item.key) {
        const norm = normalizePubkeyLine(item.key);
        if (norm) keys.add(norm);
      }
    }
  }

  return [...keys];
}

export async function verifyPrincipalOwnsPubkey(
  principal: string,
  pubkeyLine: string,
  cache?: KeyCache,
): Promise<boolean> {
  const norm = normalizePubkeyLine(pubkeyLine);
  if (!norm) return false;

  if (principal.startsWith("ssh:")) {
    const expectedFp = principal.slice("ssh:".length);
    const actualFp = await sshPubkeyFingerprint(norm);
    return actualFp === expectedFp;
  }

  if (principal.startsWith("github:")) {
    const username = principal.slice("github:".length);
    let allowed = cache?.get(principal) ?? null;
    if (!allowed) {
      allowed = await fetchGithubKeys(username);
      if (allowed.length > 0 && cache) {
        cache.set(principal, allowed, 3600);
      }
    }
    return allowed.includes(norm);
  }

  return false;
}
