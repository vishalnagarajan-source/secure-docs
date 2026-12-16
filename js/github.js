/**
 * GitHub REST API Client for VaultDocs
 * ------------------------------------
 * Uses GitHub Git Data API to commit/delete encrypted .vdoc files atomically
 * directly from the Admin Portal on GitHub Pages.
 */

import { bytesToBase64 } from "./crypto.js";

const API_BASE = "https://api.github.com";

export function detectGitHubRepoFromLocation(loc = globalThis.location) {
  if (!loc) return { owner: "", repo: "" };
  const host = (loc.hostname || "").toLowerCase();
  const pathParts = (loc.pathname || "/").split("/").filter(Boolean);

  if (host.endsWith(".github.io")) {
    const owner = host.slice(0, -".github.io".length);
    const repo = pathParts.length > 0 && !pathParts[0].endsWith(".html")
      ? pathParts[0]
      : `${owner}.github.io`;
    return { owner, repo };
  }
  return { owner: "", repo: "" };
}

export class GitHubVaultClient {
  constructor({ owner, repo, branch = "main", token }) {
    this.owner = owner.trim();
    this.repo = repo.trim();
    this.branch = (branch || "main").trim();
    this.token = (token || "").trim();
  }

  headers(extra = {}) {
    if (!this.token) {
      throw new Error("GitHub Personal Access Token is required.");
    }
    return {
      Accept: "application/vnd.github+json",
      Authorization: `Bearer ${this.token}`,
      "X-GitHub-Api-Version": "2022-11-28",
      ...extra,
    };
  }

  async request(path, options = {}) {
    const url = `${API_BASE}${path}`;
    const res = await fetch(url, {
      ...options,
      headers: this.headers(options.headers || {}),
    });

    if (!res.ok) {
      let msg = `GitHub API error (${res.status})`;
      try {
        const body = await res.json();
        if (body && body.message) msg = `${msg}: ${body.message}`;
      } catch {
        // Ignore JSON parse error
      }
      const err = new Error(msg);
      err.status = res.status;
      throw err;
    }

    if (res.status === 204) return null;
    return res.json();
  }

  async verifyAccess() {
    return this.request(
      `/repos/${encodeURIComponent(this.owner)}/${encodeURIComponent(this.repo)}/branches/${encodeURIComponent(this.branch)}`
    );
  }

  /**
   * Fetches raw bytes of a file in the repo via Git Blobs API (bypasses CDN cache).
   * Returns Uint8Array or null if file does not exist.
   */
  async fetchFileBytes(filePath) {
    try {
      const ref = await this.request(
        `/repos/${encodeURIComponent(this.owner)}/${encodeURIComponent(this.repo)}/git/ref/heads/${encodeURIComponent(this.branch)}`
      );
      const commit = await this.request(
        `/repos/${encodeURIComponent(this.owner)}/${encodeURIComponent(this.repo)}/git/commits/${ref.object.sha}`
      );
      const tree = await this.request(
        `/repos/${encodeURIComponent(this.owner)}/${encodeURIComponent(this.repo)}/git/trees/${commit.tree.sha}?recursive=1`
      );
      const entry = (tree.tree || []).find((item) => item.path === filePath);
      if (!entry) return null;

      const blob = await this.request(
        `/repos/${encodeURIComponent(this.owner)}/${encodeURIComponent(this.repo)}/git/blobs/${entry.sha}`
      );
      const cleanB64 = (blob.content || "").replace(/\s+/g, "");
      const binary = atob(cleanB64);
      const bytes = new Uint8Array(binary.length);
      for (let i = 0; i < binary.length; i++) {
        bytes[i] = binary.charCodeAt(i);
      }
      return bytes;
    } catch (err) {
      if (err.status === 404) return null;
      throw err;
    }
  }

  /**
   * Atomically commits file additions/updates and deletions to the target branch.
   * upserts: Array<{ path: string, bytes: Uint8Array }>
   * deletes: Array<string>
   */
  async commitChanges({ upserts = [], deletes = [], message }) {
    const repoBase = `/repos/${encodeURIComponent(this.owner)}/${encodeURIComponent(this.repo)}`;

    const ref = await this.request(
      `${repoBase}/git/ref/heads/${encodeURIComponent(this.branch)}`
    );
    const latestCommitSha = ref.object.sha;

    const latestCommit = await this.request(
      `${repoBase}/git/commits/${latestCommitSha}`
    );
    const baseTreeSha = latestCommit.tree.sha;

    const treeEntries = [];

    for (const item of upserts) {
      const blob = await this.request(`${repoBase}/git/blobs`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          content: bytesToBase64(item.bytes),
          encoding: "base64",
        }),
      });
      treeEntries.push({
        path: item.path,
        mode: "100644",
        type: "blob",
        sha: blob.sha,
      });
    }

    if (deletes.length > 0) {
      const currentTree = await this.request(
        `${repoBase}/git/trees/${baseTreeSha}?recursive=1`
      );
      const existingPaths = new Set((currentTree.tree || []).map((t) => t.path));
      for (const delPath of deletes) {
        if (existingPaths.has(delPath)) {
          treeEntries.push({
            path: delPath,
            mode: "100644",
            type: "blob",
            sha: null,
          });
        }
      }
    }

    if (treeEntries.length === 0) {
      return { commitSha: latestCommitSha, skipped: true };
    }

    const newTree = await this.request(`${repoBase}/git/trees`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        base_tree: baseTreeSha,
        tree: treeEntries,
      }),
    });

    const newCommit = await this.request(`${repoBase}/git/commits`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        message,
        tree: newTree.sha,
        parents: [latestCommitSha],
      }),
    });

    await this.request(
      `${repoBase}/git/refs/heads/${encodeURIComponent(this.branch)}`,
      {
        method: "PATCH",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ sha: newCommit.sha, force: false }),
      }
    );

    return { commitSha: newCommit.sha, skipped: false };
  }
}
