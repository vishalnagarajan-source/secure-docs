import { CONFIG } from "./config.js";
import {
  bytesToHex,
  decryptJson,
  decryptVaultPackage,
  deriveAdminPasswordHash,
  encryptJson,
  encryptVaultPackage,
  generateShareId,
  generateSharePassword,
  randomBytes,
  verifyAdminPassword,
} from "./crypto.js";
import {
  detectGitHubRepoFromLocation,
  GitHubVaultClient,
} from "./github.js";

const PAT_STORAGE_KEY = "vaultdocs_encrypted_pat_v1";
const REPO_STORAGE_KEY = "vaultdocs_repo_settings_v1";
const MAX_FILE_BYTES = 50 * 1024 * 1024; // 50 MB

const state = {
  adminPassword: null,
  ghClient: null,
  vaultIndex: { documents: [], shares: [] },
  selectedFile: null,
  reshareTarget: null,
};

// DOM Elements
const setupSection = document.getElementById("setup-section");
const loginSection = document.getElementById("login-section");
const dashboardSection = document.getElementById("dashboard-section");
const logoutBtn = document.getElementById("logout-btn");
const dashboardBanner = document.getElementById("dashboard-banner");

function showAlert(el, message, type = "danger") {
  el.className = `alert alert-${type}`;
  el.textContent = message;
  el.classList.remove("hidden");
}

function hideAlert(el) {
  el.classList.add("hidden");
  el.textContent = "";
}

function showBanner(message, type = "info") {
  showAlert(dashboardBanner, message, type);
}

function formatDate(ts) {
  if (!ts) return "Never";
  return new Date(ts).toLocaleString();
}

function getViewerBaseUrl() {
  const url = new URL("./index.html", window.location.href);
  return url.href;
}

function buildShareUrl(shareId) {
  const base = getViewerBaseUrl().replace(/\/index\.html$/, "/");
  return `${base}?s=${encodeURIComponent(shareId)}`;
}

function downloadBlob(bytes, filename, mime = "application/octet-stream") {
  const blob = new Blob([bytes], { type: mime });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

async function detectAndValidateFile(file) {
  if (!file) throw new Error("Please select a .pdf or .docx file.");
  if (file.size === 0) throw new Error("The selected file is empty.");
  if (file.size > MAX_FILE_BYTES) {
    throw new Error("File exceeds the 50 MB GitHub API limit.");
  }

  const lower = file.name.toLowerCase();
  const buf = new Uint8Array(await file.arrayBuffer());
  if (lower.endsWith(".pdf")) {
    // Check %PDF-
    if (
      buf.length < 5 ||
      buf[0] !== 0x25 ||
      buf[1] !== 0x50 ||
      buf[2] !== 0x44 ||
      buf[3] !== 0x46 ||
      buf[4] !== 0x2d
    ) {
      throw new Error("File has .pdf extension but does not have a valid PDF header.");
    }
    return { fileType: "pdf", mimeType: "application/pdf", bytes: buf };
  }

  if (lower.endsWith(".docx")) {
    // DOCX is a ZIP container starting with PK\x03\x04
    if (
      buf.length < 4 ||
      buf[0] !== 0x50 ||
      buf[1] !== 0x4b ||
      buf[2] !== 0x03 ||
      buf[3] !== 0x04
    ) {
      throw new Error("File has .docx extension but is not a valid OOXML (.docx) archive.");
    }
    return {
      fileType: "docx",
      mimeType: "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
      bytes: buf,
    };
  }

  throw new Error("Only .pdf and .docx documents are supported.");
}

// ============================================================
// INITIALIZATION
// ============================================================
function init() {
  bindCommonEvents();

  if (!CONFIG.isConfigured) {
    setupSection.classList.remove("hidden");
    const detected = detectGitHubRepoFromLocation();
    document.getElementById("setup-owner").value = CONFIG.githubOwner || detected.owner;
    document.getElementById("setup-repo").value = CONFIG.githubRepo || detected.repo;
    document.getElementById("setup-branch").value = CONFIG.githubBranch || "main";
    return;
  }

  loginSection.classList.remove("hidden");
}

function bindCommonEvents() {
  // Copy buttons
  document.addEventListener("click", async (e) => {
    const btn = e.target.closest("[data-copy-target]");
    if (!btn) return;
    const targetId = btn.getAttribute("data-copy-target");
    const el = document.getElementById(targetId);
    if (!el) return;
    await navigator.clipboard.writeText(el.textContent || "");
    const orig = btn.textContent;
    btn.textContent = "Copied!";
    setTimeout(() => {
      btn.textContent = orig;
    }, 1500);
  });

  logoutBtn.addEventListener("click", () => {
    state.adminPassword = null;
    state.ghClient = null;
    state.vaultIndex = { documents: [], shares: [] };
    state.selectedFile = null;
    window.location.reload();
  });

  // Setup Wizard
  const setupForm = document.getElementById("setup-form");
  setupForm.addEventListener("submit", async (e) => {
    e.preventDefault();
    const errEl = document.getElementById("setup-error");
    hideAlert(errEl);

    const pw = document.getElementById("setup-password").value;
    const pw2 = document.getElementById("setup-password-confirm").value;
    const owner = document.getElementById("setup-owner").value.trim();
    const repo = document.getElementById("setup-repo").value.trim();
    const branch = document.getElementById("setup-branch").value.trim() || "main";

    if (pw !== pw2) {
      showAlert(errEl, "Passwords do not match.");
      return;
    }

    const saltHex = bytesToHex(randomBytes(16));
    const iterations = 250000;
    const hashHex = await deriveAdminPasswordHash(pw, saltHex, iterations);

    const configSource = `/**
 * VaultDocs Configuration
 */
export const CONFIG = {
  appName: "VaultDocs",
  isConfigured: true,

  adminSaltHex: ${JSON.stringify(saltHex)},
  adminHashHex: ${JSON.stringify(hashHex)},
  adminIterations: ${iterations},

  githubOwner: ${JSON.stringify(owner)},
  githubRepo: ${JSON.stringify(repo)},
  githubBranch: ${JSON.stringify(branch)},

  vaultDir: "vault",
};
`;
    document.getElementById("setup-config-code").value = configSource;
    document.getElementById("setup-output").classList.remove("hidden");
  });

  document.getElementById("copy-config-btn").addEventListener("click", async () => {
    const code = document.getElementById("setup-config-code").value;
    await navigator.clipboard.writeText(code);
    document.getElementById("copy-config-btn").textContent = "Copied!";
    setTimeout(() => {
      document.getElementById("copy-config-btn").textContent = "Copy config.js";
    }, 1500);
  });

  document.getElementById("download-config-btn").addEventListener("click", () => {
    const code = document.getElementById("setup-config-code").value;
    downloadBlob(new TextEncoder().encode(code), "config.js", "application/javascript");
  });

  // Admin Login
  document.getElementById("login-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const errEl = document.getElementById("login-error");
    hideAlert(errEl);

    const password = document.getElementById("admin-password-input").value;
    const ok = await verifyAdminPassword(
      password,
      CONFIG.adminSaltHex,
      CONFIG.adminHashHex,
      CONFIG.adminIterations || 250000
    );

    if (!ok) {
      showAlert(errEl, "Invalid admin password.");
      return;
    }

    state.adminPassword = password;
    document.getElementById("admin-password-input").value = "";
    loginSection.classList.add("hidden");
    dashboardSection.classList.remove("hidden");
    logoutBtn.classList.remove("hidden");

    await initDashboard();
  });

  // File dropzone
  const dropzone = document.getElementById("file-dropzone");
  const fileInput = document.getElementById("doc-file-input");
  const dropzoneLabel = document.getElementById("dropzone-label");
  const titleInput = document.getElementById("doc-title-input");

  const handleFilePicked = (file) => {
    state.selectedFile = file || null;
    if (file) {
      const sizeKb = (file.size / 1024).toFixed(1);
      dropzoneLabel.innerHTML = `<strong>${escapeHtml(file.name)}</strong><div class="form-hint">${sizeKb} KB selected</div>`;
      if (!titleInput.value.trim()) {
        titleInput.value = file.name.replace(/\.(pdf|docx)$/i, "");
      }
    }
  };

  fileInput.addEventListener("change", () => handleFilePicked(fileInput.files[0]));
  dropzone.addEventListener("dragover", (e) => {
    e.preventDefault();
    dropzone.classList.add("dragover");
  });
  dropzone.addEventListener("dragleave", () => dropzone.classList.remove("dragover"));
  dropzone.addEventListener("drop", (e) => {
    e.preventDefault();
    dropzone.classList.remove("dragover");
    if (e.dataTransfer.files && e.dataTransfer.files[0]) {
      fileInput.files = e.dataTransfer.files;
      handleFilePicked(e.dataTransfer.files[0]);
    }
  });

  // Receiver password generator
  const sharePwInput = document.getElementById("share-password-input");
  sharePwInput.value = generateSharePassword();
  document.getElementById("regen-password-btn").addEventListener("click", () => {
    sharePwInput.value = generateSharePassword();
  });

  // GitHub connection form
  document.getElementById("github-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    await connectGitHubFromForm();
  });

  document.getElementById("forget-pat-btn").addEventListener("click", () => {
    localStorage.removeItem(PAT_STORAGE_KEY);
    document.getElementById("gh-token-input").value = "";
    state.ghClient = null;
    updateGitHubBadge(false);
    showBanner("Saved GitHub token cleared from this browser.", "warning");
  });

  document.getElementById("refresh-vault-btn").addEventListener("click", async () => {
    if (!state.ghClient) {
      showBanner("Connect your GitHub repository first to refresh the vault.", "warning");
      return;
    }
    await loadVaultIndex();
  });

  // Publish Share
  document.getElementById("share-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    await handleShareSubmit({ publishToGitHub: true });
  });

  // Manual export .vdoc fallback
  document.getElementById("export-vdoc-btn").addEventListener("click", async () => {
    await handleShareSubmit({ publishToGitHub: false });
  });

  // Re-share modal events
  document.getElementById("reshare-regen-btn").addEventListener("click", () => {
    document.getElementById("reshare-password").value = generateSharePassword();
  });
  document.getElementById("reshare-cancel-btn").addEventListener("click", () => {
    state.reshareTarget = null;
    document.getElementById("reshare-modal").classList.add("hidden");
  });
  document.getElementById("reshare-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    await handleReshareSubmit();
  });
}

async function initDashboard() {
  const detected = detectGitHubRepoFromLocation();
  let savedRepo = {};
  try {
    savedRepo = JSON.parse(localStorage.getItem(REPO_STORAGE_KEY) || "{}");
  } catch {
    savedRepo = {};
  }

  document.getElementById("gh-owner-input").value =
    savedRepo.owner || CONFIG.githubOwner || detected.owner || "";
  document.getElementById("gh-repo-input").value =
    savedRepo.repo || CONFIG.githubRepo || detected.repo || "";
  document.getElementById("gh-branch-input").value =
    savedRepo.branch || CONFIG.githubBranch || "main";

  // Auto-decrypt saved PAT if present
  const encryptedPat = localStorage.getItem(PAT_STORAGE_KEY);
  if (encryptedPat) {
    try {
      const payload = await decryptJson(encryptedPat, state.adminPassword);
      if (payload && payload.token) {
        document.getElementById("gh-token-input").value = payload.token;
        await connectGitHubFromForm({ silent: true });
      }
    } catch {
      localStorage.removeItem(PAT_STORAGE_KEY);
    }
  }
}

function updateGitHubBadge(connected, label = "") {
  const badge = document.getElementById("gh-status-badge");
  if (connected) {
    badge.className = "badge badge-success";
    badge.textContent = label || "Connected";
  } else {
    badge.className = "badge badge-warning";
    badge.textContent = "Not Connected";
  }
}

async function connectGitHubFromForm({ silent = false } = {}) {
  const errEl = document.getElementById("gh-error");
  hideAlert(errEl);

  const owner = document.getElementById("gh-owner-input").value.trim();
  const repo = document.getElementById("gh-repo-input").value.trim();
  const branch = document.getElementById("gh-branch-input").value.trim() || "main";
  const token = document.getElementById("gh-token-input").value.trim();
  const remember = document.getElementById("remember-pat-checkbox").checked;

  if (!owner || !repo || !token) {
    if (!silent) showAlert(errEl, "Owner, repository, and Fine-Grained PAT are required.");
    return;
  }

  try {
    const client = new GitHubVaultClient({ owner, repo, branch, token });
    await client.verifyAccess();
    state.ghClient = client;

    localStorage.setItem(
      REPO_STORAGE_KEY,
      JSON.stringify({ owner, repo, branch })
    );

    if (remember) {
      const enc = await encryptJson({ token }, state.adminPassword);
      localStorage.setItem(PAT_STORAGE_KEY, enc);
    } else {
      localStorage.removeItem(PAT_STORAGE_KEY);
    }

    updateGitHubBadge(true, `${owner}/${repo}@${branch}`);
    await loadVaultIndex();
    if (!silent) {
      showBanner(`Connected to ${owner}/${repo} (${branch}).`, "success");
    }
  } catch (err) {
    state.ghClient = null;
    updateGitHubBadge(false);
    showAlert(errEl, err.message || "Failed to connect to GitHub.");
  }
}

async function loadVaultIndex() {
  if (!state.ghClient) return;
  const indexPath = `${CONFIG.vaultDir}/admin-index.vdoc`;
  try {
    const bytes = await state.ghClient.fetchFileBytes(indexPath);
    if (!bytes) {
      state.vaultIndex = { documents: [], shares: [] };
    } else {
      const { dataBytes } = await decryptVaultPackage(bytes, state.adminPassword);
      state.vaultIndex = JSON.parse(new TextDecoder().decode(dataBytes));
    }
    renderSharesList();
  } catch (err) {
    showBanner(`Could not load admin vault index: ${err.message}`, "danger");
  }
}

async function buildEncryptedIndexBytes(indexObj) {
  return encryptVaultPackage({
    metadata: { type: "admin-index", updatedAt: Date.now() },
    dataBytes: new TextEncoder().encode(JSON.stringify(indexObj)),
    password: state.adminPassword,
  });
}

async function handleShareSubmit({ publishToGitHub }) {
  const errEl = document.getElementById("share-error");
  hideAlert(errEl);

  const file = state.selectedFile || document.getElementById("doc-file-input").files[0];
  const title = document.getElementById("doc-title-input").value.trim();
  const recipient = document.getElementById("recipient-input").value.trim();
  const expiryHours = Number(document.getElementById("expiry-select").value || "0");
  const receiverPassword = document.getElementById("share-password-input").value.trim();
  const blurOnUnfocus = document.getElementById("blur-unfocus-checkbox").checked;
  const saveMaster = document.getElementById("save-master-checkbox").checked;

  if (!title || !recipient || !receiverPassword) {
    showAlert(errEl, "Please provide a document title, recipient, and receiver password.");
    return;
  }

  if (publishToGitHub && !state.ghClient) {
    showAlert(
      errEl,
      "Connect your GitHub repository & PAT on the right panel first, or click 'Export .vdoc Only' for manual git push."
    );
    return;
  }

  const publishBtn = document.getElementById("publish-share-btn");
  const exportBtn = document.getElementById("export-vdoc-btn");
  publishBtn.disabled = true;
  exportBtn.disabled = true;

  try {
    const parsed = await detectAndValidateFile(file);
    const now = Date.now();
    const expiresAt = expiryHours > 0 ? now + expiryHours * 3600 * 1000 : null;
    const shareId = generateShareId(16);
    const docId = generateShareId(12);

    const shareMetadata = {
      shareId,
      docId,
      title,
      fileName: file.name,
      fileType: parsed.fileType,
      mimeType: parsed.mimeType,
      recipient,
      createdAt: now,
      expiresAt,
      blurOnUnfocus,
    };

    const shareVdocBytes = await encryptVaultPackage({
      metadata: shareMetadata,
      dataBytes: parsed.bytes,
      password: receiverPassword,
    });

    if (!publishToGitHub) {
      downloadBlob(shareVdocBytes, `${shareId}.vdoc`);
      displayShareResult(shareId, receiverPassword, false);
      return;
    }

    const upserts = [
      {
        path: `${CONFIG.vaultDir}/${shareId}.vdoc`,
        bytes: shareVdocBytes,
      },
    ];

    let masterPath = null;
    if (saveMaster) {
      masterPath = `${CONFIG.vaultDir}/master-${docId}.vdoc`;
      const masterBytes = await encryptVaultPackage({
        metadata: {
          docId,
          title,
          fileName: file.name,
          fileType: parsed.fileType,
          mimeType: parsed.mimeType,
          createdAt: now,
        },
        dataBytes: parsed.bytes,
        password: state.adminPassword,
      });
      upserts.push({ path: masterPath, bytes: masterBytes });
    }

    const updatedIndex = {
      documents: [
        ...(state.vaultIndex.documents || []),
        {
          docId,
          title,
          fileName: file.name,
          fileType: parsed.fileType,
          masterPath,
          createdAt: now,
        },
      ],
      shares: [
        {
          shareId,
          docId,
          title,
          fileName: file.name,
          fileType: parsed.fileType,
          recipient,
          createdAt: now,
          expiresAt,
          blurOnUnfocus,
          hasMaster: Boolean(masterPath),
          revoked: false,
        },
        ...(state.vaultIndex.shares || []),
      ],
    };

    const indexBytes = await buildEncryptedIndexBytes(updatedIndex);
    upserts.push({
      path: `${CONFIG.vaultDir}/admin-index.vdoc`,
      bytes: indexBytes,
    });

    await state.ghClient.commitChanges({
      upserts,
      message: `Add protected share ${shareId} for ${recipient}`,
    });

    state.vaultIndex = updatedIndex;
    renderSharesList();
    displayShareResult(shareId, receiverPassword, true);

    // Prepare next share password automatically
    document.getElementById("share-password-input").value = generateSharePassword();
  } catch (err) {
    showAlert(errEl, err.message || "Failed to encrypt or publish document.");
  } finally {
    publishBtn.disabled = false;
    exportBtn.disabled = false;
  }
}

function displayShareResult(shareId, receiverPassword, published) {
  const box = document.getElementById("share-result");
  const badge = document.getElementById("share-result-badge");
  document.getElementById("result-link").textContent = buildShareUrl(shareId);
  document.getElementById("result-password").textContent = receiverPassword;

  if (published) {
    badge.className = "badge badge-success";
    badge.textContent = "Published to GitHub";
  } else {
    badge.className = "badge badge-warning";
    badge.textContent = `Exported (${CONFIG.vaultDir}/${shareId}.vdoc)`;
  }
  box.classList.remove("hidden");
}

function renderSharesList() {
  const listEl = document.getElementById("shares-list");
  const emptyEl = document.getElementById("shares-empty");
  const shares = state.vaultIndex.shares || [];

  listEl.innerHTML = "";
  if (shares.length === 0) {
    emptyEl.classList.remove("hidden");
    emptyEl.textContent = "No shares published yet. Upload a .pdf or .docx above to create one.";
    return;
  }
  emptyEl.classList.add("hidden");

  const now = Date.now();
  for (const share of shares) {
    const expired = share.expiresAt && now > share.expiresAt;
    const statusBadge = share.revoked
      ? `<span class="badge badge-danger">Revoked</span>`
      : expired
      ? `<span class="badge badge-warning">Expired</span>`
      : `<span class="badge badge-success">Active</span>`;

    const item = document.createElement("div");
    item.className = "share-item";
    item.innerHTML = `
      <div class="share-item-meta">
        <h4>
          ${escapeHtml(share.title)}
          <span class="badge badge-info">${escapeHtml((share.fileType || "").toUpperCase())}</span>
          ${statusBadge}
        </h4>
        <div class="share-item-sub">
          Recipient: <strong>${escapeHtml(share.recipient)}</strong> &bull;
          ID: <code class="mono">${escapeHtml(share.shareId)}</code> &bull;
          Expires: ${escapeHtml(formatDate(share.expiresAt))}
        </div>
      </div>
      <div class="share-item-actions"></div>
    `;

    const actions = item.querySelector(".share-item-actions");

    if (!share.revoked) {
      const copyBtn = document.createElement("button");
      copyBtn.className = "btn btn-secondary btn-sm";
      copyBtn.type = "button";
      copyBtn.textContent = "Copy Link";
      copyBtn.addEventListener("click", async () => {
        await navigator.clipboard.writeText(buildShareUrl(share.shareId));
        copyBtn.textContent = "Copied!";
        setTimeout(() => (copyBtn.textContent = "Copy Link"), 1400);
      });
      actions.appendChild(copyBtn);
    }

    const docRecord = (state.vaultIndex.documents || []).find(
      (d) => d.docId === share.docId && d.masterPath
    );
    if (docRecord) {
      const reshareBtn = document.createElement("button");
      reshareBtn.className = "btn btn-secondary btn-sm";
      reshareBtn.type = "button";
      reshareBtn.textContent = "New Recipient Password";
      reshareBtn.addEventListener("click", () => openReshareModal(docRecord));
      actions.appendChild(reshareBtn);
    }

    if (!share.revoked) {
      const revokeBtn = document.createElement("button");
      revokeBtn.className = "btn btn-danger btn-sm";
      revokeBtn.type = "button";
      revokeBtn.textContent = "Revoke";
      revokeBtn.addEventListener("click", () => revokeShare(share.shareId, revokeBtn));
      actions.appendChild(revokeBtn);
    }

    listEl.appendChild(item);
  }
}

function openReshareModal(docRecord) {
  state.reshareTarget = docRecord;
  document.getElementById("reshare-doc-label").textContent =
    `Document: ${docRecord.title} (${docRecord.fileName})`;
  document.getElementById("reshare-recipient").value = "";
  document.getElementById("reshare-password").value = generateSharePassword();
  hideAlert(document.getElementById("reshare-error"));
  document.getElementById("reshare-modal").classList.remove("hidden");
}

async function handleReshareSubmit() {
  const errEl = document.getElementById("reshare-error");
  hideAlert(errEl);
  if (!state.reshareTarget || !state.ghClient) return;

  const recipient = document.getElementById("reshare-recipient").value.trim();
  const expiryHours = Number(document.getElementById("reshare-expiry").value || "0");
  const receiverPassword = document.getElementById("reshare-password").value.trim();

  if (!recipient || !receiverPassword) {
    showAlert(errEl, "Recipient and password are required.");
    return;
  }

  const submitBtn = document.getElementById("reshare-submit-btn");
  submitBtn.disabled = true;

  try {
    const masterBytes = await state.ghClient.fetchFileBytes(state.reshareTarget.masterPath);
    if (!masterBytes) {
      throw new Error("Master encrypted document could not be found in vault.");
    }
    const { metadata: masterMeta, dataBytes } = await decryptVaultPackage(
      masterBytes,
      state.adminPassword
    );

    const now = Date.now();
    const expiresAt = expiryHours > 0 ? now + expiryHours * 3600 * 1000 : null;
    const shareId = generateShareId(16);

    const shareVdocBytes = await encryptVaultPackage({
      metadata: {
        shareId,
        docId: masterMeta.docId,
        title: masterMeta.title,
        fileName: masterMeta.fileName,
        fileType: masterMeta.fileType,
        mimeType: masterMeta.mimeType,
        recipient,
        createdAt: now,
        expiresAt,
        blurOnUnfocus: true,
      },
      dataBytes,
      password: receiverPassword,
    });

    const updatedIndex = {
      documents: state.vaultIndex.documents || [],
      shares: [
        {
          shareId,
          docId: masterMeta.docId,
          title: masterMeta.title,
          fileName: masterMeta.fileName,
          fileType: masterMeta.fileType,
          recipient,
          createdAt: now,
          expiresAt,
          blurOnUnfocus: true,
          hasMaster: true,
          revoked: false,
        },
        ...(state.vaultIndex.shares || []),
      ],
    };

    const indexBytes = await buildEncryptedIndexBytes(updatedIndex);

    await state.ghClient.commitChanges({
      upserts: [
        { path: `${CONFIG.vaultDir}/${shareId}.vdoc`, bytes: shareVdocBytes },
        { path: `${CONFIG.vaultDir}/admin-index.vdoc`, bytes: indexBytes },
      ],
      message: `Create new share ${shareId} for ${recipient}`,
    });

    state.vaultIndex = updatedIndex;
    renderSharesList();
    displayShareResult(shareId, receiverPassword, true);
    document.getElementById("reshare-modal").classList.add("hidden");
    state.reshareTarget = null;
    showBanner(
      `New share created for ${recipient}! Scroll up to copy the link & password.`,
      "success"
    );
  } catch (err) {
    showAlert(errEl, err.message || "Failed to create new share.");
  } finally {
    submitBtn.disabled = false;
  }
}

async function revokeShare(shareId, btn) {
  if (!state.ghClient) return;
  if (!confirm(`Revoke share ${shareId}? This permanently deletes the encrypted document blob from GitHub.`)) {
    return;
  }
  btn.disabled = true;
  btn.textContent = "Revoking...";

  try {
    const updatedIndex = {
      documents: state.vaultIndex.documents || [],
      shares: (state.vaultIndex.shares || []).map((s) =>
        s.shareId === shareId ? { ...s, revoked: true, revokedAt: Date.now() } : s
      ),
    };
    const indexBytes = await buildEncryptedIndexBytes(updatedIndex);

    await state.ghClient.commitChanges({
      upserts: [{ path: `${CONFIG.vaultDir}/admin-index.vdoc`, bytes: indexBytes }],
      deletes: [`${CONFIG.vaultDir}/${shareId}.vdoc`],
      message: `Revoke protected share ${shareId}`,
    });

    state.vaultIndex = updatedIndex;
    renderSharesList();
    showBanner(`Share ${shareId} has been permanently revoked and deleted.`, "warning");
  } catch (err) {
    showBanner(`Revoke failed: ${err.message}`, "danger");
    btn.disabled = false;
    btn.textContent = "Revoke";
  }
}

function escapeHtml(str) {
  return String(str)
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;");
}

init();
