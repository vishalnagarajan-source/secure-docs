import { CONFIG } from "./config.js";
import { decryptVaultPackage } from "./crypto.js";
import {
  attachWatermarkOverlay,
  enableDocumentProtections,
} from "./protections.js";

const PDFJS_URL =
  "https://cdnjs.cloudflare.com/ajax/libs/pdf.js/3.11.174/pdf.min.js";
const PDFJS_WORKER_URL =
  "https://cdnjs.cloudflare.com/ajax/libs/pdf.js/3.11.174/pdf.worker.min.js";
const MAMMOTH_URL =
  "https://cdnjs.cloudflare.com/ajax/libs/mammoth/1.13.1/mammoth.browser.min.js";

const landingSection = document.getElementById("landing-section");
const unlockSection = document.getElementById("unlock-section");
const viewerSection = document.getElementById("viewer-section");
const viewerStage = document.getElementById("viewer-stage");
const viewerContent = document.getElementById("viewer-content");
const privacyCurtain = document.getElementById("privacy-curtain");

const viewerState = {
  shareId: null,
  metadata: null,
  pdfDoc: null,
  docxEl: null,
  zoom: 1.0,
  cleanupProtections: null,
  watermarkInfo: null,
};

function getShareIdFromUrl() {
  const url = new URL(window.location.href);
  const queryId = url.searchParams.get("s");
  if (queryId) return queryId.trim();
  const hash = (url.hash || "").replace(/^#/, "");
  if (hash.startsWith("s=")) return decodeURIComponent(hash.slice(2)).trim();
  return "";
}

function extractShareIdFromInput(raw) {
  const trimmed = (raw || "").trim();
  if (!trimmed) return "";
  try {
    const parsed = new URL(trimmed);
    const s = parsed.searchParams.get("s");
    if (s) return s.trim();
  } catch {
    // Not a full URL; treat as raw Share ID
  }
  return trimmed.replace(/[^a-zA-Z0-9_-]/g, "");
}

function showError(el, msg) {
  el.textContent = msg;
  el.classList.remove("hidden");
}

function hideError(el) {
  el.classList.add("hidden");
  el.textContent = "";
}

function loadScriptOnce(src) {
  return new Promise((resolve, reject) => {
    const existing = document.querySelector(`script[src="${src}"]`);
    if (existing) {
      if (existing.dataset.loaded === "1") return resolve();
      existing.addEventListener("load", () => resolve());
      existing.addEventListener("error", () =>
        reject(new Error(`Failed to load viewer library: ${src}`))
      );
      return;
    }
    const script = document.createElement("script");
    script.src = src;
    script.async = true;
    script.crossOrigin = "anonymous";
    script.addEventListener("load", () => {
      script.dataset.loaded = "1";
      resolve();
    });
    script.addEventListener("error", () =>
      reject(new Error(`Failed to load viewer library: ${src}`))
    );
    document.head.appendChild(script);
  });
}

async function ensurePdfJs() {
  await loadScriptOnce(PDFJS_URL);
  const pdfjsLib = window.pdfjsLib;
  if (!pdfjsLib) {
    throw new Error("PDF.js failed to initialize.");
  }
  if (!pdfjsLib.GlobalWorkerOptions.workerSrc) {
    try {
      const workerBlob = new Blob(
        [`importScripts(${JSON.stringify(PDFJS_WORKER_URL)});`],
        { type: "application/javascript" }
      );
      pdfjsLib.GlobalWorkerOptions.workerSrc = URL.createObjectURL(workerBlob);
    } catch {
      pdfjsLib.GlobalWorkerOptions.workerSrc = PDFJS_WORKER_URL;
    }
  }
  return pdfjsLib;
}

async function ensureMammoth() {
  await loadScriptOnce(MAMMOTH_URL);
  if (!window.mammoth) {
    throw new Error("Mammoth DOCX renderer failed to initialize.");
  }
  return window.mammoth;
}

function sanitizeDocxHtml(rawHtml) {
  const doc = new DOMParser().parseFromString(rawHtml, "text/html");
  const forbiddenTags = ["script", "iframe", "object", "embed", "link", "style", "meta", "base"];
  for (const tag of forbiddenTags) {
    for (const node of doc.body.querySelectorAll(tag)) {
      node.remove();
    }
  }
  for (const el of doc.body.querySelectorAll("*")) {
    for (const attr of Array.from(el.attributes)) {
      const name = attr.name.toLowerCase();
      const val = (attr.value || "").trim().toLowerCase();
      if (name.startsWith("on")) {
        el.removeAttribute(attr.name);
      } else if (
        (name === "href" || name === "src") &&
        (val.startsWith("javascript:") || val.startsWith("vbscript:"))
      ) {
        el.removeAttribute(attr.name);
      }
    }
    // Disable clicking external links out of protected view or force safe attributes
    if (el.tagName === "A") {
      el.setAttribute("rel", "noopener noreferrer");
      el.setAttribute("target", "_blank");
    }
  }
  return doc.body.innerHTML;
}

async function renderPdfPages() {
  if (!viewerState.pdfDoc) return;
  viewerContent.innerHTML = "";
  const pagesWrap = document.createElement("div");
  pagesWrap.className = "pdf-pages";
  viewerContent.appendChild(pagesWrap);

  const dpr = Math.min(window.devicePixelRatio || 1, 2);
  const baseWidth = Math.min(820, Math.max(300, viewerStage.clientWidth - 48));

  for (let pageNum = 1; pageNum <= viewerState.pdfDoc.numPages; pageNum++) {
    const page = await viewerState.pdfDoc.getPage(pageNum);
    const unscaledViewport = page.getViewport({ scale: 1 });
    const fitScale = baseWidth / unscaledViewport.width;
    const renderScale = fitScale * viewerState.zoom;
    const viewport = page.getViewport({ scale: renderScale });

    const pageWrap = document.createElement("div");
    pageWrap.className = "pdf-page-wrap";
    pageWrap.style.width = `${Math.floor(viewport.width)}px`;

    const canvas = document.createElement("canvas");
    canvas.width = Math.floor(viewport.width * dpr);
    canvas.height = Math.floor(viewport.height * dpr);
    canvas.style.width = `${Math.floor(viewport.width)}px`;
    canvas.style.height = `${Math.floor(viewport.height)}px`;

    const ctx = canvas.getContext("2d", { alpha: false });
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);

    // Shield div prevents native "Save Image As" / drag on canvas
    const shield = document.createElement("div");
    shield.className = "canvas-shield";

    pageWrap.appendChild(canvas);
    pageWrap.appendChild(shield);
    attachWatermarkOverlay(pageWrap, viewerState.watermarkInfo);
    pagesWrap.appendChild(pageWrap);

    await page.render({ canvasContext: ctx, viewport }).promise;
  }
}

function applyDocxZoom() {
  if (!viewerState.docxEl) return;
  viewerState.docxEl.style.fontSize = `${Math.round(100 * viewerState.zoom)}%`;
}

async function openProtectedDocument(shareId, password) {
  const vaultUrl = `./${CONFIG.vaultDir}/${encodeURIComponent(shareId)}.vdoc`;
  const res = await fetch(vaultUrl, { cache: "no-store" });
  if (!res.ok) {
    if (res.status === 404) {
      throw new Error(
        "Document not found, revoked by admin, or still deploying on GitHub Pages (wait ~30 seconds and try again)."
      );
    }
    throw new Error(`Failed to fetch encrypted document (${res.status}).`);
  }

  const encryptedBytes = new Uint8Array(await res.arrayBuffer());
  let decrypted = await decryptVaultPackage(encryptedBytes, password);
  const { metadata } = decrypted;
  let dataBytes = decrypted.dataBytes;
  decrypted = null;

  if (metadata.expiresAt && Date.now() > metadata.expiresAt) {
    dataBytes.fill(0);
    throw new Error("This protected share link has expired.");
  }

  const timestamp = new Date().toLocaleString();
  viewerState.shareId = shareId;
  viewerState.metadata = metadata;
  viewerState.zoom = 1.0;
  viewerState.watermarkInfo = {
    recipient: metadata.recipient || "Authorized Viewer",
    shareId: metadata.shareId || shareId,
    timestamp,
  };

  document.getElementById("viewer-title").textContent = metadata.title || "Protected Document";
  document.getElementById("viewer-type-badge").textContent = (
    metadata.fileType || "DOC"
  ).toUpperCase();

  const expiryText = metadata.expiresAt
    ? `Expires ${new Date(metadata.expiresAt).toLocaleString()}`
    : "No auto-expiry";
  document.getElementById("viewer-meta").textContent =
    `Watermarked for: ${metadata.recipient || "Viewer"} • ${expiryText}`;
  document.getElementById("zoom-label").textContent = "100%";

  unlockSection.classList.add("hidden");
  viewerSection.classList.remove("hidden");

  if (viewerState.cleanupProtections) {
    viewerState.cleanupProtections();
  }
  viewerState.cleanupProtections = enableDocumentProtections({
    stageEl: viewerStage,
    curtainEl: privacyCurtain,
    blurOnUnfocus: metadata.blurOnUnfocus !== false,
    watermarkInfo: viewerState.watermarkInfo,
    onTamper: (reason) => {
      lockAndClearDocument(reason);
    },
  });

  if (metadata.fileType === "pdf") {
    const pdfjsLib = await ensurePdfJs();
    const loadingTask = pdfjsLib.getDocument({
      data: dataBytes,
      disableAutoFetch: true,
      disableStream: true,
    });
    viewerState.pdfDoc = await loadingTask.promise;
    await renderPdfPages();
  } else if (metadata.fileType === "docx") {
    const mammoth = await ensureMammoth();
    const arrayBuffer = dataBytes.buffer.slice(
      dataBytes.byteOffset,
      dataBytes.byteOffset + dataBytes.byteLength
    );
    const result = await mammoth.convertToHtml({ arrayBuffer });
    dataBytes.fill(0);

    const safeHtml = sanitizeDocxHtml(result.value || "<p>(Empty document)</p>");
    viewerContent.innerHTML = "";
    const docxWrap = document.createElement("div");
    docxWrap.className = "docx-container";
    docxWrap.innerHTML = safeHtml;
    attachWatermarkOverlay(docxWrap, viewerState.watermarkInfo);
    viewerContent.appendChild(docxWrap);
    viewerState.docxEl = docxWrap;
    applyDocxZoom();
  } else {
    dataBytes.fill(0);
    throw new Error(`Unsupported document type: ${metadata.fileType}`);
  }
}

function lockAndClearDocument(reason = "") {
  if (viewerState.cleanupProtections) {
    viewerState.cleanupProtections();
    viewerState.cleanupProtections = null;
  }
  if (viewerState.pdfDoc) {
    viewerState.pdfDoc.destroy().catch(() => {});
    viewerState.pdfDoc = null;
  }
  viewerState.docxEl = null;
  viewerState.metadata = null;
  viewerContent.innerHTML = "";
  privacyCurtain.classList.add("hidden");
  viewerSection.classList.add("hidden");
  unlockSection.classList.remove("hidden");
  document.getElementById("receiver-password-input").value = "";

  const errEl = document.getElementById("unlock-error");
  if (reason) {
    showError(errEl, `Document locked: ${reason}`);
  } else {
    hideError(errEl);
  }
}

function init() {
  const shareId = getShareIdFromUrl();

  if (!shareId) {
    landingSection.classList.remove("hidden");
    document.getElementById("open-share-form").addEventListener("submit", (e) => {
      e.preventDefault();
      const raw = document.getElementById("share-id-input").value;
      const extracted = extractShareIdFromInput(raw);
      if (!extracted) return;
      window.location.href = `?s=${encodeURIComponent(extracted)}`;
    });
    return;
  }

  document.getElementById("unlock-share-id").textContent = shareId;
  unlockSection.classList.remove("hidden");

  document.getElementById("unlock-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const errEl = document.getElementById("unlock-error");
    hideError(errEl);

    const password = document.getElementById("receiver-password-input").value.trim();
    const btn = document.getElementById("unlock-btn");
    btn.disabled = true;
    btn.textContent = "Decrypting...";

    try {
      await openProtectedDocument(shareId, password);
      document.getElementById("receiver-password-input").value = "";
    } catch (err) {
      lockAndClearDocument();
      showError(errEl, err.message || "Unable to unlock document.");
    } finally {
      btn.disabled = false;
      btn.textContent = "Decrypt & View Document";
    }
  });

  document.getElementById("zoom-in-btn").addEventListener("click", async () => {
    viewerState.zoom = Math.min(2.2, Number((viewerState.zoom + 0.15).toFixed(2)));
    document.getElementById("zoom-label").textContent = `${Math.round(viewerState.zoom * 100)}%`;
    if (viewerState.pdfDoc) await renderPdfPages();
    else applyDocxZoom();
  });

  document.getElementById("zoom-out-btn").addEventListener("click", async () => {
    viewerState.zoom = Math.max(0.55, Number((viewerState.zoom - 0.15).toFixed(2)));
    document.getElementById("zoom-label").textContent = `${Math.round(viewerState.zoom * 100)}%`;
    if (viewerState.pdfDoc) await renderPdfPages();
    else applyDocxZoom();
  });

  document.getElementById("lock-doc-btn").addEventListener("click", () => {
    lockAndClearDocument();
  });

  document.getElementById("resume-view-btn").addEventListener("click", () => {
    privacyCurtain.classList.add("hidden");
  });
}

init();
