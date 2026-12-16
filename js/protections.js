/**
 * VaultDocs Document Viewer Protection Layer
 * ------------------------------------------
 * Enforces multi-layered anti-copy, anti-print, anti-download,
 * privacy-curtain on focus loss, and tamper-monitored recipient watermarking.
 */

export function createWatermarkSvgDataUrl({ recipient, shareId, timestamp }) {
  const line1 = `CONFIDENTIAL • FOR: ${recipient}`;
  const line2 = `ID: ${shareId} • ${timestamp}`;
  const safe1 = escapeXml(line1.slice(0, 48));
  const safe2 = escapeXml(line2.slice(0, 48));

  const svg = `<svg xmlns="http://www.w3.org/2000/svg" width="380" height="240" viewBox="0 0 380 240">
    <g transform="translate(190,120) rotate(-28)" fill="#0f172a" font-family="sans-serif" text-anchor="middle">
      <text x="0" y="-8" font-size="13" font-weight="700" letter-spacing="0.6">${safe1}</text>
      <text x="0" y="14" font-size="11" font-weight="500" opacity="0.85">${safe2}</text>
    </g>
  </svg>`;

  return `url("data:image/svg+xml;utf8,${encodeURIComponent(svg)}")`;
}

function escapeXml(str) {
  return String(str)
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&apos;");
}

export function attachWatermarkOverlay(targetEl, info) {
  const existing = targetEl.querySelector(":scope > .watermark-overlay");
  if (existing) existing.remove();

  const overlay = document.createElement("div");
  overlay.className = "watermark-overlay";
  overlay.setAttribute("aria-hidden", "true");
  overlay.style.backgroundImage = createWatermarkSvgDataUrl(info);
  targetEl.appendChild(overlay);
  return overlay;
}

export function enableDocumentProtections({
  stageEl,
  curtainEl,
  blurOnUnfocus = true,
  watermarkInfo,
  onTamper,
}) {
  stageEl.classList.add("protected-surface");
  const overlayEl = attachWatermarkOverlay(stageEl, watermarkInfo);

  const stopEvent = (e) => {
    e.preventDefault();
    e.stopPropagation();
    return false;
  };

  const onKeyDown = (e) => {
    const mod = e.ctrlKey || e.metaKey;
    const key = (e.key || "").toLowerCase();

    // Block Copy, Cut, Select All, Save, Print, View Source
    if (mod && ["c", "x", "a", "s", "p", "u"].includes(key)) {
      e.preventDefault();
      e.stopPropagation();
      return false;
    }

    // Block DevTools shortcuts (deterrent)
    if (
      e.key === "F12" ||
      (mod && e.shiftKey && ["i", "j", "c", "k"].includes(key))
    ) {
      e.preventDefault();
      e.stopPropagation();
      return false;
    }
  };

  const onKeyUp = (e) => {
    if (e.key === "PrintScreen") {
      if (navigator.clipboard && navigator.clipboard.writeText) {
        navigator.clipboard.writeText("").catch(() => {});
      }
      if (curtainEl) {
        curtainEl.classList.remove("hidden");
      }
    }
  };

  const onBeforePrint = () => {
    stageEl.classList.add("hidden");
  };

  const onAfterPrint = () => {
    stageEl.classList.remove("hidden");
  };

  const showCurtain = () => {
    if (blurOnUnfocus && curtainEl) {
      curtainEl.classList.remove("hidden");
    }
  };

  const onVisibilityChange = () => {
    if (document.hidden) showCurtain();
  };

  document.addEventListener("contextmenu", stopEvent, true);
  document.addEventListener("copy", stopEvent, true);
  document.addEventListener("cut", stopEvent, true);
  document.addEventListener("selectstart", stopEvent, true);
  document.addEventListener("dragstart", stopEvent, true);
  document.addEventListener("keydown", onKeyDown, true);
  document.addEventListener("keyup", onKeyUp, true);
  window.addEventListener("beforeprint", onBeforePrint);
  window.addEventListener("afterprint", onAfterPrint);
  window.addEventListener("blur", showCurtain);
  document.addEventListener("visibilitychange", onVisibilityChange);

  // Tamper monitor: if watermark overlay is removed or hidden via DevTools, lock document
  let tamperTriggered = false;
  const observer = new MutationObserver(() => {
    if (tamperTriggered) return;
    const current = stageEl.querySelector(":scope > .watermark-overlay");
    if (!current || current !== overlayEl) {
      tamperTriggered = true;
      onTamper?.("Watermark removal detected.");
      return;
    }
    const style = window.getComputedStyle(current);
    if (
      style.display === "none" ||
      style.visibility === "hidden" ||
      Number(style.opacity) < 0.05
    ) {
      tamperTriggered = true;
      onTamper?.("Watermark tampering detected.");
    }
  });

  observer.observe(stageEl, {
    childList: true,
    subtree: true,
    attributes: true,
    attributeFilter: ["style", "class", "hidden"],
  });

  return function cleanup() {
    observer.disconnect();
    document.removeEventListener("contextmenu", stopEvent, true);
    document.removeEventListener("copy", stopEvent, true);
    document.removeEventListener("cut", stopEvent, true);
    document.removeEventListener("selectstart", stopEvent, true);
    document.removeEventListener("dragstart", stopEvent, true);
    document.removeEventListener("keydown", onKeyDown, true);
    document.removeEventListener("keyup", onKeyUp, true);
    window.removeEventListener("beforeprint", onBeforePrint);
    window.removeEventListener("afterprint", onAfterPrint);
    window.removeEventListener("blur", showCurtain);
    document.removeEventListener("visibilitychange", onVisibilityChange);
  };
}
