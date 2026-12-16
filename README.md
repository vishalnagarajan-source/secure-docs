# VaultDocs — Zero-Knowledge Protected Document Sharing on GitHub Pages

VaultDocs is a static, client-side encrypted document sharing platform designed for **GitHub Pages**.
Only **AES-256-GCM** encrypted `.vdoc` packages are stored in your repository—never raw `.pdf` or `.docx` files.

## Key Features

- **Admin Authentication:** Admin login verified against a salted **PBKDF2-SHA256** (250,000 iterations) hash in `js/config.js`.
- **Unique Per-Share Passwords:** Every time you share a `.pdf` or `.docx` with a recipient, VaultDocs generates a unique high-entropy password (e.g. `H7KM-P9XR-W4TN`) and a unique share link (`?s=<shareId>`).
- **1-Click Re-Share for New Recipients:** Optionally keep an admin-encrypted master copy so you can generate a brand-new link + new password + new watermark for another person without re-uploading.
- **View-Only / No Download:** Raw files are never exposed via URL or `<iframe src>`; decrypted bytes live only in volatile JavaScript memory.
- **Copy, Print & Anti-Sharing Protections:**
  - PDFs are rendered page-by-page onto `<canvas>` elements behind a transparent shield (disables text selection and right-click *"Save Image As"*).
  - `.docx` documents are rendered in a sanitized, non-selectable protected viewport.
  - `@media print` and `beforeprint` blank out the entire document during printing.
  - Blocks `Ctrl/Cmd + C`, `X`, `A`, `S`, `P`, `U`, `F12`, DevTools shortcuts, right-click, and drag.
  - Dynamic **Recipient Watermark** (`Recipient Name • Share ID • Timestamp`) tiled across every page with a `MutationObserver` tamper lock.
  - **Privacy Curtain** hides the document whenever the window loses focus or switches tabs.
  - **Expiry & Instant Kill Switch:** Set automatic link expiration and revoke any share permanently from the Admin Portal.

## Quick Setup & GitHub Pages Deployment

1. **Set your Admin Password & Repo Config** (choose either method):
   - **Terminal:** Run `node scripts/setup.mjs` and follow the prompts.
   - **Browser:** Push the repo as-is, open `admin.html` on GitHub Pages, complete the Setup Wizard, and replace `js/config.js` with the generated output.

2. **Push to GitHub & Enable GitHub Pages:**
   - Push to a GitHub repository (`main` branch).
   - Go to **Settings → Pages → Build and deployment → Source: Deploy from a branch → `main` / `/ (root)`**.

3. **Connect Admin Publishing (Fine-Grained PAT):**
   - Create a GitHub **Fine-Grained Personal Access Token** scoped **only** to your repository with **Contents: Read and write** permission.
   - Sign in at `admin.html` with your Admin Password and enter the PAT (optionally saved in `localStorage` AES-256-encrypted with your Admin Password).
   - Upload any `.pdf` or `.docx`, enter the recipient name, and click **Encrypt & Publish to GitHub**.

> **Security Note on Static Hosting:** Because GitHub Pages is static hosting with no backend server, no website can physically prevent someone from photographing their screen with a camera or forwarding a link+password to another person. VaultDocs deters unauthorized sharing through unique per-recipient passwords, permanent recipient watermarks on every page, automatic link expiration, and 1-click admin revocation.
