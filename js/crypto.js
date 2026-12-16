/**
 * VaultDocs Client-Side Cryptography Engine
 * -----------------------------------------
 * Uses native Web Crypto API (PBKDF2-SHA256 + AES-256-GCM) with zero dependencies.
 * Works identically in browsers and Node.js (>= 20) for unit testing.
 */

const MAGIC = new Uint8Array([0x56, 0x44, 0x4f, 0x43]); // "VDOC"
const FORMAT_VERSION = 1;
const SALT_LEN = 16;
const IV_LEN = 12;
const DEFAULT_ITERATIONS = 250000;
const HEADER_LEN = 4 + 1 + 4 + SALT_LEN + IV_LEN; // 37 bytes

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder();

function getCrypto() {
  if (!globalThis.crypto || !globalThis.crypto.subtle) {
    throw new Error("Web Crypto API (crypto.subtle) is required over HTTPS or localhost.");
  }
  return globalThis.crypto;
}

export function randomBytes(length) {
  const bytes = new Uint8Array(length);
  getCrypto().getRandomValues(bytes);
  return bytes;
}

export function bytesToHex(bytes) {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

export function hexToBytes(hex) {
  if (typeof hex !== "string" || hex.length % 2 !== 0) {
    throw new Error("Invalid hex string.");
  }
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

export function bytesToBase64(bytes) {
  if (typeof Buffer !== "undefined") {
    return Buffer.from(bytes).toString("base64");
  }
  let binary = "";
  const chunkSize = 0x8000;
  for (let i = 0; i < bytes.length; i += chunkSize) {
    const chunk = bytes.subarray(i, i + chunkSize);
    binary += String.fromCharCode(...chunk);
  }
  return btoa(binary);
}

export function base64ToBytes(b64) {
  if (typeof Buffer !== "undefined") {
    return new Uint8Array(Buffer.from(b64, "base64"));
  }
  const binary = atob(b64);
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    out[i] = binary.charCodeAt(i);
  }
  return out;
}

export function constantTimeEqual(a, b) {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a[i] ^ b[i];
  }
  return diff === 0;
}

/**
 * Generates an unambiguous, cryptographically random share ID (URL-safe).
 */
export function generateShareId(length = 16) {
  const alphabet = "abcdefghjkmnpqrstuvwxyz23456789";
  return randomStringFromAlphabet(alphabet, length);
}

/**
 * Generates a readable, high-entropy per-share receiver password (e.g., H7KM-P9XR-W4TN).
 */
export function generateSharePassword() {
  const alphabet = "ABCDEFGHJKMNPQRSTUVWXYZ23456789"; // Excludes 0/O/1/I/L
  const raw = randomStringFromAlphabet(alphabet, 12);
  return `${raw.slice(0, 4)}-${raw.slice(4, 8)}-${raw.slice(8, 12)}`;
}

function randomStringFromAlphabet(alphabet, length) {
  const maxValid = Math.floor(256 / alphabet.length) * alphabet.length;
  let result = "";
  while (result.length < length) {
    const buf = randomBytes(length * 2);
    for (let i = 0; i < buf.length && result.length < length; i++) {
      if (buf[i] < maxValid) {
        result += alphabet[buf[i] % alphabet.length];
      }
    }
  }
  return result;
}

/**
 * Derives a 256-bit PBKDF2-SHA256 hash for admin password verification.
 */
export async function deriveAdminPasswordHash(
  password,
  saltHex,
  iterations = DEFAULT_ITERATIONS
) {
  const crypto = getCrypto();
  const keyMaterial = await crypto.subtle.importKey(
    "raw",
    textEncoder.encode(password),
    "PBKDF2",
    false,
    ["deriveBits"]
  );
  const salt = hexToBytes(saltHex);
  const bits = await crypto.subtle.deriveBits(
    {
      name: "PBKDF2",
      salt,
      iterations,
      hash: "SHA-256",
    },
    keyMaterial,
    256
  );
  return bytesToHex(new Uint8Array(bits));
}

export async function verifyAdminPassword(
  password,
  saltHex,
  expectedHashHex,
  iterations = DEFAULT_ITERATIONS
) {
  if (!password || !saltHex || !expectedHashHex) return false;
  const candidateHex = await deriveAdminPasswordHash(password, saltHex, iterations);
  return constantTimeEqual(hexToBytes(candidateHex), hexToBytes(expectedHashHex));
}

async function deriveAesKey(password, salt, iterations, usage) {
  const crypto = getCrypto();
  const keyMaterial = await crypto.subtle.importKey(
    "raw",
    textEncoder.encode(password),
    "PBKDF2",
    false,
    ["deriveKey"]
  );
  return crypto.subtle.deriveKey(
    {
      name: "PBKDF2",
      salt,
      iterations,
      hash: "SHA-256",
    },
    keyMaterial,
    { name: "AES-GCM", length: 256 },
    false,
    usage
  );
}

/**
 * Encrypts metadata + raw binary data into a compact .vdoc Uint8Array package.
 */
export async function encryptVaultPackage({
  metadata,
  dataBytes = new Uint8Array(0),
  password,
  iterations = DEFAULT_ITERATIONS,
}) {
  if (!password) throw new Error("Encryption password is required.");
  const crypto = getCrypto();

  const salt = randomBytes(SALT_LEN);
  const iv = randomBytes(IV_LEN);
  const key = await deriveAesKey(password, salt, iterations, ["encrypt"]);

  const metaBytes = textEncoder.encode(JSON.stringify(metadata));
  const payload = new Uint8Array(4 + metaBytes.length + dataBytes.length);
  const payloadView = new DataView(payload.buffer);
  payloadView.setUint32(0, metaBytes.length, false);
  payload.set(metaBytes, 4);
  payload.set(dataBytes, 4 + metaBytes.length);

  // Bind the 37-byte header as AAD so version/iterations/salt/iv cannot be tampered with.
  const header = new Uint8Array(HEADER_LEN);
  header.set(MAGIC, 0);
  header[4] = FORMAT_VERSION;
  new DataView(header.buffer).setUint32(5, iterations, false);
  header.set(salt, 9);
  header.set(iv, 9 + SALT_LEN);

  const cipherBuf = await crypto.subtle.encrypt(
    {
      name: "AES-GCM",
      iv,
      additionalData: header,
    },
    key,
    payload
  );

  const cipherBytes = new Uint8Array(cipherBuf);
  const out = new Uint8Array(HEADER_LEN + cipherBytes.length);
  out.set(header, 0);
  out.set(cipherBytes, HEADER_LEN);
  return out;
}

/**
 * Decrypts a .vdoc Uint8Array package with the given password.
 * Returns { metadata, dataBytes }.
 */
export async function decryptVaultPackage(vdocBytes, password) {
  if (!(vdocBytes instanceof Uint8Array)) {
    vdocBytes = new Uint8Array(vdocBytes);
  }
  if (vdocBytes.length < HEADER_LEN + 16) {
    throw new Error("Corrupted or invalid vault file.");
  }
  for (let i = 0; i < MAGIC.length; i++) {
    if (vdocBytes[i] !== MAGIC[i]) {
      throw new Error("Invalid vault file signature.");
    }
  }
  const version = vdocBytes[4];
  if (version !== FORMAT_VERSION) {
    throw new Error(`Unsupported vault version: ${version}`);
  }

  const header = vdocBytes.subarray(0, HEADER_LEN);
  const iterations = new DataView(
    vdocBytes.buffer,
    vdocBytes.byteOffset,
    vdocBytes.byteLength
  ).getUint32(5, false);
  const salt = vdocBytes.subarray(9, 9 + SALT_LEN);
  const iv = vdocBytes.subarray(9 + SALT_LEN, HEADER_LEN);
  const cipherBytes = vdocBytes.subarray(HEADER_LEN);

  const key = await deriveAesKey(password, salt, iterations, ["decrypt"]);
  let plainBuf;
  try {
    plainBuf = await getCrypto().subtle.decrypt(
      {
        name: "AES-GCM",
        iv,
        additionalData: header,
      },
      key,
      cipherBytes
    );
  } catch {
    throw new Error("Incorrect password or tampered document.");
  }

  const plainBytes = new Uint8Array(plainBuf);
  if (plainBytes.length < 4) {
    throw new Error("Decrypted payload is malformed.");
  }
  const metaLen = new DataView(plainBytes.buffer).getUint32(0, false);
  if (4 + metaLen > plainBytes.length) {
    throw new Error("Decrypted metadata length out of bounds.");
  }
  const metadata = JSON.parse(
    textDecoder.decode(plainBytes.subarray(4, 4 + metaLen))
  );
  const dataBytes = plainBytes.slice(4 + metaLen);
  return { metadata, dataBytes };
}

/**
 * Convenience helpers for encrypting/decrypting JSON strings (e.g., admin index or encrypted PAT).
 */
export async function encryptJson(obj, password, iterations = DEFAULT_ITERATIONS) {
  const bytes = await encryptVaultPackage({
    metadata: { type: "json" },
    dataBytes: textEncoder.encode(JSON.stringify(obj)),
    password,
    iterations,
  });
  return bytesToBase64(bytes);
}

export async function decryptJson(base64OrBytes, password) {
  const bytes =
    typeof base64OrBytes === "string"
      ? base64ToBytes(base64OrBytes)
      : base64OrBytes;
  const { dataBytes } = await decryptVaultPackage(bytes, password);
  return JSON.parse(textDecoder.decode(dataBytes));
}
