import test from "node:test";
import assert from "node:assert/strict";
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
} from "../js/crypto.js";

test("admin password hash and verification", async () => {
  const saltHex = bytesToHex(randomBytes(16));
  const hashHex = await deriveAdminPasswordHash("MyStrongAdminPass!2026", saltHex, 50000);

  assert.equal(
    await verifyAdminPassword("MyStrongAdminPass!2026", saltHex, hashHex, 50000),
    true
  );
  assert.equal(
    await verifyAdminPassword("WrongPassword", saltHex, hashHex, 50000),
    false
  );
  assert.equal(
    await verifyAdminPassword("", saltHex, hashHex, 50000),
    false
  );
});

test("vault package encrypts and decrypts binary PDF/DOCX bytes + metadata", async () => {
  const sampleBytes = new Uint8Array([0x25, 0x50, 0x44, 0x46, 0x2d, 1, 2, 3, 4, 5]);
  const metadata = {
    shareId: "abc123def456",
    title: "Confidential Offer",
    fileName: "offer.pdf",
    fileType: "pdf",
    recipient: "Alice Smith",
    expiresAt: Date.now() + 60_000,
  };
  const password = generateSharePassword();

  const encrypted = await encryptVaultPackage({
    metadata,
    dataBytes: sampleBytes,
    password,
    iterations: 20000,
  });

  // Ensure raw PDF header and recipient metadata do not leak in plaintext
  const asText = new TextDecoder().decode(encrypted);
  assert.equal(asText.includes("Confidential Offer"), false);
  assert.equal(asText.includes("Alice Smith"), false);

  const decrypted = await decryptVaultPackage(encrypted, password);
  assert.deepEqual(decrypted.metadata, metadata);
  assert.deepEqual(decrypted.dataBytes, sampleBytes);
});

test("wrong password or tampered ciphertext/header fails decryption", async () => {
  const encrypted = await encryptVaultPackage({
    metadata: { title: "Secret" },
    dataBytes: new Uint8Array([10, 20, 30]),
    password: "Correct-Password-123",
    iterations: 10000,
  });

  await assert.rejects(
    () => decryptVaultPackage(encrypted, "Wrong-Password-123"),
    /Incorrect password or tampered document/
  );

  // Tamper with header (AAD protected)
  const tamperedHeader = encrypted.slice();
  tamperedHeader[8] ^= 0xff;
  await assert.rejects(
    () => decryptVaultPackage(tamperedHeader, "Correct-Password-123"),
    /Incorrect password or tampered document/
  );

  // Tamper with ciphertext
  const tamperedBody = encrypted.slice();
  tamperedBody[tamperedBody.length - 1] ^= 0x01;
  await assert.rejects(
    () => decryptVaultPackage(tamperedBody, "Correct-Password-123"),
    /Incorrect password or tampered document/
  );
});

test("JSON helpers encrypt and decrypt admin index / PAT", async () => {
  const secretObj = { token: "github_pat_example_123", shares: ["s1", "s2"] };
  const enc = await encryptJson(secretObj, "AdminSecret99", 10000);
  const dec = await decryptJson(enc, "AdminSecret99");
  assert.deepEqual(dec, secretObj);
});

test("share ID and password generators produce expected formats", () => {
  const id = generateShareId(16);
  assert.match(id, /^[a-z2-9]{16}$/);

  const pw = generateSharePassword();
  assert.match(pw, /^[A-Z2-9]{4}-[A-Z2-9]{4}-[A-Z2-9]{4}$/);
});
