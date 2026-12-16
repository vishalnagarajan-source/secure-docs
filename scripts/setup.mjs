#!/usr/bin/env node
/**
 * Interactive CLI setup for VaultDocs (writes js/config.js)
 */
import fs from "node:fs";
import path from "node:path";
import readline from "node:readline/promises";
import { stdin as input, stdout as output } from "node:process";
import {
  bytesToHex,
  deriveAdminPasswordHash,
  randomBytes,
} from "../js/crypto.js";

const rl = readline.createInterface({ input, output });

try {
  console.log("\nVaultDocs — Admin Configuration Setup\n");
  const password = await rl.question("Enter your Admin Password (min 8 chars): ");
  if (!password || password.length < 8) {
    console.error("Error: Admin password must be at least 8 characters.");
    process.exit(1);
  }
  const confirm = await rl.question("Confirm Admin Password: ");
  if (password !== confirm) {
    console.error("Error: Passwords do not match.");
    process.exit(1);
  }

  const owner = (await rl.question("GitHub Username / Org (e.g. vishalnagarajan-source): ")).trim();
  const repo = (await rl.question("GitHub Repository Name (e.g. secure-docs): ")).trim();
  const branch = (await rl.question("GitHub Pages Branch [main]: ")).trim() || "main";

  const saltHex = bytesToHex(randomBytes(16));
  const iterations = 250000;
  const hashHex = await deriveAdminPasswordHash(password, saltHex, iterations);

  const configContent = `/**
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

  const target = path.resolve(process.cwd(), "js/config.js");
  fs.writeFileSync(target, configContent, "utf8");
  console.log(`\nSaved configuration to ${target}\n`);
} finally {
  rl.close();
}
