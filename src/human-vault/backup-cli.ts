import { createPrivateKey, createPublicKey } from "node:crypto";
import { configuredPath, readBounded } from "../config/protected-file.ts";
import { privateInput } from "../developer/private-input.ts";
import { BackupFormatError } from "./backup-envelope.ts";
import { createVaultBackup, releaseVaultRestore, restoreVaultBackup } from "./vault-backup.ts";

function loadPublic(path: string) {
  const pem = readBounded(configuredPath(path)).toString("utf8").trim();
  if (!/^-----BEGIN PUBLIC KEY-----\r?\n[A-Za-z0-9+/=\r\n]+\r?\n-----END PUBLIC KEY-----$/.test(pem)) {
    throw new BackupFormatError("Backup creation requires an RSA public key PEM.");
  }
  return createPublicKey(pem);
}

function loadPrivate(path: string) {
  const pem = readBounded(configuredPath(path));
  try {
    return createPrivateKey(pem);
  } finally {
    pem.fill(0);
  }
}

async function main(args: string[]) {
  const [action, source, target, key, digest] = args;
  if (action === "create" && args.length === 4) {
    return createVaultBackup(configuredPath(source), configuredPath(target), loadPublic(key!));
  }
  if (action === "restore" && args.length === 5) {
    const privateKey = loadPrivate(key!);
    return restoreVaultBackup(configuredPath(source), configuredPath(target), privateKey, digest!);
  }
  if (action === "incident-restore" && args.length === 6) {
    if (!process.stdin.isTTY || !process.stderr.isTTY) {
      throw new BackupFormatError("Incident restore requires an attended terminal for hidden passphrase entry.");
    }
    const absoluteSource = configuredPath(source);
    const absoluteTarget = configuredPath(target);
    const vault = args[5]!;
    if (!/^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/.test(vault)) {
      throw new BackupFormatError("Choose the full personal vault ID from the protected incident record.");
    }
    const previousPassphrase = await privateInput("Previous vault passphrase: ");
    const replacementPassphrase = await privateInput("New vault passphrase: ");
    if (replacementPassphrase !== await privateInput("Repeat new vault passphrase: ")) {
      throw new BackupFormatError("The new vault passphrases did not match.");
    }
    return restoreVaultBackup(absoluteSource, absoluteTarget, loadPrivate(key!), digest!,
      { vault, previousPassphrase, replacementPassphrase });
  }
  if (action === "release" && args.length === 3) {
    return releaseVaultRestore(configuredPath(source), target!);
  }
  throw new BackupFormatError(
    "Use create <vault-db> <new-backup> <public-pem>, restore <backup> <new-vault-db> <private-pem> <sha256>, " +
    "incident-restore <backup> <new-vault-db> <private-pem> <sha256> <personal-vault-id>, " +
    "or release <staged-vault-db> <sha256>. Paths must be absolute.",
  );
}

try {
  console.log(JSON.stringify(await main(process.argv.slice(2))));
} catch (error) {
  console.error(error instanceof BackupFormatError ? error.message :
    "Standalone vault backup operation failed. Check the protected paths, backup receipt, and recovery key.");
  process.exitCode = 1;
}
