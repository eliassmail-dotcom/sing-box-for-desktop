const fs = require("node:fs");
const path = require("node:path");
const crypto = require("node:crypto");

function normalizeModificationTimes(directory, timestamp) {
  for (const entry of fs.readdirSync(directory, { withFileTypes: true })) {
    const entryPath = path.join(directory, entry.name);
    if (entry.isDirectory()) {
      normalizeModificationTimes(entryPath, timestamp);
      fs.utimesSync(entryPath, timestamp, timestamp);
    } else if (entry.isSymbolicLink()) {
      fs.lutimesSync(entryPath, timestamp, timestamp);
    } else {
      fs.utimesSync(entryPath, timestamp, timestamp);
    }
  }
  fs.utimesSync(directory, timestamp, timestamp);
}

exports.afterPack = async (context) => {
  if (context.electronPlatformName === "linux") {
    const sourceDateEpoch = process.env.SOURCE_DATE_EPOCH;
    if (sourceDateEpoch === undefined || !/^[0-9]+$/u.test(sourceDateEpoch)) {
      throw new Error("SOURCE_DATE_EPOCH is not set");
    }
    normalizeModificationTimes(
      context.appOutDir,
      new Date(Number(sourceDateEpoch) * 1000),
    );
    return;
  }
  if (context.electronPlatformName !== "win32") {
    return;
  }
  // Explicit private unsigned CI candidate only. Keep all PE and ASAR checks.
  if (process.env.XV_UNSIGNED_WINDOWS === "1") {
    console.warn("[xv] unsigned candidate: daemon retains canonical Authenticode peer verification");
    return;
  }
  for (const relativePath of [
    ["daemon", "sing-box-daemon.exe"],
    ["native", "windows_share.node"],
  ]) {
    const executablePath = path.join(context.appOutDir, "resources", ...relativePath);
    if (process.env.XV_VERIFY_PACKED_CORE === "1" && relativePath[0] === "daemon") {
      const canonical = path.resolve(__dirname, "../bin/windows/x64/sing-box-daemon.exe");
      const sha256 = (file) => crypto.createHash("sha256").update(fs.readFileSync(file)).digest("hex");
      if (sha256(canonical) !== sha256(executablePath)) {
        throw new Error("packed daemon differs from canonical B79 before signing");
      }
      console.info("[xv] pre-sign canonical daemon SHA256: " + sha256(canonical));
    }
    const signed = await context.packager.signIf(executablePath);
    if (!signed) {
      throw new Error(`failed to sign ${relativePath.join("/")}`);
    }
  }
};
