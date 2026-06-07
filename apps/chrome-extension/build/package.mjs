/**
 * Cross-platform packaging script — produces forensic-email.zip from dist/.
 * Uses PowerShell Compress-Archive on Windows, zip on macOS/Linux.
 *
 * Usage: node build/package.mjs  (called by "npm run package" after build)
 */

import { execSync }                                  from 'child_process';
import { platform }                                  from 'os';
import { readFileSync, writeFileSync }               from 'fs';
import { join, dirname, resolve }                    from 'path';
import { fileURLToPath }                             from 'url';

const __dirname = dirname(fileURLToPath(import.meta.url));
const extRoot   = join(__dirname, '..');
const dist      = resolve(extRoot, 'dist');
const outFile   = resolve(extRoot, 'forensic-email.zip');
const distManifest = join(dist, 'manifest.json');

// Strip the `key` field — the Chrome Web Store rejects uploads containing it
// (the Store assigns its own public key). build.mjs leaves `key` in
// dist/manifest.json so the dev unpacked install keeps a stable extension ID;
// we strip it only for the zip, then restore the full manifest after.
const originalManifest = readFileSync(distManifest, 'utf8');
const stripped = JSON.parse(originalManifest);
delete stripped.key;
writeFileSync(distManifest, JSON.stringify(stripped, null, 2));

try {
  if (platform() === 'win32') {
    execSync(
      `powershell -Command "Compress-Archive -Path '${dist}\\*' -DestinationPath '${outFile}' -Force"`,
      { stdio: 'inherit' }
    );
  } else {
    execSync(`zip -r "${outFile}" .`, { cwd: dist, stdio: 'inherit' });
  }
  console.log('[Forensic Email package] → forensic-email.zip');
} catch (err) {
  console.error('[Forensic Email package] Failed:', err.message);
  process.exit(1);
} finally {
  writeFileSync(distManifest, originalManifest);
}
