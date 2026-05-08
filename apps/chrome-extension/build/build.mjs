/**
 * esbuild script for the Forensic Email Chrome Extension.
 *
 * Usage:
 *   node build/build.mjs           # one-shot build to dist/
 *   node build/build.mjs --watch   # rebuild on file changes
 *
 * Phase 3 will add: concatenate src/core/*.gs → dist/core-bundle.js
 *                   and bundle postal-mime into the service worker.
 */

import * as esbuild from 'esbuild';
import { copyFileSync, mkdirSync, readdirSync, statSync } from 'fs';
import { join, dirname } from 'path';
import { fileURLToPath } from 'url';

const __dirname = dirname(fileURLToPath(import.meta.url));
const extRoot  = join(__dirname, '..');           // apps/chrome-extension/
const projRoot = join(__dirname, '../../..');     // project root
const dist     = join(extRoot, 'dist');

const isWatch = process.argv.includes('--watch');

// ─── Directory structure ────────────────────────────────────────────────────

for (const dir of [
  dist,
  join(dist, 'background'),
  join(dist, 'content', 'sidebar'),
  join(dist, 'content', 'inline'),
  join(dist, 'popup'),
  join(dist, 'icons'),
]) {
  mkdirSync(dir, { recursive: true });
}

// ─── Static asset copy ──────────────────────────────────────────────────────

function copyStatic() {
  copyFileSync(join(extRoot, 'manifest.json'), join(dist, 'manifest.json'));

  for (const size of ['16', '48', '128']) {
    copyFileSync(
      join(projRoot, 'icons', `icon${size}.png`),
      join(dist, 'icons', `icon${size}.png`)
    );
  }

  copyFileSync(join(extRoot, 'popup', 'popup.html'), join(dist, 'popup', 'popup.html'));
  copyFileSync(join(extRoot, 'popup', 'popup.css'),  join(dist, 'popup', 'popup.css'));

  copyFileSync(
    join(extRoot, 'content', 'sidebar', 'sidebar.html'),
    join(dist, 'content', 'sidebar', 'sidebar.html')
  );
  copyFileSync(
    join(extRoot, 'content', 'sidebar', 'sidebar.css'),
    join(dist, 'content', 'sidebar', 'sidebar.css')
  );
  copyFileSync(
    join(extRoot, 'content', 'inline', 'inline-icons.css'),
    join(dist, 'content', 'inline', 'inline-icons.css')
  );
}

// ─── esbuild entry points ───────────────────────────────────────────────────

const buildOptions = {
  entryPoints: [
    { in: join(extRoot, 'background', 'service-worker.js'), out: 'background/service-worker' },
    { in: join(extRoot, 'content',    'main.js'),           out: 'content/main' },
    { in: join(extRoot, 'popup',      'popup.js'),          out: 'popup/popup' },
  ],
  bundle: true,
  outdir: dist,
  platform: 'browser',
  format: 'iife',
  target: 'chrome120',
  logLevel: 'info',
};

// ─── Build or watch ─────────────────────────────────────────────────────────

if (isWatch) {
  copyStatic();
  const ctx = await esbuild.context({
    ...buildOptions,
    plugins: [{
      name: 'copy-static-on-rebuild',
      setup(build) {
        build.onEnd(() => { copyStatic(); });
      },
    }],
  });
  await ctx.watch();
  console.log('[Forensic Email build] Watching for changes…');
} else {
  copyStatic();
  await esbuild.build(buildOptions);
  console.log('[Forensic Email build] Build complete → dist/');
}
