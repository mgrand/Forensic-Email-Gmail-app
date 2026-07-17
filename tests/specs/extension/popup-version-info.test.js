'use strict';

// Verifies that the Chrome extension popup displays the Version and Build
// number, and that the values match the single source of truth in
// src/core/Config.js.
//
// The test runs apps/chrome-extension/build/build.mjs as a subprocess so the
// full pipeline is exercised end-to-end: Config.js is parsed, esbuild's
// define substitutes the constants into popup.js, and the resulting bundle
// in dist/popup/popup.js is asserted to contain the expected literal.

const { execFileSync } = require('child_process');
const { readFileSync } = require('fs');
const path             = require('path');

const projRoot   = path.resolve(__dirname, '..', '..', '..');
const extRoot    = path.join(projRoot, 'apps', 'chrome-extension');
const configPath = path.join(projRoot, 'src', 'core', 'Config.js');
const buildMjs   = path.join(extRoot, 'build', 'build.mjs');
const distPopup  = path.join(extRoot, 'dist', 'popup', 'popup.js');
const distHtml   = path.join(extRoot, 'dist', 'popup', 'popup.html');

function readExpectedFromConfig() {
  const src = readFileSync(configPath, 'utf8');
  const versionMatch = src.match(/var\s+VERSION\s*=\s*'([^']*)'/);
  const buildMatch   = src.match(/var\s+BUILD_NUMBER\s*=\s*(\d+)/);
  if (!versionMatch || !buildMatch) {
    throw new Error('Could not find VERSION / BUILD_NUMBER in Config.js');
  }
  return { version: versionMatch[1], buildNumber: buildMatch[1] };
}

describe('Chrome extension popup version/build footer', () => {
  let expected;
  let popupJs;
  let popupHtml;

  beforeAll(() => {
    expected = readExpectedFromConfig();
    // Run the real build so the dist output reflects the current source.
    execFileSync('node', [buildMjs], { cwd: extRoot, stdio: 'pipe' });
    popupJs   = readFileSync(distPopup, 'utf8');
    popupHtml = readFileSync(distHtml,  'utf8');
  }, 60000);

  test('popup.html contains the version-info footer element', () => {
    expect(popupHtml).toMatch(/id=["']version-info["']/);
  });

  test('built popup.js contains the exact "Version <X>, Build <Y>" string from Config.js', () => {
    const expectedLiteral = 'Version ' + expected.version + ', Build ' + expected.buildNumber;
    expect(popupJs).toContain(expectedLiteral);
  });

  test('built popup.js no longer contains the unsubstituted __VERSION__ / __BUILD_NUMBER__ placeholders', () => {
    // If esbuild's define substitution failed, the raw placeholder names
    // would survive into the bundle.
    expect(popupJs).not.toMatch(/__VERSION__/);
    expect(popupJs).not.toMatch(/__BUILD_NUMBER__/);
  });
});
