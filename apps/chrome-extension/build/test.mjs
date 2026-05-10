/**
 * Delegates to the project-level Jest test suite, filtered to extension
 * smoke tests (tests/specs/extension/).
 *
 * Usage: npm test  (from apps/chrome-extension/)
 */

import { execSync }      from 'child_process';
import { join, dirname } from 'path';
import { fileURLToPath } from 'url';

const testsDir = join(dirname(fileURLToPath(import.meta.url)), '..', '..', '..', 'tests');

execSync('npm test -- --testPathPattern "specs/extension"', {
  cwd:   testsDir,
  stdio: 'inherit',
});
