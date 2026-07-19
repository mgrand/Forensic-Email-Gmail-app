'use strict';

// Tests for the compact-mode explanation module: the per-category
// "What this means" table, the trusted-suffix-aware lookup, and the
// description-splitting heuristic that separates the finding clause
// (shown in compact mode) from the remainder (shown in the popover).

const fs   = require('fs');
const path = require('path');

const {
  INDICATOR_EXPLANATIONS,
  getIndicatorExplanation,
  splitIndicatorFinding,
} = require(
  '../../../apps/chrome-extension/content/sidebar/indicator-explanations.cjs'
);

const CORE_DIR = path.join(__dirname, '..', '..', '..', 'src', 'core');

// Collects every indicator category the core modules can emit:
//   - category: '…' literals anywhere in src/core/,
//   - _trustAwareIndicator(severity, '…') second arguments,
//   - label: '…' entries in CheckUrgency.js and CheckCredentials.js, whose
//     NB category tables assign cat.label to the indicator category.
// (label: is not scanned in other files — Config.js uses label: for module
// display names, which are not indicator categories.)
function collectCoreCategories() {
  const categories = new Set();
  const labelFiles = ['CheckUrgency.js', 'CheckCredentials.js'];

  for (const file of fs.readdirSync(CORE_DIR)) {
    if (!file.endsWith('.js')) continue;
    const src = fs.readFileSync(path.join(CORE_DIR, file), 'utf8');

    for (const m of src.matchAll(/category:\s*'([^']+)'/g)) {
      categories.add(m[1]);
    }
    for (const m of src.matchAll(/_trustAwareIndicator\([^,)]+,\s*'([^']+)'/g)) {
      categories.add(m[1]);
    }
    if (labelFiles.includes(file)) {
      for (const m of src.matchAll(/label:\s*'([^']+)'/g)) {
        categories.add(m[1]);
      }
    }
  }
  return categories;
}

describe('INDICATOR_EXPLANATIONS coverage', () => {
  test('every category the core modules can emit has an explanation', () => {
    const missing = [...collectCoreCategories()]
      .filter(cat => !getIndicatorExplanation(cat));
    expect(missing).toEqual([]);
  });

  test('table has no empty or trivially short explanations', () => {
    for (const [cat, text] of Object.entries(INDICATOR_EXPLANATIONS)) {
      expect(typeof text).toBe('string');
      // A one-sentence layman explanation can't plausibly fit in less.
      expect(text.length).toBeGreaterThan(60);
      expect(cat).not.toMatch(/ \(trusted\)$/);
    }
  });
});

describe('getIndicatorExplanation', () => {
  test('returns the table entry for a plain category', () => {
    expect(getIndicatorExplanation('SPF Failure'))
      .toBe(INDICATOR_EXPLANATIONS['SPF Failure']);
  });

  test("strips the ' (trusted)' suffix before lookup", () => {
    expect(getIndicatorExplanation('Reply-To Mismatch (trusted)'))
      .toBe(INDICATOR_EXPLANATIONS['Reply-To Mismatch']);
  });

  test('returns null for unknown or missing categories', () => {
    expect(getIndicatorExplanation('No Such Category')).toBeNull();
    expect(getIndicatorExplanation('')).toBeNull();
    expect(getIndicatorExplanation(null)).toBeNull();
  });

  test('is not fooled by Object.prototype property names', () => {
    expect(getIndicatorExplanation('constructor')).toBeNull();
    expect(getIndicatorExplanation('hasOwnProperty')).toBeNull();
  });
});

describe('splitIndicatorFinding', () => {
  test('splits at an em-dash and keeps a leading dash on the remainder', () => {
    const desc = 'SPF check failed — the server that sent this email is ' +
      'not permitted to send on behalf of this domain. This strongly ' +
      'suggests the sender address is forged.';
    const { finding, remainder } = splitIndicatorFinding(desc);
    expect(finding).toBe('SPF check failed');
    expect(remainder).toBe('— the server that sent this email is not ' +
      'permitted to send on behalf of this domain. This strongly suggests ' +
      'the sender address is forged.');
  });

  test('splits at a sentence boundary, keeping the period on the finding', () => {
    const desc = 'No DKIM signature was found. The sender\'s domain does ' +
      'not digitally sign its outgoing mail.';
    const { finding, remainder } = splitIndicatorFinding(desc);
    expect(finding).toBe('No DKIM signature was found.');
    expect(remainder).toBe('The sender\'s domain does not digitally sign ' +
      'its outgoing mail.');
  });

  test('does not split at periods inside domain names or addresses', () => {
    const desc = 'This email was addressed to alice@example.com but was ' +
      'delivered to bob@other.org. Phishing campaigns often hide the ' +
      'real recipient list.';
    const { finding } = splitIndicatorFinding(desc);
    // The periods in example.com / other.org must not break the finding;
    // the split happens at the real sentence end after "other.org."
    expect(finding).toBe('This email was addressed to alice@example.com ' +
      'but was delivered to bob@other.org.');
  });

  test('splits at a newline before any later sentence boundary', () => {
    const desc = '2 links pass through a third-party tracking service.\n' +
      'bit.ly: 2 links';
    const { finding, remainder } = splitIndicatorFinding(desc);
    expect(finding).toBe('2 links pass through a third-party tracking service.');
    expect(remainder).toBe('bit.ly: 2 links');
  });

  test('uses the earliest break when several kinds are present', () => {
    const desc = 'Found 2 numbers where digits are replaced with visually ' +
      'similar letters — a technique used to include fake support numbers. ' +
      'Legitimate emails never do this.';
    const { finding } = splitIndicatorFinding(desc);
    expect(finding).toBe('Found 2 numbers where digits are replaced with ' +
      'visually similar letters');
  });

  test('does not split at the period after an initial in a name', () => {
    const desc = 'The email is signed by "Barrister J. Smith" but was sent ' +
      'from sender@example.com — the names do not match.';
    const { finding, remainder } = splitIndicatorFinding(desc);
    expect(finding).toBe('The email is signed by "Barrister J. Smith" but ' +
      'was sent from sender@example.com');
    expect(remainder).toBe('— the names do not match.');
  });

  test('returns the whole description with empty remainder when unsplittable', () => {
    const desc = 'This email requests your password.';
    expect(splitIndicatorFinding(desc))
      .toEqual({ finding: desc, remainder: '' });
  });

  test('handles empty and missing descriptions', () => {
    expect(splitIndicatorFinding('')).toEqual({ finding: '', remainder: '' });
    expect(splitIndicatorFinding(undefined)).toEqual({ finding: '', remainder: '' });
  });
});
