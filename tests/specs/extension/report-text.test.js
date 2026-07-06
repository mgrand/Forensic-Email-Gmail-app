'use strict';

// Tests for the plain-text "Copy report" formatter. The report must be a
// text mirror of the rendered risk card with every disclosure expanded, so
// each detail shape the card renders (links in three shapes, hidden-text
// snippets, tracking-pixel HTML, addressee lists, module-error detail) is
// covered here — if the card and the formatter drift apart, a test breaks.

const { buildReportText } = require(
  '../../../apps/chrome-extension/content/sidebar/report-text.cjs'
);

// Fixed timestamp so the Generated: line is deterministic.
const NOW = new Date(2026, 6, 5, 14, 32); // 2026-07-05 14:32 local

describe('buildReportText', () => {
  test('renders header, meta, rating, summary, and footer', () => {
    const text = buildReportText({
      riskRating: 'HIGH',
      summary:    '2 threat indicators found.',
      emailMeta:  {
        from:    '"PayPal Support" <support@paypa1-secure.example>',
        subject: 'Your account has been limited',
        date:    'Sat, 5 Jul 2026 09:12:44 -0400',
      },
      indicators: [
        { module: 'Authentication', severity: 'high', category: 'SPF Failure', description: 'spf=fail' },
      ],
    }, NOW);

    expect(text).toContain('FORENSIC EMAIL — RISK REPORT');
    expect(text).toContain('Generated: 2026-07-05 14:32');
    expect(text).toContain('From:    "PayPal Support" <support@paypa1-secure.example>');
    expect(text).toContain('Subject: Your account has been limited');
    expect(text).toContain('Date:    Sat, 5 Jul 2026 09:12:44 -0400');
    expect(text).toContain('RISK RATING: HIGH');
    expect(text).toContain('2 threat indicators found.');
    expect(text).toContain('[HIGH] Authentication — SPF Failure');
    expect(text).toContain('    spf=fail');
    expect(text).toContain('Generated locally by the Forensic Email Chrome extension.');
    expect(text).toContain('may include false positives');
  });

  test('omits meta lines when emailMeta is absent (older cache entries)', () => {
    const text = buildReportText({ riskRating: 'LOW', indicators: [] }, NOW);
    expect(text).not.toContain('From:');
    expect(text).not.toContain('Subject:');
    expect(text).not.toContain('Date:');
  });

  test('sorts indicators by severity and numbers them', () => {
    const text = buildReportText({
      riskRating: 'CRITICAL',
      indicators: [
        { module: 'Content Analysis', severity: 'low',      category: 'Weak Urgency Signals' },
        { module: 'Authentication',   severity: 'critical', category: 'DMARC Failure' },
        { module: 'Link Analysis',    severity: 'medium',   category: 'Anchor Text Mismatch' },
      ],
    }, NOW);

    const critical = text.indexOf('DMARC Failure');
    const medium   = text.indexOf('Anchor Text Mismatch');
    const low      = text.indexOf('Weak Urgency Signals');
    expect(critical).toBeGreaterThan(-1);
    expect(critical).toBeLessThan(medium);
    expect(medium).toBeLessThan(low);
    expect(text).toContain(' 1. [CRITICAL]');
    expect(text).toContain(' 2. [MEDIUM]');
    expect(text).toContain(' 3. [LOW]');
  });

  test('reports a clean email when there are no indicators', () => {
    const text = buildReportText({ riskRating: 'LOW', indicators: [] }, NOW);
    expect(text).toContain('THREAT INDICATORS');
    expect(text).toContain('None — this email passed all active checks.');
  });

  test('expands Link Analysis details in all three link shapes', () => {
    const text = buildReportText({
      riskRating: 'MEDIUM',
      indicators: [
        { module: 'Link Analysis', severity: 'medium', category: 'Anchor Text Mismatch' },
      ],
      detailData: {
        linkIndicators: {
          'Anchor Text Mismatch': [
            'https://plain-string.example/x',
            { url: 'https://bare.example/y' },
            { url: 'https://verify.example/z', text: 'Update your information' },
            { display: 'paypal.com', actual: 'https://paypa1-secure.example/login' },
          ],
        },
      },
    }, NOW);

    expect(text).toContain('Links:');
    expect(text).toContain('- https://plain-string.example/x');
    expect(text).toContain('- URL: https://bare.example/y');
    expect(text).toContain('- Display text: Update your information');
    expect(text).toContain('  URL:          https://verify.example/z');
    expect(text).toContain('- Displayed as: paypal.com');
    expect(text).toContain('  Actual URL:   https://paypa1-secure.example/login');
  });

  test('expands hidden-text snippets with style, class, and aria detail', () => {
    const text = buildReportText({
      riskRating: 'LOW',
      indicators: [
        { module: 'HTML Manipulation', severity: 'low', category: 'Hidden Text' },
      ],
      detailData: {
        hiddenSnippetsSuspicious: [
          { tag: 'div', style: 'display:none', cls: 'preheader-x', aria: true, text: 'Dear customer' },
          { tag: 'span', style: '', text: '' },
        ],
      },
    }, NOW);

    expect(text).toContain('Hidden elements:');
    expect(text).toContain('- Element 1 · <div>');
    expect(text).toContain('  style:        display:none');
    expect(text).toContain('  class:        preheader-x');
    expect(text).toContain('  aria-hidden:  true — hidden from screen readers too');
    expect(text).toContain('  text content: Dear customer');
    expect(text).toContain('- Element 2 · <span>');
    expect(text).toContain('  style:        (none)');
    expect(text).toContain('  text content: (empty)');
  });

  test('Possible Hidden Text reads the ambiguous snippet list', () => {
    const text = buildReportText({
      riskRating: 'LOW',
      indicators: [
        { module: 'HTML Manipulation', severity: 'low', category: 'Possible Hidden Text' },
      ],
      detailData: {
        hiddenSnippetsAmbiguous: [
          { tag: 'td', style: 'font-size:0', text: 'spacer' },
        ],
      },
    }, NOW);

    expect(text).toContain('- Element 1 · <td>');
    expect(text).toContain('  text content: spacer');
  });

  test('expands tracking-pixel IMG elements', () => {
    const text = buildReportText({
      riskRating: 'LOW',
      indicators: [
        { module: 'HTML Manipulation', severity: 'low', category: 'Tracking Pixels' },
      ],
      detailData: {
        pixelImgs: [{ html: '<img src="https://track.example/p.gif" width="1">' }, {}],
      },
    }, NOW);

    expect(text).toContain('IMG elements:');
    expect(text).toContain('- Image 1: <img src="https://track.example/p.gif" width="1">');
    expect(text).toContain('- Image 2: (unavailable)');
  });

  test('expands addressee lists for Recipient Address Mismatch', () => {
    const text = buildReportText({
      riskRating: 'MEDIUM',
      indicators: [
        {
          module: 'Email Routing', severity: 'medium',
          category: 'Recipient Address Mismatch',
          toAddresses: ['a@example.com', 'b@example.com'],
          ccAddresses: ['c@example.com'],
        },
      ],
    }, NOW);

    expect(text).toContain('To:');
    expect(text).toContain('- a@example.com');
    expect(text).toContain('- b@example.com');
    expect(text).toContain('Cc:');
    expect(text).toContain('- c@example.com');
  });

  test('omits the addressee list for a single recipient, like the card', () => {
    const text = buildReportText({
      riskRating: 'MEDIUM',
      indicators: [
        {
          module: 'Email Routing', severity: 'medium',
          category: 'Recipient Address Mismatch',
          toAddresses: ['only@example.com'],
          ccAddresses: [],
        },
      ],
    }, NOW);

    expect(text).not.toContain('To:');
    expect(text).not.toContain('- only@example.com');
  });

  test('includes addressees for the trusted category variant', () => {
    const text = buildReportText({
      riskRating: 'LOW',
      indicators: [
        {
          module: 'Email Routing', severity: 'allowlisted',
          category: 'Recipient Address Mismatch (trusted)',
          toAddresses: ['a@example.com', 'b@example.com'],
        },
      ],
    }, NOW);

    expect(text).toContain('[ALLOWLISTED]');
    expect(text).toContain('- a@example.com');
  });

  test('includes multiline module-error detail', () => {
    const text = buildReportText({
      riskRating: 'LOW',
      indicators: [
        {
          module: 'Link Analysis', severity: 'info', category: 'Module Error',
          errorDetail: 'TypeError: boom\n  at checkLinks',
        },
      ],
    }, NOW);

    expect(text).toContain('Error detail:');
    expect(text).toContain('- TypeError: boom');
    expect(text).toContain('  at checkLinks');
  });
});
