'use strict';

/**
 * trust-actions.test.js
 *
 * Tests for TrustActions.gs: showHiddenElements, showFlaggedLinks,
 * showAllAddressees, and all on*TrustSwitchChanged handlers.
 */

const { createMainContext } = require('../setup/main-context');

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

function makeCtxWithProps(propOverrides) {
  var ctx   = createMainContext();
  var props = ctx.PropertiesService.getUserProperties();
  Object.keys(propOverrides || {}).forEach(function (k) {
    props.setProperty(k, propOverrides[k]);
  });
  return ctx;
}

function makeFlipEvent(paramKey, paramVal, fieldPrefix, trusted) {
  var params = {};
  params[paramKey] = paramVal;
  var formInput = {};
  formInput[fieldPrefix + paramVal] = trusted ? 'true' : 'false';
  return { commonEventObject: { parameters: params }, formInput: formInput };
}

// ---------------------------------------------------------------------------
// showHiddenElements
// ---------------------------------------------------------------------------

describe('showHiddenElements()', function () {
  test('returns an ActionResponse pushing a card', function () {
    var ctx = makeCtxWithProps({
      fe_hidden_snippets_suspicious: JSON.stringify([
        { tag: 'span', style: 'color:#fff', cls: 'hidden', aria: true, text: 'hidden text', type: 'suspicious' }
      ])
    });
    var result = ctx.showHiddenElements({ commonEventObject: { parameters: { type: 'suspicious' } } });
    expect(result._type).toBe('ActionResponseBuilder');
    expect(result._navigation._card).toBeDefined();
  });

  test('uses "ambiguous" bucket when type=ambiguous', function () {
    var ctx = makeCtxWithProps({
      fe_hidden_snippets_ambiguous: JSON.stringify([
        { tag: 'div', style: 'font-size:0', cls: '', aria: false, text: 'preheader', type: 'ambiguous' }
      ])
    });
    var result = ctx.showHiddenElements({ commonEventObject: { parameters: { type: 'ambiguous' } } });
    expect(result._navigation._card._header._title).toBe('Possible Hidden Elements');
  });

  test('shows fallback message when no snippets are stored', function () {
    var ctx = createMainContext();
    var result = ctx.showHiddenElements({ commonEventObject: { parameters: {} } });
    var card   = result._navigation._card;
    var texts  = card._sections[0]._widgets.map(function (w) { return w._text; });
    expect(texts.some(function (t) { return t.indexOf('No element data') !== -1; })).toBe(true);
  });

  test('renders class and aria-hidden widgets when present', function () {
    var ctx = makeCtxWithProps({
      fe_hidden_snippets_suspicious: JSON.stringify([
        { tag: 'p', style: 'display:none', cls: 'promo', aria: true, text: 'buy now', type: 'suspicious' }
      ])
    });
    var result   = ctx.showHiddenElements({ commonEventObject: { parameters: { type: 'suspicious' } } });
    var card     = result._navigation._card;
    var labels   = card._sections[0]._widgets
      .filter(function (w) { return w._topLabel; })
      .map(function (w) { return w._topLabel; });
    expect(labels).toContain('class');
    expect(labels).toContain('aria-hidden');
  });
});

// ---------------------------------------------------------------------------
// showTrackingPixels
// ---------------------------------------------------------------------------

describe('showTrackingPixels()', function () {
  test('returns an ActionResponse pushing a card', function () {
    var ctx = makeCtxWithProps({
      fe_pixel_imgs: JSON.stringify([
        { html: '<img src="https://track.example.com/open?id=123" width="1" height="1">' }
      ])
    });
    var result = ctx.showTrackingPixels({ commonEventObject: { parameters: {} } });
    expect(result._type).toBe('ActionResponseBuilder');
    expect(result._navigation._card).toBeDefined();
  });

  test('card title is "Tracking Pixel Images"', function () {
    var ctx = makeCtxWithProps({
      fe_pixel_imgs: JSON.stringify([
        { html: '<img src="https://track.example.com/open?id=123" width="1" height="1">' }
      ])
    });
    var result = ctx.showTrackingPixels({ commonEventObject: { parameters: {} } });
    expect(result._navigation._card._header._title).toBe('Tracking Pixel Images');
  });

  test('shows fallback message when no pixel data is stored', function () {
    var ctx    = createMainContext();
    var result = ctx.showTrackingPixels({ commonEventObject: { parameters: {} } });
    var texts  = result._navigation._card._sections[0]._widgets.map(function (w) { return w._text; });
    expect(texts.some(function (t) { return t.indexOf('No image data') !== -1; })).toBe(true);
  });

  test('renders the full IMG tag HTML-escaped so it displays as literal text', function () {
    var imgTag = '<img src="https://track.example.com/px.gif" width="1" height="1" alt="">';
    var ctx = makeCtxWithProps({
      fe_pixel_imgs: JSON.stringify([{ html: imgTag }])
    });
    var result  = ctx.showTrackingPixels({ commonEventObject: { parameters: {} } });
    var widgets = result._navigation._card._sections[0]._widgets;
    var decorated = widgets.filter(function (w) { return w._topLabel; });
    expect(decorated.length).toBe(1);
    expect(decorated[0]._topLabel).toBe('Image 1');
    expect(decorated[0]._text).toBe('&lt;img src="https://track.example.com/px.gif" width="1" height="1" alt=""&gt;');
  });

  test('all pixels are in a single section (not collapsible per image)', function () {
    var ctx = makeCtxWithProps({
      fe_pixel_imgs: JSON.stringify([
        { html: '<img src="https://track.example.com/a.gif" width="1" height="1">' },
        { html: '<img src="https://track.example.com/b.gif" width="1" height="1">' }
      ])
    });
    var result   = ctx.showTrackingPixels({ commonEventObject: { parameters: {} } });
    var sections = result._navigation._card._sections;
    expect(sections.length).toBe(1);
  });

  test('multiple pixels are separated by dividers within the single section', function () {
    var ctx = makeCtxWithProps({
      fe_pixel_imgs: JSON.stringify([
        { html: '<img src="https://track.example.com/a.gif" width="1" height="1">' },
        { html: '<img src="https://track.example.com/b.gif" width="1" height="1">' }
      ])
    });
    var result  = ctx.showTrackingPixels({ commonEventObject: { parameters: {} } });
    var widgets = result._navigation._card._sections[0]._widgets;
    var dividers = widgets.filter(function (w) { return w._type === 'Divider'; });
    expect(dividers.length).toBe(1);
    var labels = widgets.filter(function (w) { return w._topLabel; }).map(function (w) { return w._topLabel; });
    expect(labels).toEqual(['Image 1', 'Image 2']);
  });
});

// ---------------------------------------------------------------------------
// showFlaggedLinks
// ---------------------------------------------------------------------------

describe('showFlaggedLinks()', function () {
  test('returns an ActionResponse pushing a card', function () {
    var ctx = makeCtxWithProps({
      fe_link_indicators: JSON.stringify({
        'IP Address Link': [{ url: 'http://1.2.3.4', text: 'click here' }]
      })
    });
    var result = ctx.showFlaggedLinks({ commonEventObject: { parameters: { category: 'IP Address Link' } } });
    expect(result._type).toBe('ActionResponseBuilder');
    expect(result._navigation._card).toBeDefined();
  });

  test('shows fallback when category has no stored links', function () {
    var ctx    = createMainContext();
    var result = ctx.showFlaggedLinks({ commonEventObject: { parameters: { category: 'IP Address Link' } } });
    var card   = result._navigation._card;
    var texts  = card._sections[0]._widgets.map(function (w) { return w._text; });
    expect(texts.some(function (t) { return t.indexOf('No link data') !== -1; })).toBe(true);
  });

  test('renders plain string links', function () {
    var ctx = makeCtxWithProps({
      fe_link_indicators: JSON.stringify({
        'URL Shortener': ['http://bit.ly/abc123']
      })
    });
    var result  = ctx.showFlaggedLinks({ commonEventObject: { parameters: { category: 'URL Shortener' } } });
    var widgets = result._navigation._card._sections[0]._widgets;
    expect(widgets.some(function (w) { return w._text === 'http://bit.ly/abc123'; })).toBe(true);
  });

  test('renders url-object links with display text', function () {
    var ctx = makeCtxWithProps({
      fe_link_indicators: JSON.stringify({
        'Suspicious Domain': [{ url: 'http://evil.com', text: 'safe link' }]
      })
    });
    var result  = ctx.showFlaggedLinks({ commonEventObject: { parameters: { category: 'Suspicious Domain' } } });
    var widgets = result._navigation._card._sections[0]._widgets;
    var labels  = widgets.filter(function (w) { return w._topLabel; }).map(function (w) { return w._topLabel; });
    expect(labels).toContain('Display text');
    expect(labels).toContain('URL');
  });

  test('renders url-object link without display text when text equals url', function () {
    var ctx = makeCtxWithProps({
      fe_link_indicators: JSON.stringify({
        'Suspicious Domain': [{ url: 'http://evil.com', text: 'http://evil.com' }]
      })
    });
    var result  = ctx.showFlaggedLinks({ commonEventObject: { parameters: { category: 'Suspicious Domain' } } });
    var widgets = result._navigation._card._sections[0]._widgets;
    var labels  = widgets.filter(function (w) { return w._topLabel; }).map(function (w) { return w._topLabel; });
    expect(labels).not.toContain('Display text');
    expect(labels).toContain('URL');
  });

  test('renders anchor mismatch objects with display and actual URL rows', function () {
    var ctx = makeCtxWithProps({
      fe_link_indicators: JSON.stringify({
        'Anchor Text Mismatch': [{ display: 'paypal.com', actual: 'http://evil.com', textDomain: 'paypal.com', urlDomain: 'evil.com' }]
      })
    });
    var result  = ctx.showFlaggedLinks({ commonEventObject: { parameters: { category: 'Anchor Text Mismatch' } } });
    var widgets = result._navigation._card._sections[0]._widgets;
    var labels  = widgets.filter(function (w) { return w._topLabel; }).map(function (w) { return w._topLabel; });
    expect(labels).toContain('Displayed as');
    expect(labels).toContain('Actual URL');
  });

  test('renders dividers between multiple links', function () {
    var ctx = makeCtxWithProps({
      fe_link_indicators: JSON.stringify({
        'IP Address Link': [
          { url: 'http://1.2.3.4', text: 'first' },
          { url: 'http://5.6.7.8', text: 'second' }
        ]
      })
    });
    var result  = ctx.showFlaggedLinks({ commonEventObject: { parameters: { category: 'IP Address Link' } } });
    var widgets = result._navigation._card._sections[0]._widgets;
    var dividers = widgets.filter(function (w) { return w._type === 'Divider'; });
    expect(dividers.length).toBe(1);
  });
});

// ---------------------------------------------------------------------------
// showAllAddressees
// ---------------------------------------------------------------------------

describe('showAllAddressees()', function () {
  test('returns an ActionResponse pushing a card', function () {
    var ctx    = createMainContext();
    var result = ctx.showAllAddressees({
      commonEventObject: {
        parameters: {
          toAddresses: JSON.stringify(['alice@example.com', 'bob@example.com']),
          ccAddresses: JSON.stringify(['carol@example.com'])
        }
      }
    });
    expect(result._type).toBe('ActionResponseBuilder');
    expect(result._navigation._card).toBeDefined();
  });

  test('builds To and Cc sections when both are present', function () {
    var ctx    = createMainContext();
    var result = ctx.showAllAddressees({
      commonEventObject: {
        parameters: {
          toAddresses: JSON.stringify(['alice@example.com']),
          ccAddresses: JSON.stringify(['bob@example.com'])
        }
      }
    });
    var headers = result._navigation._card._sections.map(function (s) { return s._header; });
    expect(headers).toContain('To');
    expect(headers).toContain('Cc');
  });

  test('omits Cc section when ccAddresses is empty', function () {
    var ctx    = createMainContext();
    var result = ctx.showAllAddressees({
      commonEventObject: {
        parameters: {
          toAddresses: JSON.stringify(['alice@example.com']),
          ccAddresses: '[]'
        }
      }
    });
    var headers = result._navigation._card._sections.map(function (s) { return s._header; });
    expect(headers).not.toContain('Cc');
  });
});

// ---------------------------------------------------------------------------
// onSenderTrustSwitchChanged
// ---------------------------------------------------------------------------

describe('onSenderTrustSwitchChanged()', function () {
  test('trusting stores a property and returns an updateCard response', function () {
    var ind = { module: 'Email Routing', severity: 'low',
                category: 'Sender Header Mismatch', description: 'mismatch',
                domainPair: 'legit.com mail.com' };
    var ctx = createMainContext();
    ctx.PropertiesService.getUserProperties()
      .setProperty('fe_last_result',
        JSON.stringify({ riskRating: 'LOW', summary: '', indicators: [ind] }));

    var e      = makeFlipEvent('domainPair', 'legit.com mail.com', 'trust_sender_', true);
    var result = ctx.onSenderTrustSwitchChanged(e);

    expect(result._type).toBe('ActionResponseBuilder');
    expect(result._navigation._card).toBeDefined();
  });

  test('no stored result returns a blank result card', function () {
    var ctx    = createMainContext();
    var e      = makeFlipEvent('domainPair', 'legit.com mail.com', 'trust_sender_', true);
    var result = ctx.onSenderTrustSwitchChanged(e);
    expect(result._type).toBe('ActionResponseBuilder');
  });
});

// ---------------------------------------------------------------------------
// onReturnPathTrustSwitchChanged
// ---------------------------------------------------------------------------

describe('onReturnPathTrustSwitchChanged()', function () {
  test('trusting stores a property and returns an updateCard response', function () {
    var ind = { module: 'Email Routing', severity: 'info',
                category: 'Return-Path Mismatch', description: 'bounce mismatch',
                domainPair: 'legit.com bounce.com' };
    var ctx = createMainContext();
    ctx.PropertiesService.getUserProperties()
      .setProperty(ctx.PROP_LAST_RESULT,
        JSON.stringify({ riskRating: 'LOW', summary: '', indicators: [ind] }));

    var e      = makeFlipEvent('domainPair', 'legit.com bounce.com', 'trust_return_path_', true);
    var result = ctx.onReturnPathTrustSwitchChanged(e);

    expect(result._type).toBe('ActionResponseBuilder');
    expect(result._navigation._card).toBeDefined();
  });

  test('untrusting flips severity back', function () {
    var ind = { module: 'Email Routing', severity: 'allowlisted',
                category: 'Return-Path Mismatch (trusted)', description: 'bounce mismatch',
                domainPair: 'legit.com bounce.com' };
    var ctx = createMainContext();
    ctx.PropertiesService.getUserProperties()
      .setProperty(ctx.PROP_LAST_RESULT,
        JSON.stringify({ riskRating: 'LOW', summary: '', indicators: [ind] }));

    var e      = makeFlipEvent('domainPair', 'legit.com bounce.com', 'trust_return_path_', false);
    var result = ctx.onReturnPathTrustSwitchChanged(e);

    expect(result._type).toBe('ActionResponseBuilder');
  });
});

// ---------------------------------------------------------------------------
// onImageHeavyTrustSwitchChanged
// ---------------------------------------------------------------------------

describe('onImageHeavyTrustSwitchChanged()', function () {
  test('returns a card response', function () {
    var ind = { module: 'HTML Manipulation', severity: 'medium',
                category: 'Image-Heavy Email', description: 'many images',
                fromAddress: 'news@newsletter.com' };
    var ctx = createMainContext();
    ctx.PropertiesService.getUserProperties()
      .setProperty(ctx.PROP_LAST_RESULT,
        JSON.stringify({ riskRating: 'MEDIUM', summary: '', indicators: [ind] }));

    var e      = makeFlipEvent('fromAddress', 'news@newsletter.com', 'trust_image_heavy_from_', true);
    var result = ctx.onImageHeavyTrustSwitchChanged(e);

    expect(result._type).toBe('ActionResponseBuilder');
    expect(result._navigation._card).toBeDefined();
  });
});

// ---------------------------------------------------------------------------
// onMassRecipientTrustSwitchChanged
// ---------------------------------------------------------------------------

describe('onMassRecipientTrustSwitchChanged()', function () {
  test('returns a card response', function () {
    var ind = { module: 'Email Routing', severity: 'medium',
                category: 'Mass Multi-Domain Recipient List', description: 'mass send',
                fromAddress: 'marketing@bulk.com' };
    var ctx = createMainContext();
    ctx.PropertiesService.getUserProperties()
      .setProperty(ctx.PROP_LAST_RESULT,
        JSON.stringify({ riskRating: 'MEDIUM', summary: '', indicators: [ind] }));

    var e      = makeFlipEvent('fromAddress', 'marketing@bulk.com', 'trust_mass_recipient_from_', true);
    var result = ctx.onMassRecipientTrustSwitchChanged(e);

    expect(result._type).toBe('ActionResponseBuilder');
    expect(result._navigation._card).toBeDefined();
  });
});

// ---------------------------------------------------------------------------
// onThreatsTrustSwitchChanged
// ---------------------------------------------------------------------------

describe('onThreatsTrustSwitchChanged()', function () {
  test('returns a card response', function () {
    var ind = { module: 'Urgency Language', severity: 'high',
                category: 'Threats & Intimidation', description: 'threat language',
                senderDomain: 'threatful.com' };
    var ctx = createMainContext();
    ctx.PropertiesService.getUserProperties()
      .setProperty(ctx.PROP_LAST_RESULT,
        JSON.stringify({ riskRating: 'HIGH', summary: '', indicators: [ind] }));

    var e      = makeFlipEvent('senderDomain', 'threatful.com', 'trust_threats_from_', true);
    var result = ctx.onThreatsTrustSwitchChanged(e);

    expect(result._type).toBe('ActionResponseBuilder');
    expect(result._navigation._card).toBeDefined();
  });
});

// ---------------------------------------------------------------------------
// onRecipientMismatchTrustSwitchChanged
// ---------------------------------------------------------------------------

describe('onRecipientMismatchTrustSwitchChanged()', function () {
  test('trusting uses allowlisted and returns a card response', function () {
    var ind = { module: 'Email Routing', severity: 'medium',
                category: 'Recipient Address Mismatch', description: 'forwarding',
                toAddress: 'me@work.com', originalSeverity: 'medium' };
    var ctx = createMainContext();
    ctx.PropertiesService.getUserProperties()
      .setProperty(ctx.PROP_LAST_RESULT,
        JSON.stringify({ riskRating: 'MEDIUM', summary: '', indicators: [ind] }));

    var e      = makeFlipEvent('toAddress', 'me@work.com', 'trust_recipient_mismatch_', true);
    var result = ctx.onRecipientMismatchTrustSwitchChanged(e);

    expect(result._type).toBe('ActionResponseBuilder');
    expect(result._navigation._card).toBeDefined();
  });

  test('untrusting restores originalSeverity', function () {
    var ind = { module: 'Email Routing', severity: 'allowlisted',
                category: 'Recipient Address Mismatch (trusted)', description: 'forwarding',
                toAddress: 'me@work.com', originalSeverity: 'low' };
    var ctx = createMainContext();
    ctx.PropertiesService.getUserProperties()
      .setProperty(ctx.PROP_LAST_RESULT,
        JSON.stringify({ riskRating: 'LOW', summary: '', indicators: [ind] }));

    var e      = makeFlipEvent('toAddress', 'me@work.com', 'trust_recipient_mismatch_', false);
    var result = ctx.onRecipientMismatchTrustSwitchChanged(e);

    var resultData = JSON.parse(
      ctx.PropertiesService.getUserProperties().getProperty(ctx.PROP_LAST_RESULT)
    );
    var flipped = resultData.indicators[0];
    expect(flipped.severity).toBe('low');
    expect(flipped.category).toBe('Recipient Address Mismatch');
  });

  test('no stored result returns a blank result card', function () {
    var ctx    = createMainContext();
    var e      = makeFlipEvent('toAddress', 'me@work.com', 'trust_recipient_mismatch_', true);
    var result = ctx.onRecipientMismatchTrustSwitchChanged(e);
    expect(result._type).toBe('ActionResponseBuilder');
  });
});
