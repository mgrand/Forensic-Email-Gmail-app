// CheckHtml.gs — Module 8: HTML Manipulation

// Matches layout-spacer filenames that are NOT tracking pixels (F3 filter).
// Module-scope so the Chrome extension's pixel-remover.js can use it via the
// core bundle without duplicating the pattern.
var SPACER_FILENAME_RE =
  /^(?:spacer|blank|clear|transparent|empty|placeholder|dot)\.[a-z]{2,4}$/;

// Returns true when imgAttrs (a plain {width, height, style, alt, src} object)
// represents a 1×1 tracking pixel that passes all three false-positive filters.
// Shared by checkHtmlManipulation (HTML tokenizer path) and the Chrome
// extension's pixel-remover.js (live DOM path) so both surfaces stay in lockstep.
function _isTrackingPixelAttrs(imgAttrs) {
  // Primary gate: both HTML dimension attributes must equal 1 (leading zeros ok).
  var w = (imgAttrs['width']  || '').trim();
  var h = (imgAttrs['height'] || '').trim();
  if (!(/^0*1$/.test(w) && /^0*1$/.test(h))) return false;

  // [F1] CSS dimension override — inline style can expand a 1×1 attribute.
  var styleVal  = (imgAttrs['style'] || '');
  var cssWMatch = styleVal.match(/\bwidth\s*:\s*(\d+(?:\.\d+)?)\s*(%|px|em|rem|pt|vw|vh|ch|ex)?/i);
  var cssHMatch = styleVal.match(/\bheight\s*:\s*(\d+(?:\.\d+)?)\s*(%|px|em|rem|pt|vw|vh|ch|ex)?/i);
  if (cssWMatch && (cssWMatch[2] === '%' || parseFloat(cssWMatch[1]) > 1)) return false;
  if (cssHMatch && (cssHMatch[2] === '%' || parseFloat(cssHMatch[1]) > 1)) return false;

  // [F2] Meaningful alt text — real words indicate a described, visible image.
  // Entity-decode before splitting so &nbsp; / &#8203; do not register as words.
  var altText = (imgAttrs['alt'] || '')
    .replace(/&(?:[a-zA-Z]{1,10}|#x?[\da-fA-F]{1,6});/g, ' ')
    .trim();
  if (altText && altText.split(/\s+/).some(function(word) { return word.length > 1; })) return false;

  // [F3] Innocuous spacer filename — legitimate layout images, not beacons.
  var src = (imgAttrs['src'] || '').toLowerCase().trim();
  if (src && src.indexOf('data:') !== 0) {
    var srcFilename = src.replace(/[?#].*$/, '').replace(/^.*[/\\]/, '');
    if (SPACER_FILENAME_RE.test(srcFilename)) return false;
  }

  return true;
}

function checkHtmlManipulation(htmlBody, fromHeader, body, trustState) {
  trustState = trustState || {};
  var indicators = [];
  if (!htmlBody) return { indicators: indicators, detailData: { hiddenSnippetsSuspicious: [], hiddenSnippetsAmbiguous: [], pixelImgs: [] } };

  // 0. Unicode text obfuscation — detects body text written predominantly in
  //    Unicode confusable characters (small capitals, Cyrillic lookalikes, etc.)
  //    to evade regex-based content filters.  Legitimate emails never use these
  //    characters for body text.
  // For HTML-only emails (no text/plain part) body is empty; fall back to
  // text extracted from the HTML body so the check still runs.
  var bodyToScan = body;
  if (!bodyToScan && htmlBody) {
    bodyToScan = htmlBody
      .replace(/<style[\s\S]*?<\/style>/gi, ' ')
      .replace(/<script[\s\S]*?<\/script>/gi, ' ')
      .replace(/<[^>]+>/g, ' ')
      .replace(/\s+/g, ' ').trim();
  }
  if (bodyToScan) {
    var confusableCount = 0;
    var alphaCount = 0;
    for (var ci = 0; ci < bodyToScan.length; ci++) {
      var ch = bodyToScan[ci];
      if (UNICODE_CONFUSABLES[ch]) {
        confusableCount++;
        alphaCount++;
      } else if (ch >= 'A' && ch <= 'Z' || ch >= 'a' && ch <= 'z') {
        alphaCount++;
      }
    }
    if (confusableCount >= CONFIG.UNICODE_OBFUSCATION_MIN_CHARS &&
        alphaCount > 0 &&
        (confusableCount / alphaCount) > CONFIG.UNICODE_OBFUSCATION_RATIO) {
      indicators.push({
        module: 'HTML Manipulation', severity: 'high',
        category: 'Unicode Text Obfuscation',
        description: 'This email\'s body text contains ' + confusableCount +
          ' Unicode look-alike characters (e.g. small capitals, Cyrillic letters)' +
          ' that visually resemble normal text but evade content-based security' +
          ' filters. Legitimate emails do not use this technique.'
      });
    }
  }

  // 1. Hidden text — accessibility-aware detection
  //
  // Three signals separate malicious hidden text from legitimate screen-reader
  // accessibility patterns:
  //
  //  Signal 1 (skip — accessibility): style contains the sr-only combination:
  //    position:absolute  +  (clip:rect | clip-path:inset | width:1px)
  //    No phishing email needs this specific combination.
  //
  //  Signal 2 (skip — accessibility): element has a well-known a11y class name
  //    (.sr-only, .visually-hidden, .screen-reader-text, etc.) AND does NOT
  //    carry aria-hidden="true" (which would hide it from screen readers too,
  //    making it accessibility-defeating rather than accessibility-providing).
  //
  //  Signal 3 (severity): word count of the element's text content.
  //    aria-hidden="true" on a visually-hidden element → LOW (hidden from all)
  //    word count > CONFIG.HIDDEN_TEXT_WORD_THRESHOLD → LOW (too long to be a button label or skip link)
  //    word count 1–CONFIG.HIDDEN_TEXT_WORD_THRESHOLD, no a11y class → LOW  (short, ambiguous; note but don't alarm)
  //    word count 0 (empty / nested-only) → skip (nothing to inject)

  var HIDDEN_STYLE_RE  = /(?:(?<!-)color\s*:\s*(?:#fff(?:fff)?(?![0-9a-fA-F])|white|rgba\s*\([^)]*,\s*0\s*\))|font-size\s*:\s*0\s*(?:px|pt|em|rem)?|display\s*:\s*none|visibility\s*:\s*hidden)/i;
  var SR_ONLY_STYLE_RE = /position\s*:\s*absolute/i;
  var SR_ONLY_CLIP_RE  = /(?:clip\s*:|clip-path\s*:\s*inset|width\s*:\s*0*1px)/i;
  var A11Y_CLASS_RE    = /\b(?:sr-?only|visually-?hidden|screen-?reader(?:-only|-text)?|a11y-?hidden|offscreen|skip-?link|clipp?ed?)\b/i;

  // [A] Preheader pattern: display:none combined with max-height:0 or overflow:hidden
  // is the canonical way email senders inject inbox-preview text that is not shown
  // in the rendered body. Every commercial and transactional email uses this.
  // No spam injection needs this specific combination of properties.
  var PREHEADER_RE = /(?:max-height\s*:\s*0(?:px)?|overflow\s*:\s*hidden|mso-hide\s*:\s*all)/i;

  // Class name that explicitly identifies a preheader element.  Many email
  // builders use <div class="preheader" style="display:none"> without the
  // max-height / overflow / mso-hide combo that PREHEADER_RE expects.
  // The trailing \b is omitted so that compound names like "preheaderHidden"
  // are also matched.
  var PREHEADER_CLASS_RE = /\bpreheader/i;

  // HTML void elements — they can never contain text, so skip them even if
  // they carry a hidden style (e.g. <br style="display:none">).
  var VOID_ELEMENTS = {
    area:1, base:1, br:1, col:1, embed:1, hr:1, img:1, input:1,
    link:1, meta:1, param:1, source:1, track:1, wbr:1
  };

  // [B] Entity-stripping pattern applied before word-splitting.
  // Without this, &nbsp; (6 chars), &#8203; (zero-width space), &zwnj; and
  // similar entities are counted as words, causing false positives on
  // layout-spacer elements that contain nothing but whitespace entities.
  var ENTITY_RE = /&(?:[a-zA-Z]{1,10}|#x?[\da-fA-F]{1,6});/g;

  var suspiciousHidden = 0;  // LOW — likely malicious injection
  var ambiguousHidden  = 0;  // LOW    — short, no a11y class, could go either way
  var hiddenSnippets   = [];  // collected for the "View Elements" detail card

  // Tokenize the HTML once. _tokenizeHtml() scans character-by-character so
  // that '>' inside quoted attribute values (e.g. data-x="a>b") is never
  // mistaken for a tag-end marker. _findMatchingCloseIdx() then uses nesting
  // depth counting so the correct outer </tag> is found even when same-name
  // elements are nested inside the flagged element.
  var tokens = _tokenizeHtml(htmlBody);

  // [C] consumedUntil holds the endIndex of the last matched closing tag.
  // Any token whose opening '<' falls at or before this position is nested
  // inside an already-flagged element and must not be counted again.
  // This prevents a hidden outer <div> and the hidden <span> it wraps from
  // each producing a separate indicator for the same injected content.
  // Note: consumedUntil is only advanced when an element is actually flagged,
  // not when it is skipped (preheader / a11y), so inner suspicious elements
  // inside a legitimately-hidden wrapper are still examined.
  var consumedUntil = -1;

  // [D] darkBgEndIdx tracks the endIndex of the outermost ancestor element
  // that has a non-white background (bgcolor attribute or background-color
  // style).  White text inside such an ancestor is visible, not hidden.
  var darkBgEndIdx = -1;

  for (var ti = 0; ti < tokens.length; ti++) {
    var tok = tokens[ti];

    // [C] Skip tokens nested inside an already-flagged hidden element
    if (tok.index <= consumedUntil) continue;

    if (tok.type !== 'open') continue;        // skip close / selfclose tokens
    if (VOID_ELEMENTS[tok.name]) continue;    // void elements contain no text

    // Only examine tags that carry a hidden-text style
    var attrs    = _parseTagAttrs(tok.attrsStr);
    var styleVal = attrs['style'] || '';

    // [D] Track ancestors with non-white backgrounds so that descendant
    // white-text elements are recognized as visible themed content.
    var bgcAttr = attrs['bgcolor'] || '';
    var hasAncestorBg =
      (bgcAttr && /#[0-9a-fA-F]*[0-9][0-9a-fA-F]*/i.test(bgcAttr)) ||
      /background(?:-color)?\s*:\s*#[0-9a-fA-F]*[0-9][0-9a-fA-F]*/i.test(styleVal);
    if (hasAncestorBg) {
      var bgClose = _findMatchingCloseIdx(tokens, ti);
      if (bgClose !== -1) {
        var bgEnd = tokens[bgClose].endIndex;
        if (bgEnd > darkBgEndIdx) darkBgEndIdx = bgEnd;
      }
    }
    if (!HIDDEN_STYLE_RE.test(styleVal)) continue;

    // ── [A] Preheader skip ────────────────────────────────────────────────────
    // display:none or visibility:hidden combined with overflow:hidden /
    // max-height:0 / mso-hide:all is the standard email preheader pattern —
    // a collapsed invisible container used only for inbox-preview text.
    // Some senders (e.g. LinkedIn) use visibility:hidden instead of
    // display:none; both forms are equally safe to skip.
    var isHiding = /display\s*:\s*none/i.test(styleVal) ||
                   /visibility\s*:\s*hidden/i.test(styleVal);
    if (isHiding && PREHEADER_RE.test(styleVal)) continue;

    // Class-based preheader: <div class="preheader" style="display:none">
    // without the overflow/max-height combo.  The class name is an explicit
    // declaration of intent by the email builder.
    if (isHiding && PREHEADER_CLASS_RE.test(attrs['class'] || '')) continue;

    // ── [B] Styled button or themed element with a colored background ───────
    // White text color is only invisible against a white/transparent
    // background.  Three signals indicate the background is non-white and
    // the element is a visible styled component, not a hidden-text injection:
    //   • cursor:pointer in the style — marks a clickable element
    //   • bgcolor="<non-white-hex>" HTML attribute — legacy table cell coloring
    //   • background(-color):<non-white-hex> in the style — CSS background
    // A non-white hex is identified by containing at least one digit 0–9 (all
    // white/near-white hex values consist entirely of the letters a–f).
    // consumedUntil is advanced to suppress nested label spans (e.g.
    // <span style="color:#fff">) that would otherwise be examined separately.
    if (/(?<!-)color\s*:\s*(?:#fff(?:fff)?(?![0-9a-fA-F])|white\b)/i.test(styleVal)) {
      var bgcolorAttr = attrs['bgcolor'] || '';
      var hasNonWhiteBackground =
        /cursor\s*:\s*pointer/i.test(styleVal) ||
        (bgcolorAttr && /#[0-9a-fA-F]*[0-9][0-9a-fA-F]*/i.test(bgcolorAttr)) ||
        /background(?:-color)?\s*:\s*#[0-9a-fA-F]*[0-9][0-9a-fA-F]*/i.test(styleVal);
      if (hasNonWhiteBackground || tokens[ti].index < darkBgEndIdx) {
        var btnClose = _findMatchingCloseIdx(tokens, ti);
        if (btnClose !== -1) consumedUntil = tokens[btnClose].endIndex;
        continue;
      }
      // Descendant background check: a common email pattern wraps a colored
      // button <span> inside an <a style="color:#fff">.  The background lives
      // on the child, not the anchor itself.  Scan direct descendants for a
      // non-white background before concluding the text is hidden.
      var whiteClose = _findMatchingCloseIdx(tokens, ti);
      if (whiteClose !== -1 && _hasDescendantBackground(tokens, ti, whiteClose)) {
        consumedUntil = tokens[whiteClose].endIndex;
        continue;
      }
    }

    // ── Signal 1: sr-only CSS combination → accessibility, skip ──────────────
    if (SR_ONLY_STYLE_RE.test(styleVal) && SR_ONLY_CLIP_RE.test(styleVal)) continue;

    // ── Signal 2: a11y class name (not aria-hidden="true") → accessibility ───
    var classVal   = attrs['class'] || '';
    var ariaHidden = (attrs['aria-hidden'] || '').toLowerCase() === 'true';

    if (A11Y_CLASS_RE.test(classVal) && !ariaHidden) continue;

    // ── Signal 3 / Signal 4: classify by aria-hidden and word count ──────────
    // _findMatchingCloseIdx() counts nesting depth so that a hidden <div> that
    // contains inner <div> elements still has its content extracted correctly.
    // _innerHtmlExcludingOverrides() then removes child subtrees that carry an
    // explicit display or visibility override — those children are rendered by
    // the browser and their text is not actually hidden, so including them in
    // the word count would produce false positives.
    var closePos  = _findMatchingCloseIdx(tokens, ti);
    var innerHtml = closePos !== -1
      ? _innerHtmlExcludingOverrides(htmlBody, tokens, ti, closePos, styleVal)
      : _safeSubstring(htmlBody.substring(tok.endIndex + 1), 300); // fallback: 300 chars

    // [B] Strip <style> blocks (CSS rules are not visible text), then strip
    // remaining tags and decode HTML entities before word-splitting so that
    // elements containing only &nbsp; / &#8203; / &zwnj; etc. yield 0 words
    // and are correctly skipped rather than flagged as hidden content.
    var innerText = innerHtml
      .replace(/<style[^>]*>[\s\S]*?<\/style>/gi, ' ')
      .replace(/<[^>]+>/g, ' ')
      .replace(ENTITY_RE, ' ')
      .trim();
    var words = innerText.split(/\s+/).filter(function(w) { return w.length > 1; });

    if (ariaHidden || words.length > CONFIG.HIDDEN_TEXT_WORD_THRESHOLD) {
      // Definitely suspicious: hidden from everyone, or too long to be an a11y label
      suspiciousHidden++;
      hiddenSnippets.push({
        tag:   tok.name,
        style: _safeSubstring(styleVal, CONFIG.SNIPPET_STYLE_MAX),
        cls:   classVal ? _safeSubstring(classVal, CONFIG.SNIPPET_CLASS_MAX) : '',
        aria:  ariaHidden,
        text:  _safeSubstring(innerText, CONFIG.SNIPPET_TEXT_MAX),
        type:  'suspicious'
      });
      // [C] Consume this element's byte range to suppress its nested children
      if (closePos !== -1) consumedUntil = tokens[closePos].endIndex;
    } else if (words.length > 0) {
      // Short hidden text with no a11y class — could be either; flag at LOW
      ambiguousHidden++;
      hiddenSnippets.push({
        tag:   tok.name,
        style: _safeSubstring(styleVal, CONFIG.SNIPPET_STYLE_MAX),
        cls:   classVal ? _safeSubstring(classVal, CONFIG.SNIPPET_CLASS_MAX) : '',
        aria:  ariaHidden,
        text:  _safeSubstring(innerText, CONFIG.SNIPPET_TEXT_MAX),
        type:  'ambiguous'
      });
      // [C] Consume this element's byte range to suppress its nested children
      if (closePos !== -1) consumedUntil = tokens[closePos].endIndex;
    }
    // words.length === 0 → empty element or purely nested markup; skip
  }

  // Collect hidden snippets for the "View Elements" detail card.
  // Returned in detailData so the calling app can persist or display them.
  var hiddenSnippetsSuspicious = hiddenSnippets.filter(function(s) { return s.type === 'suspicious'; });
  var hiddenSnippetsAmbiguous  = hiddenSnippets.filter(function(s) { return s.type === 'ambiguous'; });

  if (suspiciousHidden > 0) {
    indicators.push({
      module: 'HTML Manipulation', severity: 'low',
      category: 'Hidden Text',
      description: suspiciousHidden + ' ' + _plural(suspiciousHidden, 'element') + ' ' + _agree(suspiciousHidden, 'is', 'are') + ' deliberately hidden from view in this email\'s HTML. ' +
                   'Invisible text is a technique used to manipulate spam filters with content you are not meant to see.'
    });
  }
  // Suppress "Possible Hidden Text" when the stronger "Hidden Text" indicator
  // already fired — both categories cover the same concern and emitting both
  // for the same email is redundant and confusing to the user.
  if (ambiguousHidden > 0 && suspiciousHidden === 0) {
    indicators.push({
      module: 'HTML Manipulation', severity: 'low',
      category: 'Possible Hidden Text',
      description: ambiguousHidden + ' short hidden ' + _plural(ambiguousHidden, 'element') + ' found in this email\'s HTML. ' +
                   _agree(ambiguousHidden, 'It', 'They') + ' may be invisible content used to evade filters, or short button labels hidden for screen readers.'
    });
  }

  // 2 & 3. Tracking pixels [F] and image-heavy check [D] — single pass over
  // the already-computed token list.
  //
  // [F] Pixel detection uses the tokenizer rather than the old /<img[^>]*>/
  // regex so that '>' inside quoted attribute values cannot corrupt the match.
  //
  // Three false-positive filters narrow the candidate set before counting:
  //   [F1] CSS dimension override: inline style sets width or height > 1
  //        (or any % value), meaning the image renders at a non-trivial size.
  //   [F2] Meaningful alt text: real descriptive words indicate a visible,
  //        described image. Genuine tracking pixels use empty or absent alt.
  //   [F3] Innocuous filename: well-known layout spacer names (spacer.gif,
  //        blank.gif, clear.gif, transparent.gif, etc.) used by legitimate
  //        email templates for table-based layout, not open-tracking.
  //
  // [D] Alt-text words are extracted from each <img> token and added to the
  // visible word count. Alt text represents real content (screen readers read
  // it; it often describes the image) and should count against the
  // "image-only" heuristic to avoid false positives on emails that have good
  // image descriptions but little body text.
  var pixelCount = 0;
  var pixelImgs  = [];
  var imgCount   = 0;
  var altWords   = 0;

  tokens.forEach(function(tok) {
    if (tok.name !== 'img') return;
    imgCount++;
    var imgAttrs = _parseTagAttrs(tok.attrsStr);

    // [D] Decode alt-text entities, then count words with length > 2
    var alt = (imgAttrs['alt'] || '').replace(ENTITY_RE, ' ').trim();
    if (alt) {
      altWords += alt.split(/\s+/).filter(function(w) { return w.length > 2; }).length;
    }

    // [F] Delegate to the shared helper for the three false-positive filters
    // (CSS override, alt text, spacer filename). The same function is used by
    // the Chrome extension's pixel-remover.js so both surfaces stay in lockstep.
    if (!_isTrackingPixelAttrs(imgAttrs)) return;

    pixelCount++;
    pixelImgs.push({ html: tok.raw });
  });

  if (pixelCount > 0) {
    indicators.push({
      module: 'HTML Manipulation', severity: 'low',
      category: 'Tracking Pixels',
      description: pixelCount + ' 1\u00D71 pixel ' + _plural(pixelCount, 'image') + ' found. ' +
                   _agree(pixelCount, 'It is used', 'These are used') + ' to silently notify the sender when you open the email, confirming your address is active.'
    });
  }

  // [D] Visible word count: strip tags, decode entities, then add alt-text
  // words so that emails with meaningful image descriptions are not penalised.
  var stripped  = htmlBody
    .replace(/<[^>]+>/g, ' ')
    .replace(ENTITY_RE, ' ')
    .replace(/\s+/g, ' ').trim();
  var wordCount = stripped.split(' ').filter(function(w) { return w.length > 2; }).length
                + altWords;

  if (imgCount >= CONFIG.IMAGE_ONLY_MIN_IMAGES && wordCount < CONFIG.IMAGE_ONLY_MAX_WORDS) {
    var fromAddress = _extractAddresses(fromHeader)[0] || null;
    var imgHeavyTrusted = fromAddress
      ? !!(trustState.imageHeavy || {})[fromAddress]
      : false;
    var imgInd = _trustAwareIndicator('medium', 'Image-Heavy Email', imgHeavyTrusted);
    indicators.push({
      module:      'HTML Manipulation',
      severity:    imgInd.severity,
      category:    imgInd.category,
      description: 'This email contains ' + imgCount + ' images and only ~' + wordCount +
                   ' readable words (including image alt text). Phishing emails often embed ' +
                   'text in images to bypass text-based content filters.',
      fromAddress: fromAddress
    });
  }

  // 4. Word salad / Bayesian poisoning — three orthogonal lexical-statistics
  // signals, of which at least WORD_SALAD_MIN_VOTES (2 of 3) must vote
  // "salad-like" for a long-enough paragraph to be flagged:
  //   (a) hapax-legomena ratio  ≥ WORD_SALAD_HAPAX_RATIO_MIN
  //       — fraction of content words appearing exactly once
  //   (b) top-10 token share    ≤ WORD_SALAD_TOP10_SHARE_MAX
  //       — fraction accounted for by the 10 most frequent content words
  //   (c) stop-word density     ≤ WORD_SALAD_STOP_DENSITY_MAX
  //       — fraction of all tokens that are common English function words
  //
  // Two attack patterns motivate the 2-of-3 vote rather than strict AND:
  //   - Noun-bag salad (random keywords from spam corpora) trips all three:
  //     near-flat frequency distribution and missing grammatical glue.
  //   - Sentence-glue salad (excerpts from random real prose) trips only (a)
  //     and one of (b)/(c): hapax stays high because each excerpt covers a
  //     different topic, but stop-word density looks like normal prose.
  // 2-of-3 catches both without either signal having to make all the calls.
  //
  // Signals are evaluated per paragraph rather than across the full body, so
  // catalog-style emails (item descriptions in separate paragraphs) cannot
  // accumulate false-positive uniqueness across unrelated items, and dense
  // journalism cannot be flagged unless an individual paragraph itself
  // exceeds the minimum word count — which natural newsletter prose almost
  // never does. The length gate (CONFIG.WORD_SALAD_MIN_WORDS) is therefore
  // the primary discriminator against legitimate prose; the three-signal
  // vote characterizes the abnormality of paragraphs that pass the length
  // gate.
  //
  // Paragraph boundaries are derived from the HTML body rather than the plain-
  // text body. Gmail's getPlainBody() converts block-level elements to single
  // newlines, losing paragraph structure; the HTML source preserves it. Closing
  // tags of block-level elements are replaced with \n\n before tag stripping
  // so that the resulting text has reliable blank-line paragraph breaks. For
  // plain-text-only emails htmlBody is empty; fall back to body directly.
  // Plain-text emails from getPlainBody() already have reliable paragraph
  // structure (senders write their own newlines), so no HTML conversion needed.
  var saladRaw;
  if (htmlBody) {
    // Block-level and table-cell closing tags mark paragraph boundaries.
    // HTML comments are stripped first (before tag removal) because a comment
    // containing inner HTML tags (e.g. a <a href="..."> inside <!--...-->) is
    // not fully removed by the generic <[^>]+> pass — the pass stops at the
    // first > inside the comment, leaking the remaining text as phantom content.
    // Stripping comments early prevents this leakage and avoids comment content
    // (e.g. duplicate policy text encoded as a conditional comment) from
    // inflating paragraph word counts or skewing lexical statistics.
    //
    // Two consecutive <br> tags (with only whitespace between them) mark a
    // paragraph boundary regardless of whether the email source contains a
    // literal newline between them. A single <br> is an inline line break —
    // treat it as a space so that <br>-separated text (e.g. Bayesian poisoning
    // injected directly into <body> without block structure) stays in one
    // paragraph rather than fragmenting into many tiny ones that each fall
    // below the minimum word count.
    //
    // RFC 3676 §4.5 — within a <br>-separated run, lines that contain only
    // `>` quote markers (rendered as `&gt;` after HTML escaping) and
    // whitespace separate one quoted paragraph from the next.  Promote them
    // to a paragraph boundary by converting <br>QUOTE-ONLY<br> sequences to
    // <br><br>, which is then caught by the consecutive-<br> rule below.
    // This way each quoted paragraph is evaluated for word salad on its own
    // rather than being aggregated with the rest of the quoted thread.  The
    // content of quoted lines themselves is preserved, just split into the
    // appropriate paragraphs.
    saladRaw = htmlBody
      .replace(/<style[\s\S]*?<\/style>/gi, '')
      .replace(/<script[\s\S]*?<\/script>/gi, '')
      .replace(/<!--[\s\S]*?-->/g, ' ')
      // Strip textarea tags without substituting whitespace so their contents
      // flow into the surrounding paragraph rather than forming isolated fragments.
      .replace(/<\/?textarea\b[^>]*>/gi, '')
      .replace(/<\/(?:p|div|td|th|li|blockquote|h[1-6]|section|article|header|footer|main)\b[^>]*>/gi, '\n\n')
      .replace(
        /(<br\b[^>]*>)(?:[ \t]*(?:>|&gt;)(?:[ \t]*(?:>|&gt;))*[ \t]*<br\b[^>]*>)+/gi,
        '$1<br>'
      )
      .replace(/(?:<br\b[^>]*>\s*){2,}/gi, '\n\n')
      .replace(/<br\b[^>]*>/gi, ' ')
      .replace(/<[^>]+>/g, ' ');
  } else {
    saladRaw = body || '';
  }
  // Strip URLs once at the source level so individual paragraphs do not see
  // them. Keep newlines so paragraph splitting still works.
  var saladSource = saladRaw
    .replace(/(?:https?|ftp|ftps|mailto|sftp|ssh|tel|sms):\/?\/?[^\s]*/g, ' ');

  // RFC 3676 §4.5 — plain-text fallback equivalent of the <br>-based quote
  // strip above.  When the body has native \n newlines (no HTML wrapping),
  // any line containing only `>` quote markers and whitespace collapses to
  // an empty line so the \n[ \t]*\n+ paragraph split treats each quoted
  // paragraph independently.  Without this, the trailing-space `> `
  // separators between quoted paragraphs are not blank, the entire quoted
  // thread collapses into a single 200+ word paragraph, and the cross-topic
  // vocabulary diversity of the accumulated thread can trip the
  // three-signal vote.
  saladSource = saladSource.replace(/^[ \t]*(?:>|&gt;)(?:[ \t]*(?:>|&gt;))*[ \t]*$/gm, '');

  var saladParas = saladSource.split(/\n[ \t]*\n+/);
  for (var pi = 0; pi < saladParas.length; pi++) {
    // RFC 3676 defines "-- " (two dashes, one space) as the email signature
    // separator. Paragraphs beginning with this marker are author-chosen
    // biographical or contact text, not injected Bayesian poisoning. Stop
    // analysis here — everything from the signature onward is legitimate.
    if (/^\s*-- /.test(saladParas[pi])) break;
    var sigs = _wordSaladSignals(saladParas[pi]);
    if (!sigs || sigs.contentCount < CONFIG.WORD_SALAD_MIN_WORDS) continue;
    if (_wordSaladVotes(sigs) >= CONFIG.WORD_SALAD_MIN_VOTES) {
      indicators.push({
        module:      'HTML Manipulation',
        severity:    'medium',
        category:    'Word Salad / Bayesian Poisoning',
        description: 'This email body contains ' + sigs.contentCount + ' content words with ' +
          'vocabulary structure consistent with Bayesian poisoning: ' +
          Math.round(sigs.hapaxRatio * 100) + '% of content words appear only once, ' +
          'the ten most common terms account for ' + Math.round(sigs.top10Share * 100) + '% ' +
          'of the text, and ' + Math.round(sigs.stopDensity * 100) + '% of all tokens are ' +
          'common function words. Legitimate prose of this length follows a Zipfian ' +
          'distribution with abundant connective grammar; this pattern suggests randomly-' +
          'assembled text injected to confuse spam filters. The actual content may be ' +
          'hidden in an image or link.'
      });
      break;
    }
  }

  // 4b. Word salad in hidden content — same three-signal test applied to the
  // corpus of all hidden text: inline-styled hidden elements (already
  // collected in hiddenSnippets) plus textarea elements (hidden by stylesheet
  // rules, so invisible to the token-based scan above which only reads inline
  // styles). Because legitimate emails never hide significant amounts of
  // diverse prose, a much lower minimum word count suffices and false
  // positives are rare. Only runs when track 4 (visible text) did not already
  // fire the indicator.
  if (!indicators.some(function(i) { return i.category === 'Word Salad / Bayesian Poisoning'; })) {
    var hiddenParts = hiddenSnippets.map(function(s) { return s.text; });

    // textarea elements are hidden by CSS rules, not inline styles — extract
    // their text content directly since the tokenizer didn't capture them.
    if (htmlBody) {
      var taRe = /<textarea\b[^>]*>([\s\S]*?)<\/textarea>/gi;
      var taM;
      while ((taM = taRe.exec(htmlBody)) !== null) {
        hiddenParts.push(taM[1]);
      }
    }

    var hiddenText = hiddenParts.join(' ')
      .replace(/(?:https?|ftp|ftps|mailto|sftp|ssh|tel|sms):\/?\/?[^\s]*/g, ' ');
    var hSigs = _wordSaladSignals(hiddenText);
    if (hSigs && hSigs.contentCount >= CONFIG.WORD_SALAD_HIDDEN_MIN_WORDS &&
        _wordSaladVotes(hSigs) >= CONFIG.WORD_SALAD_MIN_VOTES) {
      indicators.push({
        module:      'HTML Manipulation',
        severity:    'medium',
        category:    'Word Salad / Bayesian Poisoning',
        description: 'This email contains ' + hSigs.contentCount + ' hidden content words ' +
          'with vocabulary structure consistent with Bayesian poisoning: ' +
          Math.round(hSigs.hapaxRatio * 100) + '% of content words appear only once and ' +
          Math.round(hSigs.stopDensity * 100) + '% of tokens are common function words. ' +
          'Legitimate emails do not hide significant amounts of diverse text; this pattern ' +
          'suggests randomly-assembled text injected into invisible elements to confuse ' +
          'spam filters.'
      });
    }
  }

  return {
    indicators: indicators,
    detailData: {
      hiddenSnippetsSuspicious: hiddenSnippetsSuspicious,
      hiddenSnippetsAmbiguous:  hiddenSnippetsAmbiguous,
      pixelImgs:                pixelImgs
    }
  };
}

// ─────────────────────────────────────────────────────────────────────────────
// Word-salad lexical-statistics signals
// ─────────────────────────────────────────────────────────────────────────────

/**
 * Computes the three orthogonal lexical-statistics signals used by the
 * word-salad detector:
 *   - stopDensity  fraction of all tokens that are common function words
 *   - hapaxRatio   fraction of content tokens that appear exactly once
 *   - top10Share   fraction of content tokens accounted for by the 10 most
 *                  frequent content words
 *
 * Stop density is computed across the full token stream (including short
 * function words). Hapax ratio and top-10 share are computed over content
 * tokens only (length > 3) so that the diversity metrics are not dominated
 * by stop-word repetition.
 *
 * Apostrophes are stripped before splitting so that contractions like "don't"
 * become a single token "dont", matching the convention used by _nbTokenize().
 *
 * @param {string} text  Already URL-stripped text to analyse.
 * @returns {?{ totalTokens: number, contentCount: number, stopDensity: number,
 *              hapaxRatio: number, top10Share: number }}
 *          null when there are no tokens at all.
 */
function _wordSaladSignals(text) {
  if (!text) return null;
  var tokens = text.toLowerCase()
    .replace(/[´''`]/g, '')
    .replace(/[^a-z\s]/g, ' ')
    .split(/\s+/)
    .filter(function(w) { return w.length > 0; });
  if (tokens.length === 0) return null;

  var stopCount = 0;
  for (var i = 0; i < tokens.length; i++) {
    if (STOP_WORDS[tokens[i]]) stopCount++;
  }
  var stopDensity = stopCount / tokens.length;

  var content = tokens.filter(function(w) { return w.length > 3; });
  if (content.length === 0) {
    return { totalTokens: tokens.length, contentCount: 0,
             stopDensity: stopDensity, hapaxRatio: 0, top10Share: 0 };
  }

  var freq = {};
  for (var j = 0; j < content.length; j++) {
    freq[content[j]] = (freq[content[j]] || 0) + 1;
  }
  var counts     = [];
  var hapaxCount = 0;
  Object.keys(freq).forEach(function(k) {
    counts.push(freq[k]);
    if (freq[k] === 1) hapaxCount++;
  });
  counts.sort(function(a, b) { return b - a; });
  var top10Sum = 0;
  for (var n = 0; n < counts.length && n < 10; n++) top10Sum += counts[n];

  return {
    totalTokens:  tokens.length,
    contentCount: content.length,
    stopDensity:  stopDensity,
    hapaxRatio:   hapaxCount / content.length,
    top10Share:   top10Sum / content.length
  };
}

/**
 * Counts how many of the three word-salad signals vote "salad-like" for the
 * given lexical statistics.  Each signal contributes 0 or 1; the caller
 * compares the sum against CONFIG.WORD_SALAD_MIN_VOTES.
 *
 * @param {Object} sigs  Output of _wordSaladSignals().
 * @returns {number}     0..3
 */
function _wordSaladVotes(sigs) {
  var votes = 0;
  if (sigs.hapaxRatio  >= CONFIG.WORD_SALAD_HAPAX_RATIO_MIN) votes++;
  if (sigs.top10Share  <= CONFIG.WORD_SALAD_TOP10_SHARE_MAX) votes++;
  if (sigs.stopDensity <= CONFIG.WORD_SALAD_STOP_DENSITY_MAX) votes++;
  return votes;
}

// ─────────────────────────────────────────────────────────────────────────────
// HTML tokenizer helpers
// ─────────────────────────────────────────────────────────────────────────────

/**
 * Tokenizes an HTML string into an array of tag tokens.
 *
 * Unlike a simple /<tag ...>/ regex, this function scans the source
 * character-by-character so that a '>' appearing inside a quoted attribute
 * value — e.g. data-value="a>b" — is never mistaken for the tag-end marker.
 *
 * Each token in the returned array has the shape:
 *   { type: 'open'|'close'|'selfclose',
 *     name: string,       // lower-cased tag name
 *     attrsStr: string,   // raw text after the tag name (for _parseTagAttrs)
 *     raw: string,        // the full tag text including < and >
 *     index: number,      // byte offset of '<' in the source
 *     endIndex: number }  // byte offset of '>' in the source
 *
 * Text nodes, HTML comments (<!-- -->), DOCTYPE declarations, and processing
 * instructions are silently skipped — only element tags are returned.
 */
function _tokenizeHtml(html) {
  var tokens = [];
  var i      = 0;
  var len    = html.length;

  while (i < len) {
    // Advance to the next '<'
    var lt = html.indexOf('<', i);
    if (lt === -1) break;

    // ── Skip HTML comments: <!-- ... --> ──────────────────────────────────────
    if (html.substr(lt, 4) === '<!--') {
      var ce = html.indexOf('-->', lt + 4);
      i = (ce !== -1) ? ce + 3 : len;
      continue;
    }

    // ── Skip DOCTYPE / processing instructions / CDATA ────────────────────────
    var ch1 = html.charAt(lt + 1);
    if (ch1 === '!' || ch1 === '?') {
      var ge = html.indexOf('>', lt + 1);
      i = (ge !== -1) ? ge + 1 : len;
      continue;
    }

    // ── Scan to the real tag-end '>', honouring quoted attribute values ────────
    var j      = lt + 1;
    var inQ    = '';   // current quote character, or '' when not inside a quote
    var tagEnd = -1;

    while (j < len) {
      var ch = html.charAt(j);
      if (inQ) {
        if (ch === inQ) inQ = '';          // closing quote — leave quoted section
      } else {
        if      (ch === '"' || ch === "'") inQ = ch;   // enter quoted section
        else if (ch === '>')               { tagEnd = j; break; }
      }
      j++;
    }

    if (tagEnd === -1) break;  // unclosed tag — malformed HTML, stop scanning

    var raw     = html.substring(lt, tagEnd + 1);  // includes < and >
    var content = raw.slice(1, -1);                 // strips < and >

    var type, name, attrsStr;

    if (content.charAt(0) === '/') {
      // ── Closing tag: </tagname> ───────────────────────────────────────────
      type     = 'close';
      name     = ((content.slice(1).match(/^\s*(\w+)/) || [])[1] || '').toLowerCase();
      attrsStr = '';
    } else {
      // ── Opening or self-closing tag ───────────────────────────────────────
      // A trailing '/' before '>' marks an XHTML self-closing tag (<br/>).
      var selfClose = content.charAt(content.length - 1) === '/';
      var body      = selfClose ? content.slice(0, -1) : content;
      var nmMatch   = body.match(/^\s*(\w+)/);
      if (!nmMatch) { i = tagEnd + 1; continue; }  // not a real element (e.g. <![CDATA[)
      name     = nmMatch[1].toLowerCase();
      attrsStr = body.slice(nmMatch[0].length);     // everything after the tag name
      type     = selfClose ? 'selfclose' : 'open';
    }

    if (name) {
      tokens.push({ type: type, name: name, attrsStr: attrsStr,
                    raw: raw, index: lt, endIndex: tagEnd });
    }
    i = tagEnd + 1;
  }

  return tokens;
}

/**
 * Parses a tag's attribute string (the text that follows the tag name, before
 * the closing '>' or '/>') into a lower-cased key → value plain object.
 *
 * Handles double-quoted, single-quoted, and unquoted attribute values.
 * Attribute names containing hyphens (e.g. aria-hidden, data-value) are
 * preserved in full and lower-cased.
 *
 * Example:
 *   _parseTagAttrs(' class="foo" aria-hidden="true" style=\'display:none\'')
 *   → { class: 'foo', 'aria-hidden': 'true', style: 'display:none' }
 */
function _parseTagAttrs(attrsStr) {
  var attrs = {};
  // Matches: optional-whitespace  attr-name  optional(= value)
  // Value can be "double-quoted", 'single-quoted', or an unquoted token.
  var re = /\s*([\w:.-]+)(?:\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]*)))?/g;
  var m;
  while ((m = re.exec(attrsStr)) !== null) {
    if (!m[1]) continue;
    attrs[m[1].toLowerCase()] =
      m[2] !== undefined ? m[2] :
      m[3] !== undefined ? m[3] :
      m[4] !== undefined ? m[4] : '';
  }
  return attrs;
}

/**
 * Returns the index within `tokens` of the closing tag that correctly matches
 * the opening tag at `tokens[openPos]`.
 *
 * Depth counting ensures correctness for nested same-name elements:
 *
 *   <div style="display:none">          ← openPos (depth starts at 1)
 *     <div class="inner">text</div>     ← depth goes to 2 then back to 1
 *   </div>                              ← depth reaches 0 → this index returned
 *
 * Returns -1 if no matching closing tag is found (e.g. malformed HTML).
 */
function _findMatchingCloseIdx(tokens, openPos) {
  var name  = tokens[openPos].name;
  var depth = 1;
  for (var k = openPos + 1; k < tokens.length; k++) {
    if (tokens[k].name !== name) continue;
    if      (tokens[k].type === 'open')  { depth++; }
    else if (tokens[k].type === 'close') { if (--depth === 0) return k; }
  }
  return -1;
}

/**
 * Returns the inner HTML of a hidden element with the byte ranges of any
 * child elements that explicitly override the parent's hiding style removed.
 *
 * Only display:none → display:<non-none> and visibility:hidden →
 * visibility:visible overrides are detected.  These are the CSS properties
 * where a single child attribute reliably overrules the ancestor's value and
 * makes the child's content visible to the user.  color and font-size
 * overrides are not detected — without a full CSS cascade they cannot be
 * determined reliably, and they are far less commonly legitimately overridden.
 *
 * @param {string} html          Full HTML source string.
 * @param {Array}  tokens        Token array produced by _tokenizeHtml().
 * @param {number} openPos       Index in tokens[] of the outer open tag.
 * @param {number} closePos      Index in tokens[] of the matching close tag.
 * @param {string} hidingStyleVal style attribute value of the outer element.
 * @returns {string} Inner HTML with overriding child subtrees excised.
 */
function _innerHtmlExcludingOverrides(html, tokens, openPos, closePos, hidingStyleVal) {
  var isDisplayNone      = /display\s*:\s*none/i.test(hidingStyleVal);
  var isVisibilityHidden = /visibility\s*:\s*hidden/i.test(hidingStyleVal);
  // font-size:0 is used as a whitespace-collapse layout trick in email HTML
  // (prevents gaps between display:inline-block children).  Any child that
  // declares its own non-zero font-size is fully visible, so its subtree must
  // be stripped before the word count is taken to avoid false positives.
  var isFontSizeZero     = /font-size\s*:\s*0\s*(?:px|pt|em|rem)?(?!\d)/i.test(hidingStyleVal);

  // Fast path: none of the properties we can track are hiding this element.
  if (!isDisplayNone && !isVisibilityHidden && !isFontSizeZero) {
    return html.substring(tokens[openPos].endIndex + 1, tokens[closePos].index);
  }

  // A child overrides display:none if it sets display to any value other than
  // none/inherit/initial/unset (all of which continue to hide the element).
  // A child overrides visibility:hidden only if it explicitly sets
  // visibility:visible (visibility:inherit would continue to hide it).
  // A child overrides font-size:0 if it sets any non-zero font-size.
  var OVERRIDE_DISPLAY_RE =
    /display\s*:\s*(?!none\b|inherit\b|initial\b|unset\b)[\w-]+/i;
  var OVERRIDE_VIS_RE  = /visibility\s*:\s*visible/i;
  var OVERRIDE_FONT_RE = /font-size\s*:\s*(?!0\b)\d/i;

  // Walk child tokens and collect byte ranges that belong to overriding subtrees.
  var skipRanges = [];
  var skipUntil  = -1;

  for (var i = openPos + 1; i < closePos; i++) {
    var tok = tokens[i];
    if (tok.index <= skipUntil) continue;  // already inside a skipped subtree
    if (tok.type !== 'open') continue;

    var childStyle = (_parseTagAttrs(tok.attrsStr)['style'] || '');
    var overrides  =
      (isDisplayNone      && OVERRIDE_DISPLAY_RE.test(childStyle)) ||
      (isVisibilityHidden && OVERRIDE_VIS_RE.test(childStyle))     ||
      (isFontSizeZero     && OVERRIDE_FONT_RE.test(childStyle));

    if (overrides) {
      var childClose = _findMatchingCloseIdx(tokens, i);
      var rangeEnd   = childClose !== -1 ? tokens[childClose].endIndex : tok.endIndex;
      skipRanges.push([tok.index, rangeEnd]);
      skipUntil = rangeEnd;
    }
  }

  var startOffset = tokens[openPos].endIndex + 1;
  var endOffset   = tokens[closePos].index;

  if (skipRanges.length === 0) {
    return html.substring(startOffset, endOffset);
  }

  // Stitch together the inner HTML with the overriding child ranges excised.
  var parts = [];
  var pos   = startOffset;
  for (var j = 0; j < skipRanges.length; j++) {
    var skipStart = skipRanges[j][0];
    var skipEnd   = skipRanges[j][1] + 1;  // +1: exclusive upper bound
    if (skipStart > pos) parts.push(html.substring(pos, skipStart));
    pos = skipEnd;
  }
  if (pos < endOffset) parts.push(html.substring(pos, endOffset));

  return parts.join('');
}

/**
 * Returns true if any descendant token between openPos and closePos has a
 * non-white background color (via CSS background-color or bgcolor attribute).
 *
 * This catches the common email pattern where an <a style="color:#fff">
 * wraps a <span style="background-color:#3AAEE0"> button — the white text
 * is visible against the child's colored background, not hidden.
 */
function _hasDescendantBackground(tokens, openPos, closePos) {
  var BG_CSS_RE = /background(?:-color)?\s*:\s*#[0-9a-fA-F]*[0-9][0-9a-fA-F]*/i;
  var BG_HEX_RE = /#[0-9a-fA-F]*[0-9][0-9a-fA-F]*/i;
  for (var i = openPos + 1; i < closePos; i++) {
    if (tokens[i].type !== 'open') continue;
    var childAttrs = _parseTagAttrs(tokens[i].attrsStr);
    var childStyle = childAttrs['style'] || '';
    var childBg    = childAttrs['bgcolor'] || '';
    if (BG_CSS_RE.test(childStyle) || (childBg && BG_HEX_RE.test(childBg))) {
      return true;
    }
  }
  return false;
}
