// CheckAttachments.js — Module 7: Dangerous Attachments

// Double-extension pattern derived from HIGH_RISK_EXTENSIONS so the two
// lists cannot drift apart: any high-risk extension appended after an
// innocuous-looking one (e.g. invoice.pdf.exe, statement.docx.js) is the
// Double Extension Trick.
var DOUBLE_EXTENSION_RE = new RegExp(
  '\\.\\w{2,4}\\.(?:' +
  HIGH_RISK_EXTENSIONS.map(function(e) { return e.slice(1); }).join('|') +
  ')$', 'i'
);

function checkAttachments(message) {
  var indicators = [];
  var attachments;

  try {
    attachments = message.getAttachments();
  } catch (e) {
    return indicators;
  }
  if (!attachments || attachments.length === 0) return indicators;

  var highRisk  = [];
  var macros    = [];
  var archives  = [];
  var doubleExt = [];

  attachments.forEach(function(att) {
    var name    = att.getName() || '';
    var nameLow = name.toLowerCase();

    // Double extension trick  (e.g. invoice.pdf.exe)
    if (DOUBLE_EXTENSION_RE.test(nameLow)) {
      doubleExt.push(name);
      return; // already flagged at highest severity
    }

    var ext = nameLow.lastIndexOf('.') !== -1 ? nameLow.substring(nameLow.lastIndexOf('.')) : '';

    if (HIGH_RISK_EXTENSIONS.indexOf(ext) !== -1) {
      highRisk.push(name);
    } else if (MACRO_EXTENSIONS.indexOf(ext) !== -1) {
      macros.push(name);
    } else if (ARCHIVE_EXTENSIONS.indexOf(ext) !== -1) {
      archives.push(name);
    }
  });

  if (doubleExt.length > 0) {
    indicators.push({
      module: 'Attachments', severity: 'critical',
      category: 'Double Extension Trick',
      description: doubleExt.length + ' ' + _plural(doubleExt.length, 'attachment') + ' ' + _agree(doubleExt.length, 'uses', 'use') + ' a double extension to disguise an executable file: ' + doubleExt.join(', ')
    });
  }
  if (highRisk.length > 0) {
    indicators.push({
      module: 'Attachments', severity: 'high',
      category: 'High-Risk File Type',
      description: highRisk.length + ' ' + _plural(highRisk.length, 'attachment') + ' with a dangerous executable file extension: ' + highRisk.join(', ')
    });
  }
  if (macros.length > 0) {
    indicators.push({
      module: 'Attachments', severity: 'medium',
      category: 'Macro-Enabled Document',
      description: macros.length + ' ' + _plural(macros.length, 'attachment') + ' ' + _agree(macros.length, 'is a macro-enabled Office file', 'are macro-enabled Office files') + ' that can run hidden programs on your computer when opened: ' + macros.join(', ')
    });
  }
  if (archives.length > 0) {
    indicators.push({
      module: 'Attachments', severity: 'low',
      category: 'Archive File',
      description: archives.length + ' ' + _plural(archives.length, 'attachment') + ' ' + _agree(archives.length, 'is a compressed archive', 'are compressed archives') + ' whose contents cannot be inspected here: ' + archives.join(', ')
    });
  }

  return indicators;
}
