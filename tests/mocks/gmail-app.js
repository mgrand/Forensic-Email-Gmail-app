'use strict';

/**
 * Minimal GmailApp stub.
 *
 * The analysis module functions receive their data as direct arguments and do
 * not call GmailApp themselves — that call is made by Main.gs before the
 * modules are invoked.  This stub exists so that Analyzer.gs can be loaded
 * into the vm context without a ReferenceError if the source ever references
 * the global at load time.
 *
 * checkDangerousAttachments(emailData, msg) receives the msg mock directly
 * as an argument, built by email-loader.js from the parsed .eml file.
 */
function create() {
  return {
    setCurrentMessageAccessToken: function () {},
    getMessageById: function () { return null; },
  };
}

module.exports = { create };
