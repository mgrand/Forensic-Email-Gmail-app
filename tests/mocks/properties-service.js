'use strict';

/**
 * PropertiesService stub.
 *
 * checkHtmlManipulation() calls PropertiesService.getUserProperties() to
 * persist hidden-element snippets for the "View Elements" card.  In tests
 * this is a simple in-memory key/value store scoped to the mock instance;
 * a fresh instance is created for each module run via createAnalyzerContext()
 * so there is no cross-test leakage.
 */
function create() {
  function makeStore() {
    var store = Object.create(null);
    return {
      getProperty:    function (key)      { return Object.prototype.hasOwnProperty.call(store, key) ? store[key] : null; },
      setProperty:    function (key, val) { store[key] = val; },
      deleteProperty: function (key)      { delete store[key]; },
      getProperties:  function ()         { return Object.assign(Object.create(null), store); },
    };
  }

  var userStore   = makeStore();
  var scriptStore = makeStore();

  return {
    getUserProperties:   function () { return userStore; },
    getScriptProperties: function () { return scriptStore; },
  };
}

module.exports = { create };
