'use strict';

/**
 * CardService stub.
 *
 * Recording mock that captures every fluent method call so tests can inspect
 * the card structure built by Cards.gs.  Each builder object stores its data
 * in underscore-prefixed properties (_type, _header, _text, _sections, etc.)
 * which tests read directly.
 *
 * Usage pattern (from a test):
 *   var card = ctx.buildResultCard(result);
 *   var sections = card._sections;            // array of section mocks
 *   var header   = sections[0]._header;       // section header string
 *   var widgets  = sections[0]._widgets;      // array of widget mocks
 *   var text     = widgets[0]._text;          // TextParagraph text string
 */
function create() {

  /**
   * Creates a mock builder object with a _type tag, generic set/add helpers,
   * and a build() method that returns itself.  All setter methods store the
   * argument under an underscore-prefixed key and return the object for
   * fluent chaining.
   */
  function makeMock(type) {
    var obj = { _type: type };

    function setter(key) {
      return function (val) { obj[key] = val; return obj; };
    }
    function adder(key) {
      return function (val) {
        if (!obj[key]) obj[key] = [];
        obj[key].push(val);
        return obj;
      };
    }

    // Common across most builder types
    obj.build = function () { return obj; };

    // CardBuilder
    obj.setHeader    = setter('_header');
    obj.addSection   = adder('_sections');

    // CardSection
    obj.addWidget                 = adder('_widgets');
    obj.setCollapsible            = setter('_collapsible');
    obj.setNumUncollapsibleWidgets = setter('_numUncollapsible');

    // CardHeader
    obj.setTitle       = setter('_title');
    obj.setSubtitle    = setter('_subtitle');
    obj.setImageUrl    = setter('_imageUrl');
    obj.setImageStyle  = setter('_imageStyle');
    obj.setImageAltText = setter('_imageAltText');

    // TextParagraph / DecoratedText
    obj.setText       = setter('_text');
    obj.setTopLabel   = setter('_topLabel');
    obj.setBottomLabel = setter('_bottomLabel');
    obj.setWrapText   = setter('_wrapText');
    obj.setSwitchControl = setter('_switchControl');
    obj.setStartIcon  = setter('_startIcon');

    // IconImage
    obj.setIconUrl    = setter('_iconUrl');

    // ButtonSet
    obj.addButton = adder('_buttons');

    // TextButton / OpenLink
    obj.setOnClickAction   = setter('_onClickAction');
    obj.setTextButtonStyle = setter('_textButtonStyle');
    obj.setOpenLink        = setter('_openLink');
    obj.setUrl             = setter('_url');

    // Action
    obj.setFunctionName = setter('_functionName');
    obj.setParameters   = setter('_parameters');

    // Switch
    obj.setFieldName    = setter('_fieldName');
    obj.setValue        = setter('_value');
    obj.setSelected     = setter('_selected');
    obj.setOnChangeAction = setter('_onChangeAction');

    // SelectionInput
    obj.setType = setter('_selectionType');
    obj.addItem = function (label, value, selected) {
      if (!obj._items) obj._items = [];
      obj._items.push({ label: label, value: value, selected: selected });
      return obj;
    };

    // ActionResponseBuilder / Navigation
    obj.setNavigation = setter('_navigation');
    obj.pushCard      = setter('_card');
    obj.updateCard    = setter('_card');
    // popCard takes no argument; record that it was called so tests can assert on it.
    obj.popCard       = function () { obj._popCard = true; return obj; };

    return obj;
  }

  return {
    newCardBuilder:           function () { return makeMock('CardBuilder'); },
    newCardSection:           function () { return makeMock('CardSection'); },
    newCardHeader:            function () { return makeMock('CardHeader'); },
    newTextParagraph:         function () { return makeMock('TextParagraph'); },
    newDecoratedText:         function () { return makeMock('DecoratedText'); },
    newDivider:               function () { return { _type: 'Divider' }; },
    newButtonSet:             function () { return makeMock('ButtonSet'); },
    newTextButton:            function () { return makeMock('TextButton'); },
    newOpenLink:              function () { return makeMock('OpenLink'); },
    newAction:                function () { return makeMock('Action'); },
    newSwitch:                function () { return makeMock('Switch'); },
    newSelectionInput:        function () { return makeMock('SelectionInput'); },
    newActionResponseBuilder: function () { return makeMock('ActionResponseBuilder'); },
    newNavigation:            function () { return makeMock('Navigation'); },
    newIconImage:             function () { return makeMock('IconImage'); },
    ImageStyle:      { SQUARE: 'SQUARE', CIRCLE: 'CIRCLE' },
    TextButtonStyle: { FILLED: 'FILLED', TEXT: 'TEXT' },
    SelectionInput:     { Type: { DROPDOWN: 'DROPDOWN', CHECK_BOX: 'CHECK_BOX', RADIO_BUTTON: 'RADIO_BUTTON' } },
    SelectionInputType: { DROPDOWN: 'DROPDOWN', CHECK_BOX: 'CHECK_BOX', RADIO_BUTTON: 'RADIO_BUTTON' },
  };
}

module.exports = { create };
