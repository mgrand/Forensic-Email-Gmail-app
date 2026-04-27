// TrustState.gs — Apps Script trust-state loader and detail-data persister.
//
// Bridges the platform-agnostic core (src/core/) and the Apps Script add-on:
//   loadTrustState()         — reads UserProperties once and converts them to
//                              the trustState shape expected by the Check modules.
//   persistDetailData(data)  — writes the fe_* detail keys that the "View Links"
//                              and "View Elements" cards read back later.

/**
 * Reads all UserProperties and groups the trust-related keys into the structured
 * trustState object that the Check modules accept.
 *
 * @returns {{ mismatch, embeddedSuffix, replyTo, replyToAddr, sender, returnPath,
 *             recipientMismatch, massRecipient, threats, imageHeavy }}
 */
function loadTrustState() {
  var props = PropertiesService.getUserProperties().getProperties();
  var ts = {};

  var prefixToKey = [
    { prefix: TRUST_KEYS.MISMATCH,           key: 'mismatch'         },
    { prefix: TRUST_KEYS.EMBEDDED_SUFFIX,    key: 'embeddedSuffix'   },
    { prefix: TRUST_KEYS.REPLY_TO,           key: 'replyTo'          },
    { prefix: TRUST_KEYS.REPLY_TO_ADDR,      key: 'replyToAddr'      },
    { prefix: TRUST_KEYS.SENDER,             key: 'sender'           },
    { prefix: TRUST_KEYS.RETURN_PATH,        key: 'returnPath'       },
    { prefix: TRUST_KEYS.MASS_RECIPIENT,     key: 'massRecipient'    },
    { prefix: TRUST_KEYS.THREATS,            key: 'threats'          },
    { prefix: TRUST_KEYS.IMAGE_HEAVY,        key: 'imageHeavy'       },
    { prefix: TRUST_KEYS.RECIPIENT_MISMATCH, key: 'recipientMismatch'},
  ];

  Object.keys(props).forEach(function(propKey) {
    for (var i = 0; i < prefixToKey.length; i++) {
      var entry = prefixToKey[i];
      if (propKey.indexOf(entry.prefix) === 0) {
        if (!ts[entry.key]) ts[entry.key] = {};
        ts[entry.key][propKey.slice(entry.prefix.length)] = props[propKey];
        break;
      }
    }
  });

  return ts;
}

/**
 * Persists the detail data returned by analyzeEmailLocally() so the "View Links"
 * and "View Elements" detail cards can read it back on demand.
 *
 * @param {{ linkIndicators, hiddenSnippetsSuspicious, hiddenSnippetsAmbiguous, pixelImgs }} detailData
 */
function persistDetailData(detailData) {
  if (!detailData) return;
  var props = PropertiesService.getUserProperties();
  try {
    if (detailData.linkIndicators !== undefined) {
      props.setProperty('fe_link_indicators', JSON.stringify(detailData.linkIndicators));
    }
    if (detailData.hiddenSnippetsSuspicious !== undefined) {
      props.setProperty('fe_hidden_snippets_suspicious', JSON.stringify(detailData.hiddenSnippetsSuspicious));
    }
    if (detailData.hiddenSnippetsAmbiguous !== undefined) {
      props.setProperty('fe_hidden_snippets_ambiguous', JSON.stringify(detailData.hiddenSnippetsAmbiguous));
    }
    if (detailData.pixelImgs !== undefined) {
      props.setProperty('fe_pixel_imgs', JSON.stringify(detailData.pixelImgs));
    }
  } catch (err) {
    // Non-fatal — detail cards will show a "no data" message if read fails
  }
}
