'use strict';

// Paid-feature entitlement layer.
//
// Feature code must ask isFeatureAvailable(featureId) — never read the
// storage switch directly — so that the interim chrome.storage.sync switch
// below can later be replaced by a real licensing mechanism without touching
// any caller. Only the Options page uses the get/set pair for the switch
// itself.

// Storage key for the temporary paid-features switch ('true' when enabled).
export const PAID_FEATURES_KEY = 'fe_paid_features';

// Feature ids gated behind the paid tier. Callers pass these constants to
// isFeatureAvailable() instead of raw strings.
export const PAID_FEATURE_COPY_REPORT = 'copyReport';

// Reads the temporary paid-features switch. Defaults to off.
export async function getPaidFeaturesEnabled() {
  const stored = await chrome.storage.sync.get(PAID_FEATURES_KEY);
  return stored[PAID_FEATURES_KEY] === 'true';
}

export async function setPaidFeaturesEnabled(enabled) {
  await chrome.storage.sync.set({ [PAID_FEATURES_KEY]: enabled ? 'true' : 'false' });
}

// Returns whether the given paid feature is available to this user.
// Currently every paid feature is controlled by the single temporary
// switch; a future licensing mechanism will replace the body of this
// function (and only this function).
export async function isFeatureAvailable(_featureId) {
  return getPaidFeaturesEnabled();
}
