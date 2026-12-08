package com.allplatesinallstates.app

/**
 * Lets the site ask Android for things a browser tab can't do on its own, such as showing
 * notifications under the app's name. Extend it here (registerExtraCommandHandler) as the
 * app grows native features.
 */
class DelegationService : com.google.androidbrowserhelper.trusted.DelegationService()
