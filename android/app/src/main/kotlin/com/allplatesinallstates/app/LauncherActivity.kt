package com.allplatesinallstates.app

import android.net.Uri

/**
 * Opens the site as a Trusted Web Activity.
 *
 * A link to the site (for example an invite or a shared board) opens that page in the app;
 * otherwise the app starts at the home screen. Either way `source=android` is added, so the
 * site knows it is inside the app (it hides "Install app" and the browser install steps).
 */
class LauncherActivity : com.google.androidbrowserhelper.trusted.LauncherActivity() {

    override fun getLaunchingUrl(): Uri {
        val base = super.getLaunchingUrl()
        if (base.host != getString(R.string.host)) return base
        if (base.getQueryParameter(SOURCE_PARAM) != null) return base
        return base.buildUpon().appendQueryParameter(SOURCE_PARAM, SOURCE_VALUE).build()
    }

    companion object {
        const val SOURCE_PARAM = "source"
        const val SOURCE_VALUE = "android"
    }
}
