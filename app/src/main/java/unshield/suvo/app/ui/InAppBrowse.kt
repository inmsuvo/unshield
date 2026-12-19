package unshield.suvo.app.ui

import android.app.Activity
import android.net.Uri
import androidx.browser.customtabs.CustomTabsIntent

object InAppBrowse {

    fun open(activity: Activity, url: String) {
        if (url.isBlank()) return

        try {
            val scheme = when (FortifyThemeState.mode) {
                FortifyThemeMode.DARK -> CustomTabsIntent.COLOR_SCHEME_DARK
                FortifyThemeMode.LIGHT -> CustomTabsIntent.COLOR_SCHEME_LIGHT
                FortifyThemeMode.SYSTEM -> CustomTabsIntent.COLOR_SCHEME_SYSTEM
            }
            val intent = CustomTabsIntent.Builder()
                .setShowTitle(true)
                .setColorScheme(scheme)
                .build()

            intent.launchUrl(activity, Uri.parse(url))
        } catch (_: Exception) {
            // Browser unavailable
        }
    }
}