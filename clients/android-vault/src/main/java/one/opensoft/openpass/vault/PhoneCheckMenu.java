package one.opensoft.openpass.vault;

import android.animation.ValueAnimator;
import android.webkit.WebView;
import androidx.webkit.WebViewCompat;
import androidx.webkit.WebViewFeature;
import java.util.Set;
import one.opensoft.openpass.keycheck.KeyCheck;

/** Only the top-level vault can display the local compatibility hint.
 * Navigation with a user gesture is checked separately by VaultActivity. */
final class PhoneCheckMenu {
    static final String LINK = "openpass-local://device-security/check-phone";
    private PhoneCheckMenu() {}

    static void install(WebView view, String origin) {
        if (!WebViewFeature.isFeatureSupported(WebViewFeature.WEB_MESSAGE_LISTENER)) return;
        WebViewCompat.addWebMessageListener(view, "openPassKeyCheck", Set.of(origin),
            (browser, message, source, main, target) -> {
                String home = origin + "/";
                if (main && home.equals(browser.getUrl()) &&
                    (origin.equals(source.toString()) || home.equals(source.toString())) &&
                    "status".equals(message.getData()) &&
                    WebViewFeature.isFeatureSupported(WebViewFeature.WEB_MESSAGE_LISTENER)) {
                    KeyCheck.readLocalStatus(browser.getContext(), status -> {
                        if (!browser.isAttachedToWindow() || !home.equals(browser.getUrl())) return;
                        target.postMessage(status);
                        // Consume even with animation disabled. Restoring a result never sets this flag.
                        if (KeyCheck.takeHighlight() && ValueAnimator.areAnimatorsEnabled()) {
                            target.postMessage("highlight");
                        }
                    });
                }
            });
    }
}
