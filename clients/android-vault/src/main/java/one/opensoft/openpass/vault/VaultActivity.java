package one.opensoft.openpass.vault;

import android.app.Activity;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.content.res.Configuration;
import android.graphics.Insets;
import android.hardware.biometrics.BiometricManager;
import android.hardware.biometrics.BiometricPrompt;
import android.net.Uri;
import android.os.Bundle;
import android.os.CancellationSignal;
import android.os.SystemClock;
import android.view.WindowInsets;
import android.view.WindowManager;
import android.webkit.WebResourceRequest;
import android.webkit.WebSettings;
import android.webkit.WebView;
import android.webkit.WebViewClient;
import android.widget.TextView;
import androidx.core.view.WindowCompat;
import androidx.webkit.JavaScriptReplyProxy;
import androidx.webkit.WebViewCompat;
import androidx.webkit.WebViewFeature;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.security.Signature;
import java.util.Set;
import org.json.JSONObject;

public final class VaultActivity extends Activity {
    private static final String ORIGIN = BuildConfig.VAULT_ORIGIN;
    private static final String HOME = ORIGIN + "/";
    private static final String RETURN = ORIGIN + "/auth/android/return#";
    private static final int AUTH = BiometricManager.Authenticators.BIOMETRIC_STRONG |
        BiometricManager.Authenticators.DEVICE_CREDENTIAL;
    // Android 12 can run on a device upgraded from a pre-KeyMint release.
    private static final int KEYSTORE_ECDH_VERSION = 100;
    private WebView view;
    private CancellationSignal pending;
    private CompatibilityFlow compatibility;
    private Login login;
    private boolean foreground;
    private boolean reloadWhenVisible;

    private record Reply(String request, JavaScriptReplyProxy target) {
        void send(JSONObject value) { send(value, null); }

        void send(JSONObject value, String unavailable) {
            try {
                if (!WebViewFeature.isFeatureSupported(WebViewFeature.WEB_MESSAGE_LISTENER)) return;
                target.postMessage(new JSONObject().put("request", request).put("value", value)
                    .put("unavailable", unavailable).toString());
            } catch (Exception ignored) { /* Navigated or closed. No retry. */ }
        }
    }
    private record Login(String verifier, long expires, Reply reply) {}

    @Override protected void onCreate(Bundle state) {
        super.onCreate(state);
        getWindow().addFlags(WindowManager.LayoutParams.FLAG_SECURE);
        if (!WebViewFeature.isFeatureSupported(WebViewFeature.WEB_MESSAGE_LISTENER)) {
            TextView unavailable = new TextView(this);
            unavailable.setText(R.string.unavailable);
            setContentView(unavailable);
            return;
        }
        WindowCompat.setDecorFitsSystemWindows(getWindow(), false);
        view = new WebView(this);
        view.setSaveEnabled(false);
        view.setImportantForAutofill(WebView.IMPORTANT_FOR_AUTOFILL_NO_EXCLUDE_DESCENDANTS);
        WebSettings settings = view.getSettings();
        enableVaultModules(settings);
        settings.setDomStorageEnabled(true);
        settings.setAllowFileAccess(false);
        settings.setAllowContentAccess(false);
        settings.setMixedContentMode(WebSettings.MIXED_CONTENT_NEVER_ALLOW);
        settings.setCacheMode(WebSettings.LOAD_NO_CACHE);
        PhoneCheckMenu.install(view, ORIGIN);
        view.setWebViewClient(new WebViewClient() {
            @Override public void onPageStarted(WebView browser, String url, android.graphics.Bitmap icon) {
                if (compatibility != null) compatibility.cancel();
            }
            @Override public boolean shouldOverrideUrlLoading(WebView browser, WebResourceRequest request) {
                Uri uri = request.getUrl();
                if (PhoneCheckMenu.LINK.equals(uri.toString())) {
                    if (foreground && pending == null && compatibility == null && login == null && !isFinishing() &&
                            HOME.equals(browser.getUrl()) && request.isForMainFrame() &&
                            request.hasGesture() && !request.isRedirect() && "GET".equals(request.getMethod())) {
                        startActivity(new Intent(VaultActivity.this, one.opensoft.openpass.keycheck.KeyCheck.class));
                    }
                    return true;
                }
                return !request.isForMainFrame() || !uri.toString().startsWith(HOME) ||
                    uri.getPath() == null || uri.getPath().startsWith("/auth/");
            }
        });
        if (WebViewFeature.isFeatureSupported(WebViewFeature.WEB_MESSAGE_LISTENER)) {
            WebViewCompat.addWebMessageListener(view, "openPassDevice", Set.of(ORIGIN),
                (browser, message, source, main, target) -> {
                    if (!foreground || !main || !HOME.equals(browser.getUrl())) return;
                    if (!ORIGIN.equals(source.toString()) && !HOME.equals(source.toString())) return;
                    handle(message.getData(), target);
                });
        }
        setContentView(view);
        // Resize the WebView itself so focused controls can scroll above the keyboard.
        findViewById(android.R.id.content).setOnApplyWindowInsetsListener((parent, insets) -> {
            int types = WindowInsets.Type.systemBars() | WindowInsets.Type.displayCutout() | WindowInsets.Type.ime();
            Insets safe = insets.getInsets(types);
            parent.setPadding(safe.left, safe.top, safe.right, safe.bottom);
            return new WindowInsets.Builder(insets).setInsets(types, Insets.NONE).build();
        });
        view.loadUrl(HOME);
    }

    // Vault decryption runs in same-origin JS modules. No file access, injected JS
    // interfaces, HTTP fallback, provider pages or arbitrary navigation.
    @android.annotation.SuppressLint("SetJavaScriptEnabled")
    private static void enableVaultModules(WebSettings settings) {
        settings.setJavaScriptEnabled(true);
    }

    private void handle(String input, JavaScriptReplyProxy target) {
        Reply reply = null;
        try {
            if (input == null || input.length() > 2048) return;
            JSONObject request = new JSONObject(input);
            reply = new Reply(request.getString("request"), target);
            String action = request.getString("action");
            if (pending != null || compatibility != null || login != null) throw new SecurityException();
            if ("login".equals(action)) {
                byte[] bytes = new byte[32];
                new SecureRandom().nextBytes(bytes);
                String verifier = DeviceKeys.encode(bytes);
                String challenge = DeviceKeys.encode(MessageDigest.getInstance("SHA-256")
                    .digest(verifier.getBytes(StandardCharsets.US_ASCII)));
                login = new Login(verifier, SystemClock.elapsedRealtime() + 300_000, reply);
                startActivity(new Intent(Intent.ACTION_VIEW, Uri.parse(ORIGIN + "/auth/android/start/" + challenge))
                    .addCategory(Intent.CATEGORY_BROWSABLE));
                return;
            }
            boolean standard = getPackageManager().hasSystemFeature(
                PackageManager.FEATURE_HARDWARE_KEYSTORE, KEYSTORE_ECDH_VERSION);
            String scope = request.getString("scope");
            boolean hasCompat = getSharedPreferences("openpass-compat-v1", MODE_PRIVATE).contains(scope);
            if (hasCompat || (!standard && !"forget".equals(action))) {
                // Never downgrade on a failed standard operation or replace an existing binding.
                if (!"forget".equals(action) && !getPackageManager().hasSystemFeature(
                        PackageManager.FEATURE_HARDWARE_KEYSTORE, 40)) {
                    reply.send(null, "hardware");
                    return;
                }
                CompatibilityKeys compatKeys = new CompatibilityKeys(this, scope);
                Reply current = reply;
                compatibility = new CompatibilityFlow(this, () -> foreground && HOME.equals(view.getUrl()),
                    compatKeys, value -> {
                        compatibility = null;
                        if (foreground && HOME.equals(view.getUrl())) current.send(value);
                    });
                compatibility.start(action, request);
                return;
            }
            if (getSystemService(BiometricManager.class).canAuthenticate(AUTH) != BiometricManager.BIOMETRIC_SUCCESS) {
                throw new SecurityException();
            }
            DeviceKeys keys = new DeviceKeys(this, request.getString("scope"));
            switch (action) {
                case "lookup" -> reply.send(keys.lookup().put("verifyOnly", true));
                case "verifyOnly" -> {
                    keys.check(request.getString("id"));
                    verify(keys, request.getString("nonce"), null, reply);
                }
                case "create" -> reply.send(keys.create());
                case "verify" -> {
                    keys.check(request.getString("id"));
                    verify(keys, request.getString("nonce"), request.getString("peer"), reply);
                }
                case "forget" -> {
                    keys.forget(request.getString("id"));
                    reply.send(new JSONObject());
                }
                default -> reply.send(null);
            }
        } catch (Exception unavailable) {
            if (login != null && login.reply() == reply) login = null;
            if (reply != null) reply.send(null);
        }
    }

    private void verify(DeviceKeys keys, String nonce, String peer, Reply reply) throws Exception {
        Signature operation = keys.begin();
        CancellationSignal signal = new CancellationSignal();
        BiometricPrompt prompt = new BiometricPrompt.Builder(this)
            .setTitle(getString(peer == null ? R.string.verify_only : R.string.verify))
            .setAllowedAuthenticators(AUTH).build();
        pending = signal;
        view.postDelayed(() -> {
            if (pending == signal) {
                pending = null;
                signal.cancel();
            }
        }, 90_000);
        try {
            prompt.authenticate(new BiometricPrompt.CryptoObject(operation), signal, getMainExecutor(),
                new BiometricPrompt.AuthenticationCallback() {
                    @Override public void onAuthenticationSucceeded(BiometricPrompt.AuthenticationResult result) {
                        if (pending != signal) return;
                        pending = null;
                        try {
                            if (!foreground || signal.isCanceled() || result.getCryptoObject() == null ||
                                result.getCryptoObject().getSignature() != operation || !HOME.equals(view.getUrl())) {
                                throw new SecurityException();
                            }
                            reply.send(peer == null ? keys.verifyOnly(operation, nonce) :
                                keys.finish(operation, nonce, peer));
                        } catch (Exception denied) { reply.send(null); }
                    }
                    @Override public void onAuthenticationError(int code, CharSequence message) {
                        if (pending == signal) pending = null;
                        reply.send(null);
                    }
                });
        } catch (RuntimeException refused) {
            pending = null;
            throw refused;
        }
    }

    @Override public void onConfigurationChanged(Configuration config) {
        super.onConfigurationChanged(config);
        // Reflow the existing page on display changes. A real stop still clears it.
        if (view != null) {
            findViewById(android.R.id.content).requestApplyInsets();
            view.invalidate();
        }
    }

    @Override protected void onNewIntent(Intent intent) {
        super.onNewIntent(intent);
        Login attempt = login;
        if (attempt == null || !Intent.ACTION_VIEW.equals(intent.getAction())) return;
        login = null;
        String uri = intent.getDataString();
        try {
            if (SystemClock.elapsedRealtime() >= attempt.expires() || uri == null || !uri.startsWith(RETURN) ||
                !uri.substring(RETURN.length()).matches("[a-zA-Z0-9_-]{43}")) throw new SecurityException();
            attempt.reply().send(new JSONObject().put("code", uri.substring(RETURN.length()))
                .put("verifier", attempt.verifier()));
        } catch (Exception denied) { attempt.reply().send(null); }
    }

    @Override protected void onStart() {
        super.onStart();
        foreground = true;
        if (view != null && reloadWhenVisible) {
            reloadWhenVisible = false;
            view.loadUrl(HOME);
        }
    }

    @Override protected void onResume() {
        super.onResume();
        if (login != null) {
            login.reply().send(null);
            login = null;
        }
    }

    @Override protected void onStop() {
        foreground = false;
        if (compatibility != null) compatibility.cancel();
        if (pending != null) pending.cancel();
        pending = null;
        if (view != null && login == null) {
            reloadWhenVisible = true;
            view.loadUrl("about:blank");
        }
        super.onStop();
    }

    @Override protected void onDestroy() {
        login = null;
        if (view != null) view.destroy();
        super.onDestroy();
    }
}
