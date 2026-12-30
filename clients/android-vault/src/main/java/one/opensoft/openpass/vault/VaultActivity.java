package one.opensoft.openpass.vault;

import android.Manifest;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.content.res.Configuration;
import android.graphics.Insets;
import android.hardware.biometrics.BiometricManager;
import android.hardware.biometrics.BiometricPrompt;
import android.net.Uri;
import android.os.BadParcelableException;
import android.os.Build;
import android.os.Bundle;
import android.provider.Settings;
import android.os.CancellationSignal;
import android.os.SystemClock;
import android.view.WindowInsets;
import android.view.WindowManager;
import android.webkit.WebResourceRequest;
import android.webkit.WebSettings;
import android.webkit.WebView;
import android.webkit.WebViewClient;
import android.widget.TextView;
import androidx.activity.ComponentActivity;
import androidx.activity.result.ActivityResultLauncher;
import androidx.activity.result.contract.ActivityResultContracts;
import androidx.browser.auth.AuthTabIntent;
import androidx.browser.customtabs.CustomTabsClient;
import androidx.core.view.WindowCompat;
import androidx.webkit.JavaScriptReplyProxy;
import androidx.webkit.WebViewCompat;
import androidx.webkit.WebViewFeature;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.security.Signature;
import java.util.List;
import java.util.Set;
import org.json.JSONObject;

public final class VaultActivity extends ComponentActivity {
    private static final String ORIGIN = BuildConfig.VAULT_ORIGIN;
    private static final String HOME = ORIGIN + "/";
    private final ActivityResultLauncher<Intent> authTab =
        AuthTabIntent.registerActivityResultLauncher(this, this::onAuthResult);
    private static final int AUTH = BiometricManager.Authenticators.BIOMETRIC_STRONG |
        BiometricManager.Authenticators.DEVICE_CREDENTIAL;
    // Android 12 can run on a device upgraded from a pre-KeyMint release.
    private static final int KEYSTORE_ECDH_VERSION = 100;
    private WebView view;
    private CancellationSignal pending;
    private CompatibilityFlow compatibility;
    private Login login;
    private Reply noticePermissionReply;
    private final Runnable expireLogin = () -> failLogin("expired");
    private boolean foreground;
    private boolean reloadWhenVisible;
    private boolean reviewNoticePending;
    private static boolean reviewRequested(Intent intent) {
        if (intent == null) return false;
        try { return intent.getBooleanExtra(IncidentNoticeContract.REVIEW_EXTRA, false); }
        catch (BadParcelableException | ClassCastException malformed) { return false; }
    }

    private static boolean vaultEntry(String url) {
        return IncidentNoticeContract.isVaultEntry(HOME, url);
    }

    private String nextEntryUrl() {
        String url = reviewNoticePending ? IncidentNoticeContract.reviewUrl(HOME) : HOME;
        reviewNoticePending = false;
        return url;
    }
    private final ActivityResultLauncher<String> noticePermission = registerForActivityResult(
        new ActivityResultContracts.RequestPermission(), granted -> {
            Reply reply = noticePermissionReply;
            noticePermissionReply = null;
            if (reply == null || !foreground || view == null || !vaultEntry(view.getUrl())) return;
            try { reply.send(new JSONObject().put("permission",
                granted && IncidentNotices.enabled(this) ? "granted" : "denied")); }
            catch (Exception ignored) { reply.send(null); }
        });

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
    private record Login(String verifier, long expires, Reply reply, boolean allowAppLink) {}

    @Override protected void onCreate(Bundle state) {
        super.onCreate(state);
        reviewNoticePending = reviewRequested(getIntent());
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
                            vaultEntry(browser.getUrl()) && request.isForMainFrame() &&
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
            installBridge("openPassDevice", false);
            installBridge("openPassAccount", true);
            installNoticeBridge();
        }
        setContentView(view);
        // Resize the WebView itself so focused controls can scroll above the keyboard.
        findViewById(android.R.id.content).setOnApplyWindowInsetsListener((parent, insets) -> {
            int types = WindowInsets.Type.systemBars() | WindowInsets.Type.displayCutout() | WindowInsets.Type.ime();
            Insets safe = insets.getInsets(types);
            parent.setPadding(safe.left, safe.top, safe.right, safe.bottom);
            return new WindowInsets.Builder(insets).setInsets(types, Insets.NONE).build();
        });
        view.loadUrl(nextEntryUrl());
    }

    // Vault decryption runs in same-origin JS modules. No file access, injected JS
    // interfaces, HTTP fallback, provider pages or arbitrary navigation.
    @android.annotation.SuppressLint("SetJavaScriptEnabled")
    private static void enableVaultModules(WebSettings settings) {
        settings.setJavaScriptEnabled(true);
    }

    private void installBridge(String name, boolean account) {
        if (!WebViewFeature.isFeatureSupported(WebViewFeature.WEB_MESSAGE_LISTENER)) return;
        WebViewCompat.addWebMessageListener(view, name, Set.of(ORIGIN),
            (browser, message, source, main, target) -> {
                if (!foreground || !main || !vaultEntry(browser.getUrl())) return;
                if (!ORIGIN.equals(source.toString()) && !vaultEntry(source.toString())) return;
                handle(message.getData(), target, account);
            });
    }

    private void installNoticeBridge() {
        WebViewCompat.addWebMessageListener(view, "openPassNotice", Set.of(ORIGIN),
            (browser, message, source, main, target) -> {
                if (!foreground || !main || !vaultEntry(browser.getUrl())) return;
                if (!ORIGIN.equals(source.toString()) && !vaultEntry(source.toString())) return;
                handleNotice(message.getData(), target);
            });
    }

    private void handleNotice(String input, JavaScriptReplyProxy target) {
        Reply reply = null;
        try {
            if (input == null || input.length() > 256) return;
            JSONObject request = new JSONObject(input);
            reply = new Reply(request.getString("request"), target);
            String action = request.getString("action");
            if (noticePermissionReply != null) throw new SecurityException();
            if ("target".equals(action) && request.length() == 2) {
                reply.send(new JSONObject().put("target", IncidentNotices.targetId(this)));
                return;
            }
            if ("permission".equals(action) && request.length() == 2) {
                if (Build.VERSION.SDK_INT >= 33 &&
                        checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED) {
                    noticePermissionReply = reply;
                    noticePermission.launch(Manifest.permission.POST_NOTIFICATIONS);
                } else reply.send(new JSONObject().put("permission",
                    IncidentNotices.enabled(this) ? "granted" : "denied"));
                return;
            }
            if ("status".equals(action) && request.length() == 2) {
                boolean granted = (Build.VERSION.SDK_INT < 33 ||
                    checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) == PackageManager.PERMISSION_GRANTED) &&
                    IncidentNotices.enabled(this);
                reply.send(new JSONObject().put("permission", granted ? "granted" : "denied"));
                return;
            }
            if ("show".equals(action) && request.length() == 3 &&
                    (Build.VERSION.SDK_INT < 33 ||
                    checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) == PackageManager.PERMISSION_GRANTED)) {
                reply.send(IncidentNotices.show(this, request.getString("token")));
                return;
            }
            throw new SecurityException();
        } catch (Exception unavailable) {
            if (reply != null) reply.send(null);
        }
    }

    // Only the account registration dialog requests this display suggestion.
    // The signed account key identifies the phone even when names coincide.
    private String suggestedDeviceName() {
        try {
            String name = Settings.Global.getString(getContentResolver(), Settings.Global.DEVICE_NAME);
            if (name != null && !name.trim().isEmpty()) return name;
        } catch (SecurityException ignored) {
            // A managed device may restrict access to the user-chosen name.
        }
        return Build.MODEL;
    }

    private void handle(String input, JavaScriptReplyProxy target, boolean account) {
        Reply reply = null;
        try {
            if (input == null || input.length() > 2048) return;
            JSONObject request = new JSONObject(input);
            reply = new Reply(request.getString("request"), target);
            String action = request.getString("action");
            if (pending != null || compatibility != null || login != null) throw new SecurityException();
            if (account && "suggestName".equals(action)) {
                reply.send(new JSONObject().put("name", suggestedDeviceName()));
                return;
            }
            if (!account && "login".equals(action)) {
                byte[] bytes = new byte[32];
                new SecureRandom().nextBytes(bytes);
                String verifier = DeviceKeys.encode(bytes);
                String challenge = DeviceKeys.encode(MessageDigest.getInstance("SHA-256")
                    .digest(verifier.getBytes(StandardCharsets.US_ASCII)));
                startLogin(verifier, challenge, reply);
                return;
            }
            boolean standard = getPackageManager().hasSystemFeature(
                PackageManager.FEATURE_HARDWARE_KEYSTORE, KEYSTORE_ECDH_VERSION);
            String scope = request.getString("scope");
            boolean hasCompat = getSharedPreferences("openpass-compat-v1", MODE_PRIVATE).contains(scope);
            if (account && !Set.of("lookup", "create", "verifyOnly").contains(action)) throw new SecurityException();
            if (account && !getPackageManager().hasSystemFeature(PackageManager.FEATURE_HARDWARE_KEYSTORE, 40)) {
                reply.send(null, "hardware");
                return;
            }
            if (!account && (hasCompat || (!standard && !"forget".equals(action)))) {
                // Never downgrade on a failed standard operation or replace an existing binding.
                if (!"forget".equals(action) && !getPackageManager().hasSystemFeature(
                        PackageManager.FEATURE_HARDWARE_KEYSTORE, 40)) {
                    reply.send(null, "hardware");
                    return;
                }
                CompatibilityKeys compatKeys = new CompatibilityKeys(this, scope);
                Reply current = reply;
                compatibility = new CompatibilityFlow(this, () -> foreground && vaultEntry(view.getUrl()),
                    compatKeys, value -> {
                        compatibility = null;
                        if (foreground && vaultEntry(view.getUrl())) current.send(value);
                    });
                compatibility.start(action, request);
                return;
            }
            int allowed = account && !standard ? BiometricManager.Authenticators.BIOMETRIC_STRONG : AUTH;
            if (getSystemService(BiometricManager.class).canAuthenticate(allowed) != BiometricManager.BIOMETRIC_SUCCESS) {
                throw new SecurityException();
            }
            DeviceKeys keys = new DeviceKeys(this, scope, account, allowed != AUTH);
            switch (action) {
                case "lookup" -> reply.send(keys.lookup().put("verifyOnly", true));
                case "verifyOnly" -> {
                    keys.check(request.getString("id"));
                    verify(keys, request.getString("nonce"), null, reply, allowed, account);
                }
                case "create" -> reply.send(keys.create());
                case "verify" -> {
                    keys.check(request.getString("id"));
                    verify(keys, request.getString("nonce"), request.getString("peer"), reply, AUTH, false);
                }
                case "forget" -> {
                    keys.forget(request.getString("id"));
                    reply.send(new JSONObject());
                }
                default -> reply.send(null);
            }
        } catch (Exception unavailable) {
            if (login != null && login.reply() == reply) failLogin("browser");
            else if (reply != null) reply.send(null);
        }
    }

    private void verify(DeviceKeys keys, String nonce, String peer, Reply reply,
                        int allowed, boolean account) throws Exception {
        Signature operation = keys.begin();
        CancellationSignal signal = new CancellationSignal();
        int title = account ? R.string.account_verify : (peer == null ? R.string.verify_only : R.string.verify);
        BiometricPrompt.Builder builder = new BiometricPrompt.Builder(this)
            .setTitle(getString(title)).setAllowedAuthenticators(allowed);
        if (allowed != AUTH) builder.setNegativeButton(getString(android.R.string.cancel), getMainExecutor(),
            (dialog, which) -> {
                if (pending != signal) return;
                pending = null;
                reply.send(null);
            });
        BiometricPrompt prompt = builder.build();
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
                                result.getCryptoObject().getSignature() != operation || !vaultEntry(view.getUrl())) {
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

    private void startLogin(String verifier, String challenge, Reply reply) {
        // Keep the user's default Custom Tabs browser. When Android would show
        // a chooser, prefer a known provider instead of picking the first handler.
        String provider = CustomTabsClient.getPackageName(this, List.of(
            "com.android.chrome", "com.sec.android.app.sbrowser"));
        boolean supportsAuth = provider != null && CustomTabsClient.isAuthTabSupported(this, provider);
        Login attempt = new Login(verifier, SystemClock.elapsedRealtime() + SignInReturn.TIMEOUT_MS,
            reply, !supportsAuth);
        login = attempt;
        // Don't keep a stalled browser request after the page's bridge timeout.
        view.postDelayed(expireLogin, SignInReturn.TIMEOUT_MS);
        AuthTabIntent tab = new AuthTabIntent.Builder().build();
        tab.intent.addCategory(Intent.CATEGORY_BROWSABLE);
        if (provider != null) tab.intent.setPackage(provider);
        // Capture the existing HTTPS finish redirect, before the browser
        // renders the manual "Continue" page. The server still verifies PKCE.
        tab.launch(authTab, Uri.parse(ORIGIN + "/auth/android/start/" + challenge),
            Uri.parse(ORIGIN).getHost(), SignInReturn.FINISH);
    }

    private void onAuthResult(AuthTabIntent.AuthResult result) {
        // Closing a fallback Custom Tab for an App Link can deliver
        // RESULT_CANCELED before onNewIntent. Let the link arrive before
        // onResume decides whether the fallback really was abandoned.
        if (login == null) return;
        switch (result.resultCode) {
            case AuthTabIntent.RESULT_CANCELED -> {
                if (!login.allowAppLink()) failLogin("cancelled");
            }
            case AuthTabIntent.RESULT_VERIFICATION_FAILED -> failLogin("link");
            case AuthTabIntent.RESULT_VERIFICATION_TIMED_OUT -> failLogin("link-timeout");
            case AuthTabIntent.RESULT_OK -> finishLogin(
                result.resultUri == null ? null : result.resultUri.toString(), false);
            case AuthTabIntent.RESULT_UNKNOWN_CODE -> failLogin("response");
        }
    }

    @Override protected void onNewIntent(Intent intent) {
        super.onNewIntent(intent);
        if (reviewRequested(intent)) {
            if (login != null) failLogin("cancelled");
            reviewNoticePending = true;
            if (view != null && foreground) view.loadUrl(nextEntryUrl());
            return;
        }
        // Only the Custom Tabs fallback can use the existing verified App Link.
        // An unrelated intent must not replace a pending Auth Tab result.
        if (login != null && login.allowAppLink() && Intent.ACTION_VIEW.equals(intent.getAction())) {
            finishLogin(intent.getDataString(), true);
        }
    }

    private Login takeLogin() {
        Login attempt = login;
        login = null;
        if (view != null) view.removeCallbacks(expireLogin);
        return attempt;
    }

    // Only fixed status names cross the bridge. Never expose a failed redirect.
    private void failLogin(String reason) {
        Login attempt = takeLogin();
        if (attempt != null) attempt.reply().send(null, reason);
    }

    private void finishLogin(String uri, boolean viaAppLink) {
        Login attempt = takeLogin();
        if (attempt == null) return;
        try {
            long now = SystemClock.elapsedRealtime();
            String code = SignInReturn.code(ORIGIN, uri, viaAppLink, attempt.expires(), now);
            if (code == null || view == null || !vaultEntry(view.getUrl()) || isFinishing()) {
                attempt.reply().send(null, now >= attempt.expires() ? "expired" : "response");
                return;
            }
            attempt.reply().send(new JSONObject().put("code", code).put("verifier", attempt.verifier()));
        } catch (Exception denied) { attempt.reply().send(null, "response"); }
    }

    @Override protected void onStart() {
        super.onStart();
        foreground = true;
        if (view != null && reloadWhenVisible) {
            reloadWhenVisible = false;
            view.loadUrl(nextEntryUrl());
        } else if (view != null && reviewNoticePending) {
            view.loadUrl(nextEntryUrl());
        }
    }

    @Override protected void onResume() {
        super.onResume();
        if (login != null && login.allowAppLink()) failLogin("cancelled");
    }

    @Override protected void onStop() {
        foreground = false;
        Reply interruptedNotice = noticePermissionReply;
        noticePermissionReply = null;
        if (interruptedNotice != null) interruptedNotice.send(null);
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
        if (view != null) {
            view.removeCallbacks(expireLogin);
            view.destroy();
        }
        super.onDestroy();
    }
}
