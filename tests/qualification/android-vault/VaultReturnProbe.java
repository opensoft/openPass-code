package one.opensoft.openpass.vault.test;

import android.app.Activity;
import android.app.Instrumentation;
import android.app.UiAutomation;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.content.res.AssetManager;
import android.net.Uri;
import android.os.Build;
import android.os.Bundle;
import android.os.ParcelFileDescriptor;
import android.os.SystemClock;
import android.view.ViewGroup;
import android.view.MotionEvent;
import android.view.WindowInsets;
import android.view.WindowManager;
import android.webkit.WebResourceRequest;
import android.webkit.WebResourceResponse;
import android.webkit.WebView;
import android.webkit.WebViewClient;
import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.TimeUnit;

/** Offline, test-only instrumentation for the reserved vault.invalid build. */
public final class VaultReturnProbe extends Instrumentation {
    private static final String HOME = "https://vault.invalid/";
    private static final String START = HOME + "auth/android/start/";
    private static final String PLACEHOLDER = "android.app.Activity";
    private final ArrayBlockingQueue<String> launches = new ArrayBlockingQueue<>(4);
    // AndroidX constants mirrored here because the standalone test APK compiles against android.jar.
    private static final int VERIFICATION_FAILED = 2;
    private static final int VERIFICATION_TIMED_OUT = 3;
    private static final String AUTH_EXTRA = "androidx.browser.auth.extra.";
    private static final String FINISH = HOME + "auth/android/finish#";
    private static final String CODE = "r".repeat(43);
    private volatile boolean useAuthTab;
    private volatile int browserResult;
    private volatile String browserReturn;
    private final Bundle results = new Bundle();
    private Activity activity;
    private WebView view;
    private String stage = "startup";

    @Override public void onCreate(Bundle args) { super.onCreate(args); start(); }

    @Override public void onStart() {
        try {
            exercise();
            results.putString("result", "PASS");
            finish(Activity.RESULT_OK, results);
        } catch (Throwable failure) {
            results.putString("result", "FAILED at " + stage + " (" + failure.getClass().getSimpleName() + ")");
            finish(Activity.RESULT_CANCELED, results);
        }
    }

    private static void require(boolean expected) {
        if (!expected) throw new AssertionError();
    }

    private String js(String expression) throws Exception {
        ArrayBlockingQueue<String> response = new ArrayBlockingQueue<>(1);
        runOnMainSync(() -> view.evaluateJavascript(expression, result -> response.add(String.valueOf(result))));
        String value = response.poll(5, TimeUnit.SECONDS);
        require(value != null);
        return value;
    }

    private void until(String expression) throws Exception {
        long end = SystemClock.elapsedRealtime() + 12000;
        do {
            if ("true".equals(js(expression))) return;
            SystemClock.sleep(100);
        } while (SystemClock.elapsedRealtime() < end);
        throw new AssertionError();
    }

    private String startLogin() throws Exception {
        String action = stage;
        stage = action + " / awaiting foreground";
        // The first touch can give a newly opened WebView focus.
        until("!document.hidden");
        waitForIdleSync();
        tap("#sign-in-link");
        stage = action + " / awaiting browser";
        String url = launches.poll(5, TimeUnit.SECONDS);
        require(url != null && url.startsWith(START));
        if (!useAuthTab) {
            stage = action + " / awaiting background";
            until("document.hidden");
        }
        stage = action;
        String challenge = url.substring(START.length());
        require(challenge.matches("[a-zA-Z0-9_-]{43}"));
        return challenge;
    }

    private void deliver(String url) {
        Intent intent = url == null ? new Intent(Intent.ACTION_MAIN) : new Intent(Intent.ACTION_VIEW, Uri.parse(url));
        getTargetContext().startActivity(intent.setComponent(activity.getComponentName())
            .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK | Intent.FLAG_ACTIVITY_CLEAR_TOP));
    }

    private void installFixture() {
        ViewGroup content = activity.findViewById(android.R.id.content);
        view = (WebView) content.getChildAt(0);
        require(HOME.equals(view.getUrl()));
        require((activity.getWindow().getAttributes().flags & WindowManager.LayoutParams.FLAG_SECURE) != 0);
        require(!view.getSettings().getAllowFileAccess() && !view.getSettings().getAllowContentAccess());
        AssetManager assets = getContext().getAssets();
        WebViewClient original = view.getWebViewClient();
        view.stopLoading();
        view.setWebViewClient(new WebViewClient() {
            @Override public boolean shouldOverrideUrlLoading(WebView browser, WebResourceRequest request) {
                return original.shouldOverrideUrlLoading(browser, request);
            }
            @Override public WebResourceResponse shouldInterceptRequest(WebView browser, WebResourceRequest request) {
                String url = request.getUrl().toString();
                if (url.startsWith(HOME)) {
                    String file = url.equals(HOME) ? "index.html" : url.substring(HOME.length());
                    if (file.matches("(index|approval)\\.html|assets/[a-z0-9-]+\\.(mjs|js|css)")) {
                        String type = file.endsWith("html") ? "text/html" :
                            file.endsWith("css") ? "text/css" : "text/javascript";
                        try { return new WebResourceResponse(type, "utf-8", assets.open(file)); }
                        catch (IOException missing) { /* fail closed below */ }
                    }
                }
                return new WebResourceResponse("text/plain", "utf-8", 404, "Missing", null,
                    new ByteArrayInputStream(new byte[0]));
            }
        });
        view.loadUrl(HOME);
    }

    private void exercise() throws Exception {
        stage = "emulator guard";
        require(Build.HARDWARE.startsWith("ranchu"));
        String pkg = getTargetContext().getPackageName();
        require("one.opensoft.openpass.vault".equals(pkg));
        require("https://vault.invalid".equals(Class.forName(pkg + ".BuildConfig").getField("VAULT_ORIGIN").get(null)));
        require(!getTargetContext().getSystemService(android.app.KeyguardManager.class).isDeviceSecure());
        stage = "launch";
        activity = startActivitySync(new Intent(Intent.ACTION_MAIN)
            .setClassName(pkg, pkg + ".VaultActivity").addFlags(Intent.FLAG_ACTIVITY_NEW_TASK));
        stage = "root and window controls";
        runOnMainSync(() -> {
            try { installFixture(); }
            catch (RuntimeException | AssertionError unavailable) { view = null; }
        });
        require(view != null);
        stage = "real vault page";
        until("typeof window.openPassDevice === 'object' && !!document.querySelector('#sign-in:not([hidden])')");
        results.putString("webview", "secure window, restricted content and sign-in screen");
        // Replace only browser selection. Android still runs both activity lifecycles.
        addMonitor(new ActivityMonitor() {
            @Override public ActivityResult onStartActivity(Intent intent) {
                if (intent.getComponent() != null) return null;
                if (!Intent.ACTION_VIEW.equals(intent.getAction()) || !intent.hasCategory(Intent.CATEGORY_BROWSABLE))
                    return new ActivityResult(Activity.RESULT_CANCELED, null);
                String url = intent.getDataString();
                if (url == null || !url.startsWith(START) ||
                    !url.substring(START.length()).matches("[a-zA-Z0-9_-]{43}") ||
                    !intent.getBooleanExtra(AUTH_EXTRA + "LAUNCH_AUTH_TAB", false) ||
                    !"vault.invalid".equals(intent.getStringExtra(AUTH_EXTRA + "HTTPS_REDIRECT_HOST")) ||
                    !"/auth/android/finish".equals(intent.getStringExtra(AUTH_EXTRA + "HTTPS_REDIRECT_PATH")) ||
                    intent.hasExtra(AUTH_EXTRA + "REDIRECT_SCHEME")) {
                    return new ActivityResult(Activity.RESULT_CANCELED, null);
                }
                launches.offer(url);
                intent.setPackage(null);
                intent.setData(null);
                if (useAuthTab) {
                    view.evaluateJavascript("window.expectedChallenge='" + url.substring(START.length()) + "'", null);
                    intent.setClassName(getContext().getPackageName(), getContext().getPackageName() + ".AuthTabFixture")
                        .putExtra("fixtureResult", browserResult).putExtra("fixtureReturn", browserReturn);
                } else {
                    intent.setClassName(getContext().getPackageName(), PLACEHOLDER);
                }
                return null;
            }
        });
        checkReturns();
        checkFallback();
        checkPersonal();
        checkKeyboard("#passphrase", false);
        tap("#back-to-vaults");
        until("document.getElementById('locked').hidden && !document.getElementById('home-heading').hidden");
        checkBackgroundLock();
        openMenu();
        tap("#sign-out");
        until("!document.getElementById('sign-in').hidden && document.getElementById('locked').hidden && !sessionStorage.returned");
        until("document.querySelector('#current-vault').hidden && document.querySelector('#session-actions').hidden "
            + "&& ['account-name','profile-name','vault-account'].every(id => !document.getElementById(id).textContent)");
        results.putString("signout", "menu sign-out cleared the account and current vault");
        checkApproval();
    }

    // A disposable WebView has no native bridge. Its local fixture models the
    // returning phone separately from the real unsupported-hardware check.
    private void checkApproval() throws Exception {
        stage = "isolated approval page";
        WebView original = view;
        runOnMainSync(() -> {
            view = new WebView(activity);
            view.getSettings().setAllowFileAccess(false);
            view.getSettings().setAllowContentAccess(false);
            view.getSettings().setBlockNetworkLoads(true);
            view.getSettings().setJavaScriptEnabled(true);
            view.getSettings().setDomStorageEnabled(true);
            view.setWebViewClient(original.getWebViewClient());
            activity.setContentView(view);
            view.loadUrl(HOME + "approval.html");
        });
        try {
            until("window.approvalFixture && !document.hidden && !!document.querySelector('#ask-device:not([hidden])')");
            tap("#ask-device");
            until("document.activeElement.id === 'device-label'");
            stage = "wait for the device name keyboard";
            waitForStableLayout(true);
            js("document.getElementById('device-label').value = 'Returning phone'");
            tap("#device-enroll button");
            until("document.getElementById('pair-code').textContent.length === 12");
            stage = "wait for the device name keyboard to close";
            waitForStableLayout(false);
            tap("#pair-check");
            stage = "another registered phone cannot satisfy the request";
            until("document.getElementById('pair-status').textContent.includes('No approval found') "
                + "&& document.getElementById('device-unlock').hidden && !document.getElementById('locked').hidden");
            js("approvalFixture.approved = true; approvalFixture.before = approvalFixture.reads");
            tap("#pair-check");
            stage = "one tap recognizes approval and clears the request";
            until("document.getElementById('device-request').hidden && !document.getElementById('pair-code').textContent "
                + "&& document.getElementById('verification-detail').textContent === 'Device registered' "
                + "&& document.getElementById('verification-state').textContent === 'Not verified' "
                + "&& document.getElementById('verification-action').innerText === 'Verify device' "
                + "&& document.getElementById('verification-action').getClientRects().length > 0 "
                + "&& document.getElementById('device-unlock').getClientRects().length > 0");
            awaitFrame();
            stage = "verification in view before any further scroll";
            require("true".equals(js("document.activeElement.id === 'verification-action' "
                + "&& ['verification-detail', 'verification-action'].every(id => {"
                + "const r = document.getElementById(id).getBoundingClientRect();"
                + "return r.top >= 0 && r.bottom <= innerHeight; })")));
            stage = "approval alone cannot verify or unlock";
            require("true".equals(js("approvalFixture.reads === approvalFixture.before + 1 && !approvalFixture.unexpected "
                + "&& document.getElementById('current-state').innerText === 'Locked' "
                + "&& !document.getElementById('locked').hidden && document.getElementById('unlocked').hidden "
                + "&& !document.getElementById('items').childElementCount")));
            results.putString("approval", "synthetic approval recognized in one tap, unverified and locked");
        } finally {
            runOnMainSync(() -> {
                WebView simulation = view;
                view = original;
                activity.setContentView(original);
                simulation.destroy();
            });
        }
    }

    private String authAttempt(int result, String uri) throws Exception {
        useAuthTab = true;
        browserResult = result;
        browserReturn = uri;
        return startLogin();
    }

    private void expectDenied(String notice) throws Exception {
        String action = stage;
        stage = action + " / awaiting retry";
        until("!document.hidden && document.getElementById('status').textContent.length > 0"
            + " && !document.getElementById('sign-in-link').hasAttribute('aria-disabled') && !sessionStorage.returned");
        stage = action + " / checking notice";
        require("true".equals(js("document.getElementById('status').textContent.startsWith('" + notice + "')")));
        stage = action + " / no automatic retry";
        require("true".equals(js("!sessionStorage.attempts")));
        require(launches.isEmpty());
    }

    private void checkReturns() throws Exception {
        stage = "Auth Tab cancellation";
        String first = authAttempt(Activity.RESULT_CANCELED, FINISH + CODE);
        expectDenied("Sign-in cancelled.");
        stage = "Auth Tab domain verification failure";
        String second = authAttempt(VERIFICATION_FAILED, FINISH + CODE);
        expectDenied("The browser could not verify the openPass link.");
        require(!first.equals(second));
        stage = "Auth Tab domain verification timeout";
        authAttempt(VERIFICATION_TIMED_OUT, FINISH + CODE);
        expectDenied("The browser timed out verifying the openPass link.");
        stage = "wrong Auth Tab origin";
        authAttempt(Activity.RESULT_OK, "https://other.invalid/auth/android/finish#" + CODE);
        expectDenied("openPass could not confirm the sign-in response.");
        stage = "wrong Auth Tab path";
        authAttempt(Activity.RESULT_OK, HOME + "auth/android/return#" + CODE);
        expectDenied("openPass could not confirm the sign-in response.");
        stage = "unknown Auth Tab result";
        authAttempt(999, FINISH + CODE);
        expectDenied("openPass could not confirm the sign-in response.");
        stage = "fallback cancellation";
        useAuthTab = false;
        startLogin();
        deliver(null);
        expectDenied("Sign-in cancelled.");
        stage = "mismatched App Link";
        startLogin();
        deliver(HOME + "auth/android/other#" + CODE);
        expectDenied("openPass could not confirm the sign-in response.");
        results.putString("denied", "distinct notices, explicit retry and no redemption for cancelled flows,"
            + " failed or timed-out association and invalid returns");

        stage = "correct App Link fallback";
        String fallback = startLogin();
        js("window.expectedChallenge='" + fallback + "'");
        deliver(HOME + "auth/android/return#" + CODE);
        expectLockedReturn();
        results.putString("link", "legacy browser returned to the locked synthetic account");
        openMenu();
        tap("#sign-out");
        until("!document.getElementById('sign-in').hidden && !sessionStorage.returned");
        js("sessionStorage.removeItem('attempts')");

        stage = "direct Auth Tab completion";
        js("window.holdReturn = true");
        String challenge = authAttempt(Activity.RESULT_OK, FINISH + CODE);
        require(!challenge.equals(fallback) && !challenge.equals(first));
        stage = "repeat tap while sign-in is finishing";
        until("typeof window.finishReturn === 'function' && document.hasFocus()"
            + " && document.getElementById('sign-in-link').getAttribute('aria-disabled') === 'true'");
        tap("#sign-in-link");
        js("window.finishReturn()");
        expectLockedReturn();
        require(launches.isEmpty());
        results.putString("return", "one Auth Tab launch and redemption despite a repeat tap, bound to the initiating challenge");
    }

    private void expectLockedReturn() throws Exception {
        String channel = stage;
        stage = channel + " / waiting for redemption";
        until("sessionStorage.returned === 'yes'");
        stage = channel + " / checking locked vault";
        until("window.enumerated && !document.getElementById('home-heading').hidden && document.getElementById('locked').hidden && document.getElementById('unlocked').hidden");
        until("sessionStorage.attempts === '1' && document.getElementById('vault-account').textContent.includes('Jordan Lee')");
    }

    private void checkFallback() throws Exception {
        stage = "no local verification";
        until("document.getElementById('device-unlock').hidden && document.getElementById('ask-device').hidden "
            + "&& document.getElementById('device-hint').textContent.includes('unavailable') "
            + "&& document.getElementById('passphrase').value === '' && !document.getElementById('unlock').disabled");
        js("window.openPassDevice.addEventListener('message', e => { const v=JSON.parse(e.data); "
            + "if (v.request === 'fixture' && !v.value) window.declined = v.unavailable || 'other'; }); "
            + "window.openPassDevice.postMessage(JSON.stringify({action:'lookup', scope:'s'.repeat(43), request:'fixture'}))");
        boolean hardware = activity.getPackageManager().hasSystemFeature(
            PackageManager.FEATURE_HARDWARE_KEYSTORE, 100);
        until("window.declined === '" + (hardware ? "other" : "hardware") + "' "
            + "&& document.getElementById('device-unlock').hidden && document.getElementById('ask-device').hidden");
        if (!hardware) {
            until("document.getElementById('device-hint').textContent.includes('secure hardware')");
        }
        results.putString("fallback", "passphrase available, no device unlock or approval request");
    }

    private void awaitFrame() throws Exception {
        // Wait for the compositor to apply the last scroll or keyboard resize.
        ArrayBlockingQueue<Boolean> rendered = new ArrayBlockingQueue<>(1);
        runOnMainSync(() -> view.postVisualStateCallback(1, new WebView.VisualStateCallback() {
            @Override public void onComplete(long id) {
                view.postOnAnimation(() -> rendered.offer(true));
            }
        }));
        require(rendered.poll(5, TimeUnit.SECONDS) != null);
    }

    // Tap the visible control in the Android WebView. Calling click() on
    // a hidden menu item would also succeed if a user could never reach it.
    private void tap(String selector) throws Exception {
        tap(selector, true);
    }

    private void tap(String selector, boolean scroll) throws Exception {
        stage = "tap " + selector;
        String target = "document.querySelector('" + selector + "')";
        until(target + "?.getClientRects().length > 0");
        if (scroll) js(target + ".scrollIntoView({block:'nearest', inline:'nearest'})");
        stage += " / hit test";
        until("(() => {const el = " + target + ", r = el.getBoundingClientRect();"
            + "return !el.disabled && el.contains(document.elementFromPoint(r.x+r.width/2, r.y+r.height/2));})()");
        awaitFrame();
        stage = "dispatch " + selector;
        String[] center = js("(() => {const r = " + target + ".getBoundingClientRect();"
            + "return [(r.x+r.width/2)/innerWidth, (r.y+r.height/2)/innerHeight];})()")
            .replace("[", "").replace("]", "").split(",");
        float x = Float.parseFloat(center[0]);
        float y = Float.parseFloat(center[1]);
        require(x > 0 && x < 1 && y > 0 && y < 1);
        js("window.receivedTap = false; " + target
            + ".addEventListener('click', e => { window.receivedTap = e.isTrusted; }, {once:true})");
        runOnMainSync(() -> {
            long time = SystemClock.uptimeMillis();
            for (int action : new int[] { MotionEvent.ACTION_DOWN, MotionEvent.ACTION_UP }) {
                MotionEvent tap = MotionEvent.obtain(time, SystemClock.uptimeMillis(), action,
                    x * view.getWidth(), y * view.getHeight(), 0);
                try { require(view.dispatchTouchEvent(tap)); }
                finally { tap.recycle(); }
            }
        });
        stage = "visible click " + selector;
        until("window.receivedTap === true");
        stage = "after " + selector;
    }

    private void openMenu() throws Exception {
        tap("#account-button");
        until("document.querySelector('#account-button').getAttribute('aria-expanded') === 'true' "
            + "&& !document.querySelector('#account-panel').hidden");
        require("true".equals(js("Array.from(document.querySelector('#account-panel').children, "
            + "e => e.innerText.trim()).join('|') === 'Jordan Lee|Vaults|Offline Mode|Account|Sign out'")));
    }

    private void checkPersonal() throws Exception {
        stage = "locked Personal below device status";
        // Android WebView may report the same display edge as two slightly different CSS positions.
        until("document.querySelector('#verification-state').innerText === 'Not verified' "
            + "&& document.querySelector('#current-state').innerText === 'Locked' "
            + "&& document.querySelector('#verification').getBoundingClientRect().bottom "
            + "<= document.querySelector('#current-vault').getBoundingClientRect().top + 0.001");
        tap("#verification-help");
        until("document.querySelector('#verification-dialog').open "
            + "&& document.querySelector('#verification-explanation').innerText.length > 0");
        tap("#verification-close");
        until("!document.querySelector('#verification-dialog').open");
        openMenu();
        tap("#vaults-button");
        until("document.querySelector('#vaults-view').open && document.querySelector('#account-panel').hidden");
        require("true".equals(js("document.querySelectorAll('.vault-choice').length === 1 "
            + "&& document.querySelector('.vault-choice').innerText.includes('Personal') "
            + "&& !document.querySelector('.vault-choice').hasAttribute('aria-current') "
            + "&& !document.querySelector('.vault-add').disabled")));
        tap("#picker-add");
        until("document.querySelector('#add-vault-view').open && document.querySelector('#add-personal').hidden "
            + "&& !document.querySelector('#personal-added').hidden");
        tap("#add-vault-view .view-close");
        tap(".vault-choice");
        until("!document.querySelector('#vaults-view').open && !document.querySelector('#locked').hidden "
            + "&& document.querySelector('#unlocked').hidden && !document.querySelector('#items').childElementCount");
        openMenu();
        tap("#profile-button");
        until("document.querySelector('#profile-view').open && document.querySelector('#profile-name').innerText === 'Jordan Lee'");
        tap("#profile-view .view-close");
        until("!document.querySelector('#profile-view').open");
        results.putString("personal", "opened explanation, named account and Personal picker, selection stayed locked");
    }

    private void checkKeyboard(String selector, boolean submit) throws Exception {
        // Directly dispatched test touches can reach the WebView before Android
        // has restored window focus after a browser activity. Wait for real focus.
        stage = "window focus before keyboard " + selector;
        until("document.hasFocus() && !document.hidden");
        waitForIdleSync();
        int[] frame = new int[3]; // original height, IME height, space between WebView and IME
        runOnMainSync(() -> frame[0] = view.getHeight());
        tap(selector);
        until("document.activeElement.id === 'passphrase'");
        stage = "vault above keyboard " + selector;
        long end = SystemClock.elapsedRealtime() + 10000;
        do {
            runOnMainSync(() -> {
                int keyboard = view.getRootWindowInsets().getInsets(WindowInsets.Type.ime()).bottom;
                int[] position = new int[2];
                view.getLocationInWindow(position);
                frame[1] = keyboard;
                frame[2] = view.getRootView().getHeight() - keyboard - position[1] - view.getHeight();
            });
            if (frame[1] > 0 && frame[2] >= 0) break;
            SystemClock.sleep(100);
        } while (SystemClock.elapsedRealtime() < end);
        results.putString("layout", "keyboard height " + frame[1] + ", gap above keyboard " + frame[2]);
        if (frame[1] <= 0) {
            runOnMainSync(() -> results.putString("focus", "window " + view.hasWindowFocus()
                + " view " + view.hasFocus() + " attached " + view.isAttachedToWindow()
                + " served " + activity.getSystemService(android.view.inputmethod.InputMethodManager.class).isActive(view)));
        }
        require(frame[1] > 0 && frame[2] >= 0);
        stage = "input and Unlock visible together";
        until("document.activeElement.id === 'passphrase' && ['passphrase','unlock'].every(id => {"
            + "const rect = document.getElementById(id).getBoundingClientRect();"
            + "return rect.height > 0 && rect.width > 0 && rect.top >= visualViewport.offsetTop && "
            + "rect.bottom <= visualViewport.offsetTop + visualViewport.height; })");
        if (submit) unlockPersonal();
        stage = "restore vault height";
        if (!submit) runOnMainSync(() -> view.getWindowInsetsController().hide(WindowInsets.Type.ime()));
        end = SystemClock.elapsedRealtime() + 5000;
        boolean[] restored = new boolean[1];
        do {
            runOnMainSync(() -> restored[0] = view.getHeight() == frame[0]
                && !view.getRootWindowInsets().isVisible(WindowInsets.Type.ime()));
            if (restored[0]) break;
            SystemClock.sleep(100);
        } while (SystemClock.elapsedRealtime() < end);
        require(restored[0]);
        until("visualViewport.height >= innerHeight - 1 && Math.abs(innerHeight * devicePixelRatio - " + frame[0] + ") < 3");
        results.putString(submit ? "keyboardPadlock" : "keyboard", "passphrase and Unlock visible with keyboard, full height restored");
    }

    private void waitForDisplayChange(int oldWidth) throws Exception {
        stage += " / resize";
        until("innerWidth !== " + oldWidth);
        waitForIdleSync();
        stage += " / same activity";
        require(!activity.isDestroyed() && !activity.isFinishing());
        stage += " / visible item";
        until("window.displayMarker === true && !document.hidden && !document.getElementById('unlocked').hidden "
            + "&& document.getElementById('items').textContent.includes('Synthetic example')");
    }

    private String deviceState(String command) throws IOException {
        try (var input = new ParcelFileDescriptor.AutoCloseInputStream(
                getUiAutomation().executeShellCommand("cmd device_state " + command))) {
            return new String(input.readAllBytes(), StandardCharsets.UTF_8);
        }
    }

    // Some Android fold profiles sleep the inner display before showing the cover.
    // Only an observed hidden page may take the locked path. Check the state in
    // the visibility event, before the page can resume or request another key.
    private void watchHandoff() throws Exception {
        js("window.hiddenDuringFold = false; window.clearedDuringFold = true; "
            + "window.recordFold = () => { if (document.hidden) { hiddenDuringFold = true; "
            + "clearedDuringFold &&= document.getElementById('locked').hidden && !document.getElementById('home-heading').hidden "
            + "&& document.getElementById('unlocked').hidden && !document.getElementById('items').childElementCount "
            + "&& !document.getElementById('protected-fields').childElementCount && !document.getElementById('passphrase').value; }};"
            + "document.addEventListener('visibilitychange', recordFold)");
    }

    private void waitForStableLayout(boolean keyboardVisible) throws Exception {
        // The keyboard and foldable displays both change the usable viewport.
        // Wait until Android and the WebView agree before measuring tap targets.
        long end = SystemClock.elapsedRealtime() + 5000;
        int previous = -1;
        int matches = 0;
        while (SystemClock.elapsedRealtime() < end) {
            awaitFrame();
            int[] height = new int[1];
            runOnMainSync(() -> {
                if (view.getRootWindowInsets().isVisible(WindowInsets.Type.ime()) == keyboardVisible) {
                    height[0] = view.getHeight();
                }
            });
            boolean ready = height[0] > 0 && "true".equals(
                js("Math.abs(innerHeight * devicePixelRatio - " + height[0] + ") < 3"));
            matches = ready && previous == height[0] ? matches + 1 : 0;
            if (matches >= 3) return;
            previous = height[0];
            SystemClock.sleep(100);
        }
        throw new AssertionError();
    }

    private void checkHandoff(int oldWidth, String direction) throws Exception {
        until("window.displayMarker === true && !document.hidden && innerWidth !== " + oldWidth);
        waitForStableLayout(false);
        require(!activity.isDestroyed() && !activity.isFinishing());
        js("document.removeEventListener('visibilitychange', recordFold)");
        if ("true".equals(js("window.hiddenDuringFold"))) {
            stage = direction + " / lock on hidden display";
            require("true".equals(js("window.clearedDuringFold && document.getElementById('locked').hidden && !document.getElementById('home-heading').hidden "
                + "&& document.getElementById('unlocked').hidden && !document.getElementById('items').childElementCount")));
            checkKeyboard("#unlock-current", true);
            results.putString(direction, "hidden display locked immediately, fresh passphrase reopened Personal");
        } else {
            results.putString(direction, "continuous handoff kept Personal open");
        }
        waitForDisplayChange(oldWidth);
    }

    private void checkDisplayChanges() throws Exception {
        stage = "rotate unlocked vault";
        js("window.displayMarker = true");
        int width = Integer.parseInt(js("innerWidth"));
        int rotation = activity.getDisplay().getRotation();
        try {
            require(getUiAutomation().setRotation((rotation + 1) % 4));
            waitForDisplayChange(width);
            stage = "rotate back";
            int turned = Integer.parseInt(js("innerWidth"));
            require(getUiAutomation().setRotation(rotation));
            waitForDisplayChange(turned);
        } finally {
            getUiAutomation().setRotation(UiAutomation.ROTATION_UNFREEZE);
        }
        results.putString("rotation", "same unlocked page after rotating both ways");
        if (!getTargetContext().getPackageManager().hasSystemFeature(PackageManager.FEATURE_SENSOR_HINGE_ANGLE)) return;

        // The emulator guard also checks the app origin and that no user lock is set.
        stage = "check open foldable emulator";
        require(deviceState("state").contains("name='OPENED'"));
        require(deviceState("print-states").contains("identifier=0, name='CLOSED'"));
        stage = "fold to outer display";
        int openWidth = Integer.parseInt(js("innerWidth"));
        int foldedWidth;
        // Request a continuous handoff. Some Android images still hide the page.
        runOnMainSync(() -> activity.getWindow().addFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON));
        waitForIdleSync();
        try {
            watchHandoff();
            deviceState("state 0");
            checkHandoff(openWidth, "fold");
            require(deviceState("state").contains("name='CLOSED'"));
            foldedWidth = Integer.parseInt(js("innerWidth"));
            watchHandoff();
        } finally {
            try {
                deviceState("state reset");
            } finally {
                runOnMainSync(() -> activity.getWindow().clearFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON));
            }
        }
        stage = "unfold to inner display";
        checkHandoff(foldedWidth, "unfold");
        until("innerWidth === " + openWidth);
    }

    private void unlockPersonal() throws Exception {
        js("window.fillFixture()");
        until("document.querySelector('#passphrase').value.length > 0 && !document.querySelector('#unlock').disabled");
        // Submit while the keyboard is still open, without scrolling the button into view.
        runOnMainSync(() -> require(view.getRootWindowInsets().isVisible(WindowInsets.Type.ime())));
        tap("#unlock", false);
        stage = "unlocked content";
        until("!document.getElementById('unlocked').hidden && document.getElementById('items').textContent.includes('Synthetic example')");
        // Focusing Search here makes Android reopen the keyboard and scroll Lock off screen.
        stage = "Personal focus after unlock";
        require("true".equals(js("document.activeElement.id === 'choose-vault'")));
        stage = "separate lock and device status";
        until("document.querySelector('#current-state').innerText === 'Unlocked' "
            + "&& document.querySelector('#verification-state').innerText === 'Not verified'");
    }

    private void checkBackgroundLock() throws Exception {
        checkKeyboard("#unlock-current", true);
        results.putString("unlocked", "Personal opened with the keyboard visible");
        tap("#lock", false);
        until("document.querySelector('#current-state').innerText === 'Locked' && document.querySelector('#unlocked').hidden "
            + "&& !document.querySelector('#items').childElementCount && !document.querySelector('#passphrase').value");
        results.putString("manual", "manual lock cleared Personal");
        checkKeyboard("#unlock-current", true);
        results.putString("padlock", "passphrase reopened Personal after manual lock without device verification");
        checkDisplayChanges();
        stage = "pause after unlock";
        runOnMainSync(() -> activity.startActivity(new Intent().setClassName(getContext().getPackageName(), PLACEHOLDER)));
        until("location.href === 'about:blank' && !document.getElementById('items')");
        stage = "return after unlock";
        deliver(null);
        until("window.enumerated && !document.hidden && document.getElementById('locked').hidden && !document.getElementById('home-heading').hidden "
            + "&& document.getElementById('unlocked').hidden && !document.getElementById('items').childElementCount "
            + "&& !document.getElementById('passphrase').value");
        results.putString("lifecycle", "decrypted a synthetic item summary, cleared page in background and returned locked");
    }
}
