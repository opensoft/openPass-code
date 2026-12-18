package one.opensoft.openpass.vault;

import android.app.Activity;
import android.app.AlertDialog;
import android.hardware.biometrics.BiometricManager;
import android.hardware.biometrics.BiometricPrompt;
import android.os.CancellationSignal;
import android.os.SystemClock;
import android.view.WindowManager;
import java.security.Signature;
import java.util.function.BooleanSupplier;
import java.util.function.Consumer;
import javax.crypto.Cipher;
import org.json.JSONObject;

/** One foreground operation. No local response authorizes release of a vault envelope. */
final class CompatibilityFlow {
    private static final int STRONG = BiometricManager.Authenticators.BIOMETRIC_STRONG;
    private final Activity activity;
    private final BooleanSupplier inVault;
    private final CompatibilityKeys keys;
    private final Consumer<JSONObject> result;
    private final long deadline = SystemClock.elapsedRealtime() + 80_000;
    private final Runnable expire = () -> finish(null);
    private CancellationSignal pending;
    private AlertDialog consent;
    private boolean creating;
    private boolean ended;

    CompatibilityFlow(Activity activity, BooleanSupplier inVault, CompatibilityKeys keys, Consumer<JSONObject> result) {
        this.activity = activity;
        this.inVault = inVault;
        this.keys = keys;
        this.result = result;
    }

    void cancel() { finish(null); }

    private boolean valid() {
        return !ended && SystemClock.elapsedRealtime() < deadline && inVault.getAsBoolean()
            && !activity.isFinishing() && !activity.isDestroyed();
    }

    private void finish(JSONObject value) {
        if (ended) return;
        boolean allowed = valid();
        ended = true;
        activity.getWindow().getDecorView().removeCallbacks(expire);
        if (pending != null) pending.cancel();
        if (consent != null) consent.dismiss();
        if (creating && value == null) {
            try { keys.discardUnregistered(); } catch (Exception ignored) { /* no registration, retry on next creation */ }
        }
        result.accept(allowed ? value : null);
    }

    void start(String action, JSONObject request) {
        activity.getWindow().getDecorView().postDelayed(expire, 80_000);
        try {
            if (!valid()) throw new SecurityException();
            if ("forget".equals(action)) {
                keys.forget(request.getString("id"));
                finish(new JSONObject());
                return;
            }
            if (activity.getSystemService(BiometricManager.class).canAuthenticate(STRONG)
                    != BiometricManager.BIOMETRIC_SUCCESS) throw new SecurityException();
            switch (action) {
                case "lookup" -> finish(keys.lookup().put("verifyOnly", true));
                case "create" -> {
                    if (keys.exists()) finish(keys.lookup());
                    else confirm();
                }
                case "verifyOnly" -> prove(request.getString("id"), request.getString("nonce"), null);
                case "verify" -> prove(request.getString("id"), request.getString("nonce"), request.getString("peer"));
                default -> finish(null);
            }
        } catch (Exception denied) { finish(null); }
    }

    private void confirm() {
        consent = new AlertDialog.Builder(activity)
            .setTitle(R.string.compat_title).setMessage(R.string.compat_consent)
            .setOnCancelListener(d -> finish(null))
            .setNegativeButton(android.R.string.cancel, (d, which) -> finish(null))
            .setPositiveButton(R.string.compat_continue, (d, which) -> {
                try {
                    if (!valid() || creating) throw new SecurityException();
                    creating = true;
                    Cipher seal = keys.beginCreation();
                    prompt(new BiometricPrompt.CryptoObject(seal), R.string.compat_setup,
                        () -> finish(keys.create(seal)));
                } catch (Exception denied) { finish(null); }
            }).create();
        consent.getWindow().addFlags(WindowManager.LayoutParams.FLAG_SECURE);
        consent.getWindow().getDecorView().setFilterTouchesWhenObscured(true);
        consent.show();
    }

    private void prove(String id, String nonce, String peer) throws Exception {
        if (!nonce.matches("[a-zA-Z0-9_-]{43}") ||
            (peer != null && !peer.matches("[a-zA-Z0-9_-]{87}"))) throw new SecurityException();
        Signature sign = keys.beginProof(id);
        prompt(new BiometricPrompt.CryptoObject(sign), peer == null ? R.string.verify_only : R.string.compat_sign, () -> {
            String proof = CompatibilityKeys.sign(sign, nonce, peer == null);
            if (peer == null) {
                finish(new JSONObject().put("proof", proof));
                return;
            }
            // Never send a partial proof to the page when the second prompt fails or is cancelled.
            Cipher decrypt = keys.beginExchange(id);
            prompt(new BiometricPrompt.CryptoObject(decrypt), R.string.compat_open,
                () -> finish(keys.finish(id, peer, proof, decrypt)));
        });
    }

    private interface Approved { void run() throws Exception; }

    private void prompt(BiometricPrompt.CryptoObject crypto, int title, Approved approved) {
        if (!valid() || pending != null) throw new SecurityException();
        CancellationSignal signal = new CancellationSignal();
        pending = signal;
        BiometricPrompt prompt = new BiometricPrompt.Builder(activity)
            .setTitle(activity.getString(title)).setAllowedAuthenticators(STRONG)
            .setNegativeButton(activity.getString(android.R.string.cancel), activity.getMainExecutor(),
                    (d, which) -> { if (pending == signal) finish(null); }).build();
        prompt.authenticate(crypto, signal, activity.getMainExecutor(), new BiometricPrompt.AuthenticationCallback() {
            @Override public void onAuthenticationError(int error, CharSequence message) {
                if (pending == signal) finish(null);
            }
            @Override public void onAuthenticationSucceeded(BiometricPrompt.AuthenticationResult auth) {
                if (pending != signal || ended) return;
                pending = null;
                try {
                    if (!valid() || signal.isCanceled() ||
                        auth.getAuthenticationType() != BiometricPrompt.AUTHENTICATION_RESULT_TYPE_BIOMETRIC ||
                        auth.getCryptoObject() == null || auth.getCryptoObject().getCipher() != crypto.getCipher() ||
                        auth.getCryptoObject().getSignature() != crypto.getSignature()) throw new SecurityException();
                    approved.run();
                } catch (Exception denied) { finish(null); }
            }
        });
    }
}
