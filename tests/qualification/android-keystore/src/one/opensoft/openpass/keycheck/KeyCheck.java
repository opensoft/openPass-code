package one.opensoft.openpass.keycheck;

import android.app.Activity;
import android.app.AlertDialog;
import android.content.ActivityNotFoundException;
import android.content.Intent;
import android.content.Context;
import android.content.pm.FeatureInfo;
import android.content.pm.PackageManager;
import android.content.res.Configuration;
import android.hardware.biometrics.BiometricManager;
import android.hardware.biometrics.BiometricPrompt;
import android.hardware.biometrics.BiometricPrompt.CryptoObject;
import android.os.Build;
import android.os.Bundle;
import android.os.CancellationSignal;
import android.view.WindowInsetsController;
import android.widget.Toast;

import java.io.IOException;
import java.util.function.Consumer;
import java.util.concurrent.Callable;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

import one.opensoft.openpass.keycheck.CheckReport.Protection;
import one.opensoft.openpass.keycheck.CheckReport.Step;
import one.opensoft.openpass.keycheck.QualificationStore.Method;

public final class KeyCheck extends Activity {
    private static final int STRONG = BiometricManager.Authenticators.BIOMETRIC_STRONG;
    private static final ExecutorService WORK = Executors.newSingleThreadExecutor();
    private final Sample sample = new Sample();
    private CheckView screen;
    private CheckReport report;
    // Only a newly completed run can request the return animation.
    private static final CheckReport.ReturnHint hint = new CheckReport.ReturnHint();

    private static Method method(Context context) {
        PackageManager pm = context.getPackageManager();
        if (pm.hasSystemFeature(PackageManager.FEATURE_HARDWARE_KEYSTORE, 100)) return Method.NATIVE;
        return pm.hasSystemFeature(PackageManager.FEATURE_HARDWARE_KEYSTORE, 40)
            ? Method.COMPATIBILITY : Method.UNSUPPORTED;
    }

    private static QualificationStore store(Context context) throws IOException {
        java.io.File directory = context.getNoBackupFilesDir();
        if (directory == null) throw new IOException();
        return new QualificationStore(directory, method(context));
    }

    // The report screen always describes this run, never a previously saved success.
    static String localStatus() { return hint.status(); }

    public static void readLocalStatus(Context context, Consumer<String> receive) {
        Context app = context.getApplicationContext();
        WORK.execute(() -> {
            boolean passed = false;
            try { passed = store(app).passed(); }
            catch (IOException | SecurityException unavailable) { /* No durable result. */ }
            String restored = passed ? "qualified" : "unchecked";
            app.getMainExecutor().execute(() ->
                receive.accept("unchecked".equals(hint.status()) ? restored : hint.status()));
        });
    }

    public static boolean takeHighlight() { return hint.takeHighlight(); }
    private AlertDialog notice;
    private CancellationSignal prompt;
    private String model, androidVersion, keystore = "Unknown";
    private boolean active, interrupted, started;
    private boolean compatibility;
    private int token;

    @Override public void onCreate(Bundle state) {
        super.onCreate(state);
        getWindow().addFlags(android.view.WindowManager.LayoutParams.FLAG_SECURE);
        int bars = WindowInsetsController.APPEARANCE_LIGHT_STATUS_BARS
                | WindowInsetsController.APPEARANCE_LIGHT_NAVIGATION_BARS;
        boolean night = (getResources().getConfiguration().uiMode
                & Configuration.UI_MODE_NIGHT_MASK) == Configuration.UI_MODE_NIGHT_YES;
        model = Build.MANUFACTURER + " " + Build.MODEL;
        compatibility = method(this) == Method.COMPATIBILITY;
        androidVersion = "Android " + Build.VERSION.RELEASE;
        screen = new CheckView(this, model + "  ·  " + androidVersion, compatibility,
                () -> cleanup(true, false), this::inspect);
        getWindow().getInsetsController().setSystemBarsAppearance(night ? 0 : bars, bars);
    }

    @Override protected void onStart() {
        super.onStart();
        active = true;
        if (report != null && report.completed()) {
            offer(0); // Returning from the share sheet. No test keys remain.
        } else {
            cleanup(false, false);
        }
    }

    @Override protected void onStop() {
        active = false;
        if (notice != null) {
            notice.dismiss();
            notice = null;
        }
        invalidatePrompt();
        if (report == null || !report.completed()) {
            interrupted = started;
            report = null;
        }
        WORK.execute(() -> {
            try { sample.clear(); } catch (Exception ignored) { /* Rechecked before each new run. */ }
        });
        super.onStop();
    }

    private void invalidatePrompt() {
        token++;
        if (prompt != null) prompt.cancel();
        prompt = null;
    }

    private boolean current(int id) { return active && id == token; }

    private void offer(int message) {
        if (report == null) screen.offer(null, message, this::inspect);
        else if (report.completed()) screen.offer(report, 0, this::preview);
        else if (report.step() == Step.FINISH) cleanup(false, true);
        else {
            Step step = report.step();
            screen.offer(report, message, () -> begin(step));
        }
    }

    private void cleanup(boolean close, boolean finishRun) {
        invalidatePrompt();
        int id = token;
        screen.busy(R.string.opc_cleaning, true);
        WORK.execute(() -> {
            try {
                sample.clear();
                runOnUiThread(() -> {
                    if (!current(id)) return;
                    if (close) { report = null; finish(); return; }
                    if (finishRun) {
                        report.keysRemoved();
                        hint.complete(report, method(this) == Method.NATIVE);
                    } else report = null;
                    started = false;
                    // Keep the busy screen until persistence finishes. Done may be
                    // followed immediately by a force-stop or a phone restart.
                    if (finishRun && "qualified".equals(hint.status())) rememberSuccess(report, id);
                    else offer(interrupted ? R.string.opc_reset : 0);
                    interrupted = false;
                });
            } catch (Exception e) {
                runOnUiThread(() -> { if (current(id)) screen.cleanupError(); });
            }
        });
    }

    private void rememberSuccess(CheckReport completed, int id) {
        WORK.execute(() -> {
            try {
                store(this).record(completed);
            } catch (IOException | SecurityException unavailable) {
                runOnUiThread(() -> {
                    if (current(id)) Toast.makeText(this, R.string.opc_not_saved, Toast.LENGTH_LONG).show();
                });
            }
            runOnUiThread(() -> {
                if (!current(id)) return;
                offer(0);
                showQualified();
            });
        });
    }

    private int biometricStatus() {
        int result = getSystemService(BiometricManager.class).canAuthenticate(STRONG);
        switch (result) {
            case BiometricManager.BIOMETRIC_SUCCESS: return R.string.opc_available;
            case BiometricManager.BIOMETRIC_ERROR_NONE_ENROLLED: return R.string.opc_not_enrolled;
            case BiometricManager.BIOMETRIC_ERROR_SECURITY_UPDATE_REQUIRED: return R.string.opc_update;
            case BiometricManager.BIOMETRIC_ERROR_HW_UNAVAILABLE: return R.string.opc_later;
            default: return R.string.opc_no_biometrics;
        }
    }

    private static Protection probe(Callable<Protection> check) {
        try { return check.call(); }
        catch (Exception unavailable) { return Protection.UNAVAILABLE; }
    }

    private void inspect() {
        if (!active || started) return;
        hint.reset();
        started = true;
        report = null;
        screen.offer(null, 0, this::inspect);
        screen.busy(R.string.opc_checking, true);
        for (FeatureInfo f : getPackageManager().getSystemAvailableFeatures()) {
            if (PackageManager.FEATURE_HARDWARE_KEYSTORE.equals(f.name))
                keystore = Integer.toString(f.version);
        }
        int status = biometricStatus();
        boolean available = status == R.string.opc_available;
        String description = getString(status);
        int id = ++token;
        WORK.execute(() -> {
            try {
                store(this).begin();
            } catch (IOException | SecurityException unavailable) {
                runOnUiThread(() -> {
                    if (!current(id)) return;
                    started = false;
                    offer(R.string.opc_cannot_reset);
                });
                return;
            }
            // A missing capability never skips a different, independent check.
            Protection agreement = compatibility ? Protection.SKIPPED : probe(sample::testAgreement);
            Protection aes = available ? probe(sample::prepareAes) : Protection.SKIPPED;
            Protection signing = available ? probe(sample::prepareSigning) : Protection.SKIPPED;
            runOnUiThread(() -> {
                if (!current(id)) return;
                report = new CheckReport(agreement, aes, signing, description, compatibility);
                offer(0);
            });
        });
    }

    private void begin(Step step) {
        if (!active || report == null || report.step() != step || prompt != null) return;
        screen.busy(step == Step.CANCEL ? R.string.opc_auth_cancel : R.string.opc_waiting, false);
        int id = ++token;
        WORK.execute(() -> {
            try {
                CryptoObject obj = step == Step.SIGN ? new CryptoObject(sample.signer())
                    : new CryptoObject(sample.cipher(step == Step.ENCRYPT));
                runOnUiThread(() -> {
                    if (current(id)) authenticate(step, id, obj);
                });
            } catch (Exception e) { result(step, id, false); }
        });
    }

    private void authenticate(Step step, int id, CryptoObject obj) {
        prompt = new CancellationSignal();
        boolean negative = step == Step.CANCEL;
        try {
            BiometricPrompt dialog = new BiometricPrompt.Builder(this)
                .setTitle(getString(negative ? R.string.opc_auth_cancel : R.string.opc_app_name))
                .setSubtitle(getString(negative ? R.string.opc_auth_help : R.string.opc_auth_use))
                .setAllowedAuthenticators(STRONG)
                .setNegativeButton(getString(android.R.string.cancel), getMainExecutor(),
                        (d, w) -> dismissed(step, id))
                .build();
            dialog.authenticate(obj, prompt, getMainExecutor(), new BiometricPrompt.AuthenticationCallback() {
                @Override public void onAuthenticationError(int error, CharSequence unused) {
                    if (!current(id)) return;
                    if (error == BiometricPrompt.BIOMETRIC_ERROR_USER_CANCELED) {
                        dismissed(step, id);
                    } else {
                        invalidatePrompt();
                        report.retry(step);
                        offer(R.string.opc_retry);
                    }
                }

                @Override public void onAuthenticationSucceeded(BiometricPrompt.AuthenticationResult auth) {
                    if (!current(id)) return;
                    prompt = null;
                    if (negative) {
                        // Discard the authenticated operation without using its cipher.
                        invalidatePrompt();
                        report.retry(step);
                        offer(R.string.opc_retry_cancel);
                        showCancelHelp();
                    } else if (auth.getAuthenticationType() != BiometricPrompt.AUTHENTICATION_RESULT_TYPE_BIOMETRIC
                            || auth.getCryptoObject() != obj) {
                        result(step, id, false);
                    } else {
                        complete(step, ++token, obj);
                    }
                }
            });
        } catch (Exception e) { result(step, id, false); }
    }

    private void dismissed(Step step, int id) {
        if (!current(id)) return;
        if (step == Step.CANCEL) result(step, id, true);
        else {
            invalidatePrompt();
            report.retry(step);
            offer(R.string.opc_cancelled);
        }
    }

    private void complete(Step step, int id, CryptoObject obj) {
        WORK.execute(() -> {
            try {
                if (step == Step.ENCRYPT) {
                    if (compatibility) sample.encryptAgreement(obj.getCipher());
                    else sample.encrypt(obj.getCipher());
                    if (!sample.refusedWithoutPrompt()) throw new SecurityException();
                } else if (step == Step.DECRYPT) sample.decrypt(obj.getCipher());
                else if (step == Step.SIGN) sample.signAndVerify(obj.getSignature());
                else throw new IllegalStateException();
                result(step, id, true);
            } catch (Exception e) { result(step, id, false); }
        });
    }

    private void result(Step step, int id, boolean passed) {
        runOnUiThread(() -> {
            if (!current(id)) return;
            invalidatePrompt();
            report.record(step, passed);
            offer(0);
        });
    }

    private void showCancelHelp() {
        int attempt = token;
        notice = new AlertDialog.Builder(this)
            .setTitle(R.string.opc_cancel_title)
            .setMessage(R.string.opc_cancel_explain)
            .setNegativeButton(R.string.opc_close, null)
            .setPositiveButton(R.string.opc_try_again, (dialog, which) -> {
                if (current(attempt)) begin(Step.CANCEL);
            }).show();
    }

    private void showQualified() {
        notice = new AlertDialog.Builder(this)
            .setTitle(compatibility ? R.string.opc_compat_pass : R.string.opc_qualified)
            .setMessage(compatibility ? R.string.opc_compat_finish : R.string.opc_qualified_message)
            .setNegativeButton(R.string.opc_send_report, (dialog, which) -> preview())
            .setPositiveButton(R.string.opc_done, (dialog, which) -> finish())
            .show();
    }

    private void preview() {
        if (!active || report == null || !report.completed()) return;
        String text = report.summary(model, androidVersion, getString(R.string.opc_version), keystore);
        notice = new AlertDialog.Builder(this)
            .setTitle(R.string.opc_report)
            .setMessage(getString(R.string.opc_disclosure) + "\n\n" + text)
            .setNegativeButton(android.R.string.cancel, null)
            .setPositiveButton(R.string.opc_share, (dialog, which) -> {
                if (!active || report == null || !report.completed()) return;
                Intent send = new Intent(Intent.ACTION_SEND).setType("text/plain")
                    .putExtra(Intent.EXTRA_TEXT, text);
                try { startActivity(Intent.createChooser(send, getString(R.string.opc_share))); }
                catch (ActivityNotFoundException | SecurityException e) {
                    Toast.makeText(this, R.string.opc_no_share, Toast.LENGTH_LONG).show();
                }
            }).show();
    }
}
