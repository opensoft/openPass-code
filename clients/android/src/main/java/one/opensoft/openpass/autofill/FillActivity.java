package one.opensoft.openpass.autofill;

import android.app.Activity;
import android.app.assist.AssistStructure;
import android.content.Intent;
import android.os.BadParcelableException;
import android.os.Build;
import android.os.Bundle;
import android.view.autofill.AutofillManager;
import android.widget.Button;
import android.widget.EditText;
import android.widget.TextView;

import org.json.JSONException;

import java.io.IOException;
import java.security.GeneralSecurityException;
import java.util.Arrays;

public final class FillActivity extends Activity {
    private PasswordAutofillService.Request approval;
    private TransferStore store;
    private EditText passphrase;
    private Button fill;
    private TextView status;
    private boolean checking;

    @Override
    public void onCreate(Bundle state) {
        super.onCreate(state);
        setResult(RESULT_CANCELED);
        approval = PasswordAutofillService.claim(getIntent().getData());
        if (approval == null) {
            finish();
            return;
        }

        store = new TransferStore(this);
        var structure = assistStructure(getIntent());
        if (!approval.form().equals(FillForm.inspect(structure, approval.copy().target().packageName())) || !stillApproved()) {
            finish();
            return;
        }
        var screen = new AutofillScreen(this, getString(R.string.fill_title));
        screen.text(getString(R.string.confirm_fill, approval.copy().target().packageName()));
        passphrase = screen.field(getString(R.string.transfer_passphrase), 256, true);
        fill = screen.button(getString(R.string.fill_password), this::confirm);
        screen.button(getString(R.string.cancel), this::finish);
        status = screen.status();
    }

    @SuppressWarnings("deprecation")
    private static AssistStructure assistStructure(Intent intent) {
        try {
            // The android12Qa build also runs on API 31 and 32.
            //noinspection ObsoleteSdkInt
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                return intent.getParcelableExtra(AutofillManager.EXTRA_ASSIST_STRUCTURE, AssistStructure.class);
            }
            Object value = intent.getParcelableExtra(AutofillManager.EXTRA_ASSIST_STRUCTURE);
            return value instanceof AssistStructure structure ? structure : null;
        } catch (BadParcelableException | ClassCastException invalid) {
            return null;
        }
    }

    private boolean stillApproved() {
        TargetApp target = approval.copy().target();
        return PasswordAutofillService.active(approval) && approval.copy().matches(store.available()) &&
                target.equals(TargetApp.installed(getPackageManager(), target.packageName()));
    }

    private void confirm() {
        if (checking || !hasWindowFocus()) return;
        if (!stillApproved()) {
            finish();
            return;
        }
        checking = true;
        fill.setEnabled(false);
        status.setText(R.string.checking_passphrase);
        char[] characters = AutofillScreen.takePassphrase(passphrase);

        new Thread(() -> {
            PasswordTransfer.Login login = null;
            try {
                var copy = approval.copy();
                login = PasswordTransfer.open(copy.envelope(), characters, copy.target().packageName(),
                        copy.target().signerSha256(), System.currentTimeMillis());
            } catch (IOException | JSONException | GeneralSecurityException | IllegalArgumentException invalid) {
                // Treat all invalid transfers as unavailable.
            } finally {
                Arrays.fill(characters, '\0');
            }
            PasswordTransfer.Login unlocked = login;
            runOnUiThread(() -> completeFill(unlocked));
        }, "openpass-fill").start();
    }

    private void completeFill(PasswordTransfer.Login login) {
        if (isFinishing() || isDestroyed()) return;
        checking = false;
        if (!hasWindowFocus() || !stillApproved()) {
            finish();
        } else if (login == null) {
            status.setText(R.string.open_failed);
            fill.setEnabled(true);
        } else if (System.currentTimeMillis() < login.expiresAt()) {
            var dataset = PasswordAutofillService.fields(this, approval.form(), login).build();
            setResult(RESULT_OK, new Intent().putExtra(AutofillManager.EXTRA_AUTHENTICATION_RESULT, dataset)
                    .putExtra(AutofillManager.EXTRA_AUTHENTICATION_RESULT_EPHEMERAL_DATASET, true));
            finish();
        } else {
            finish();
        }
    }

    @Override
    protected void onStop() {
        if (passphrase != null) passphrase.getText().clear();
        PasswordAutofillService.discard(approval);
        if (!isFinishing()) finish();
        super.onStop();
    }
}
