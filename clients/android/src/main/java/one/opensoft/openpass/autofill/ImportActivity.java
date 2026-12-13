package one.opensoft.openpass.autofill;

import android.app.Activity;
import android.content.Intent;
import android.net.Uri;
import android.os.Bundle;
import android.widget.Button;
import android.widget.EditText;
import android.widget.TextView;

import org.json.JSONException;

import java.io.IOException;
import java.security.GeneralSecurityException;
import java.util.Arrays;

public final class ImportActivity extends Activity {
    private static final int CHOOSE_TRANSFER = 1;
    private TransferStore store;
    private EditText packageName;
    private EditText passphrase;
    private TextView saved;
    private TextView status;
    private Button choose;
    private Button importCopy;
    private Button remove;
    private Uri transfer;
    private boolean importing;

    @Override
    public void onCreate(Bundle state) {
        super.onCreate(state);
        store = new TransferStore(this);
        var screen = new AutofillScreen(this, getString(R.string.app_name));
        saved = screen.text("");
        screen.text(getString(R.string.import_help));
        packageName = screen.field(getString(R.string.package_label), 255, false);
        screen.button(getString(R.string.show_fingerprint), this::showFingerprint);
        choose = screen.button(getString(R.string.choose_login), this::chooseFile);
        passphrase = screen.field(getString(R.string.transfer_passphrase), 256, true);
        importCopy = screen.button(getString(R.string.import_login), this::importLogin);
        remove = screen.button(getString(R.string.remove_login), () -> {
            if (importing) return;
            PasswordAutofillService.invalidate();
            status.setText(store.remove() ? R.string.removed : R.string.remove_failed);
            showSaved();
        });
        status = screen.status();
        showSaved();
        updateButtons();
    }

    private void showFingerprint() {
        TargetApp target = selectedApp();
        if (target != null) status.setText(getString(R.string.signing_certificate, target.signerSha256()));
    }

    private TargetApp selectedApp() {
        TargetApp target = TargetApp.installed(getPackageManager(), packageName.getText().toString().trim());
        if (target == null) status.setText(R.string.unsupported_app);
        return target;
    }

    private void showSaved() {
        var copy = store.available();
        saved.setText(copy == null ? getString(R.string.no_login)
                : getString(R.string.saved_for, copy.target().packageName()));
    }

    private void updateButtons() {
        choose.setEnabled(!importing);
        remove.setEnabled(!importing);
        importCopy.setEnabled(!importing && transfer != null);
    }

    private void chooseFile() {
        passphrase.getText().clear();
        startActivityForResult(new Intent(Intent.ACTION_OPEN_DOCUMENT)
                .addCategory(Intent.CATEGORY_OPENABLE).setType("application/json"), CHOOSE_TRANSFER);
    }

    @Override
    protected void onActivityResult(int request, int result, Intent data) {
        super.onActivityResult(request, result, data);
        if (request != CHOOSE_TRANSFER || result != RESULT_OK || data == null || data.getData() == null ||
                !"content".equals(data.getData().getScheme())) return;
        transfer = data.getData();
        status.setText(R.string.file_selected);
        updateButtons();
    }

    private void importLogin() {
        if (importing || transfer == null) return;
        TargetApp target = selectedApp();
        if (target == null) return;
        var characters = AutofillScreen.takePassphrase(passphrase);
        Uri selectedFile = transfer;
        importing = true;
        updateButtons();
        status.setText(R.string.checking_login);

        new Thread(() -> {
            TransferStore.Copy copy = null;
            try (var input = getContentResolver().openInputStream(selectedFile)) {
                byte[] envelope = TransferStore.readEnvelope(input);
                var login = PasswordTransfer.open(envelope, characters, target.packageName(), target.signerSha256(),
                        System.currentTimeMillis());
                copy = new TransferStore.Copy(target, login.expiresAt(), envelope);
            } catch (IOException | JSONException | GeneralSecurityException | IllegalArgumentException | SecurityException invalid) {
                // Report a single failure without disclosing file or credential contents.
            } finally {
                Arrays.fill(characters, '\0');
            }
            TransferStore.Copy approved = copy;
            runOnUiThread(() -> completeImport(approved));
        }, "openpass-import").start();
    }

    private void completeImport(TransferStore.Copy copy) {
        if (isFinishing() || isDestroyed()) return;
        importing = false;
        if (copy == null || System.currentTimeMillis() >= copy.expiresAt() ||
                !copy.target().equals(TargetApp.installed(getPackageManager(), copy.target().packageName()))) {
            status.setText(R.string.import_failed);
        } else {
            try {
                store.save(copy);
                PasswordAutofillService.invalidate();
                if (!copy.matches(store.available())) throw new IOException("Transfer storage readback failed");
                transfer = null;
                status.setText(R.string.imported);
                showSaved();
            } catch (IOException failure) {
                status.setText(R.string.store_failed);
            }
        }
        updateButtons();
    }

    @Override
    protected void onStop() {
        passphrase.getText().clear();
        super.onStop();
    }
}
