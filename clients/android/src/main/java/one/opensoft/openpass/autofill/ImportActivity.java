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
        var screen = new AutofillScreen(this, "openPass Autofill");
        saved = screen.text("");
        screen.text("Choose an encrypted login from your standalone vault. Import it for the app named in the transfer.");
        packageName = screen.field("Android app package", 255, false);
        screen.button("Show signing fingerprint", this::showFingerprint);
        choose = screen.button("Choose encrypted login", this::chooseFile);
        passphrase = screen.field("Transfer passphrase", 256, true);
        importCopy = screen.button("Import login", this::importLogin);
        remove = screen.button("Remove imported login", () -> {
            if (importing) return;
            PasswordAutofillService.invalidate();
            status.setText(store.remove() ? "Imported login removed." : "Could not remove the imported login.");
            showSaved();
        });
        status = screen.status();
        showSaved();
        updateButtons();
    }

    private void showFingerprint() {
        TargetApp target = selectedApp();
        if (target != null) status.setText("SHA-256 signing certificate\n" + target.signerSha256());
    }

    private TargetApp selectedApp() {
        TargetApp target = TargetApp.installed(getPackageManager(), packageName.getText().toString().trim());
        if (target == null) status.setText("Enter the package name of a supported installed app.");
        return target;
    }

    private void showSaved() {
        var copy = store.available();
        saved.setText(copy == null ? "No active imported login." : "Imported login for " + copy.target().packageName());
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
        status.setText("File selected. Enter its transfer passphrase.");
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
        status.setText("Checking encrypted login.");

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
            status.setText("Could not import. Check the app, transfer passphrase, and expiry.");
        } else {
            try {
                store.save(copy);
                PasswordAutofillService.invalidate();
                if (!copy.matches(store.available())) throw new IOException("Transfer storage readback failed");
                transfer = null;
                status.setText("Encrypted login imported.");
                showSaved();
            } catch (IOException failure) {
                status.setText("Could not store the encrypted login.");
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
