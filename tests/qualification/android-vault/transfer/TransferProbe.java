package test.openpass.transfer;

import android.app.Activity;
import android.app.Instrumentation;
import android.content.Context;
import android.os.Bundle;

import java.io.File;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.List;

/** Exercise only synthetic data in two freshly installed, disposable packages. */
public class TransferProbe extends Instrumentation {
    public static final class Control extends TransferProbe {}

    @Override public void onCreate(Bundle args) {
        super.onCreate(args);
        Bundle result = new Bundle();
        try {
            Context target = getTargetContext();
            String expected = this instanceof Control ? "test.openpass.transfer" : "one.opensoft.openpass.vault";
            if (!expected.equals(target.getPackageName())) throw new AssertionError();
            String operation = args.getString("operation");
            String value = args.getString("marker");
            String name = "transfer_check";
            var preferences = target.getSharedPreferences(name, Context.MODE_PRIVATE);
            List<File> files = List.of(
                    new File(target.getDataDir(), name),
                    new File(target.getFilesDir(), name),
                    target.getDatabasePath(name));
            if ("write".equals(operation)) {
                if (!preferences.edit().putString(name, value).commit()) throw new AssertionError();
                for (File file : files) {
                    Files.createDirectories(file.getParentFile().toPath());
                    Files.write(file.toPath(), value.getBytes(StandardCharsets.UTF_8));
                }
            }
            int present = 0;
            if (preferences.contains(name)) {
                if (!value.equals(preferences.getString(name, null))) throw new AssertionError();
                present++;
            }
            for (File file : files) {
                if (file.exists()) {
                    byte[] bytes = Files.readAllBytes(file.toPath());
                    if (!value.equals(new String(bytes, StandardCharsets.UTF_8))) throw new AssertionError();
                    present++;
                }
            }
            result.putString("markers", Integer.toString(present));
            finish(Activity.RESULT_OK, result);
        } catch (Exception | AssertionError failure) {
            result.putString("error", failure.getClass().getSimpleName());
            finish(Activity.RESULT_CANCELED, result);
        }
    }
}
