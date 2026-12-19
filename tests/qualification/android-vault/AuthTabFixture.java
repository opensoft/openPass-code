package one.opensoft.openpass.vault.test;

import android.app.Activity;
import android.content.Intent;
import android.net.Uri;
import android.os.Bundle;

/** Stand-in for the browser in the disposable APK only. No network or provider account. */
public final class AuthTabFixture extends Activity {
    @Override protected void onCreate(Bundle state) {
        super.onCreate(state);
        Intent request = getIntent();
        Intent response = new Intent();
        String uri = request.getStringExtra("fixtureReturn");
        if (uri != null) response.setData(Uri.parse(uri));
        setResult(request.getIntExtra("fixtureResult", RESULT_CANCELED), response);
        finish();
    }
}
