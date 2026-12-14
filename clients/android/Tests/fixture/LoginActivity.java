package one.opensoft.openpass.autofill.fixture;

import android.app.Activity;
import android.os.Bundle;
import android.text.InputType;
import android.util.Log;
import android.view.View;
import android.view.WindowInsets;
import android.view.autofill.AutofillManager;
import android.webkit.WebView;
import android.widget.Button;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.TextView;

public final class LoginActivity extends Activity {
    @Override
    protected void onCreate(Bundle state) {
        super.onCreate(state);
        var form = new LinearLayout(this);
        form.setOrientation(LinearLayout.VERTICAL);
        form.setOnApplyWindowInsetsListener((view, insets) -> {
            var bars = insets.getInsets(WindowInsets.Type.systemBars() | WindowInsets.Type.displayCutout());
            view.setPadding(bars.left + 30, bars.top + 20, bars.right + 30, bars.bottom);
            return insets;
        });
        var heading = new TextView(this);
        heading.setText("openPass synthetic login");
        form.addView(heading);
        var username = field("Synthetic username", View.AUTOFILL_HINT_USERNAME, InputType.TYPE_CLASS_TEXT);
        var password = field("Synthetic password", View.AUTOFILL_HINT_PASSWORD,
                InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_PASSWORD);
        form.addView(username);
        form.addView(password);
        if ("ambiguous".equals(getIntent().getStringExtra("kind"))) {
            form.addView(field("Second username", View.AUTOFILL_HINT_USERNAME, InputType.TYPE_CLASS_TEXT));
        }
        if ("web".equals(getIntent().getStringExtra("kind"))) {
            var web = new WebView(this);
            form.addView(web, new LinearLayout.LayoutParams(-1, 200));
            web.loadData("<input autocomplete='username'>", "text/html", "UTF-8");
        }
        var manager = getSystemService(AutofillManager.class);
        form.addView(button("Request autofill", () -> {
            username.requestFocus();
            manager.requestAutofill(username);
        }));
        form.addView(button("Clear fields", () -> {
            manager.cancel();
            username.getText().clear();
            password.getText().clear();
        }));
        // Keep the current Autofill session alive to catch cached credential replay.
        form.addView(button("Clear without ending session", () -> {
            username.getText().clear();
            password.getText().clear();
            username.requestFocus();
        }));
        var result = new TextView(this);
        form.addView(button("Check fields", () -> {
            String observed;
            if ("android-qa@example.test".contentEquals(username.getText()) &&
                    "synthetic-transfer-password".contentEquals(password.getText())) {
                observed = "exact login";
            } else if (username.length() == 0 && password.length() == 0) {
                observed = "empty login";
            } else {
                observed = "unexpected login";
            }
            result.setText(observed);
            Log.i("OpenPassFixture", observed);
        }));
        form.addView(result);
        setContentView(form);
    }

    private EditText field(String caption, String autofillHint, int inputType) {
        var field = new EditText(this);
        field.setId(View.generateViewId());
        field.setHint(caption);
        field.setAutofillHints(autofillHint);
        field.setInputType(inputType);
        field.setImportantForAutofill(View.IMPORTANT_FOR_AUTOFILL_YES);
        return field;
    }

    private Button button(String label, Runnable action) {
        var button = new Button(this);
        button.setText(label);
        button.setAllCaps(false);
        button.setOnClickListener(view -> action.run());
        return button;
    }
}
