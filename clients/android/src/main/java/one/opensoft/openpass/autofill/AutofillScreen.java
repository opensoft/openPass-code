package one.opensoft.openpass.autofill;

import android.app.Activity;
import android.text.InputFilter;
import android.text.InputType;
import android.widget.Button;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;
import android.view.View;
import android.view.WindowInsets;
import android.view.WindowManager;

final class AutofillScreen {
    private final Activity activity;
    private final LinearLayout content;

    AutofillScreen(Activity activity, String title) {
        this.activity = activity;
        activity.getWindow().addFlags(WindowManager.LayoutParams.FLAG_SECURE);
        activity.setTitle(title);
        content = new LinearLayout(activity);
        content.setOrientation(LinearLayout.VERTICAL);
        int inset = Math.round(20 * activity.getResources().getDisplayMetrics().density);
        content.setPadding(inset, inset, inset, inset);
        content.setImportantForAutofill(View.IMPORTANT_FOR_AUTOFILL_NO_EXCLUDE_DESCENDANTS);
        var scroll = new ScrollView(activity);
        scroll.setFillViewport(true);
        scroll.setImportantForAutofill(View.IMPORTANT_FOR_AUTOFILL_NO_EXCLUDE_DESCENDANTS);
        scroll.setOnApplyWindowInsetsListener((view, insets) -> {
            var bars = insets.getInsets(WindowInsets.Type.systemBars() | WindowInsets.Type.displayCutout());
            view.setPadding(bars.left, bars.top, bars.right, bars.bottom);
            return insets;
        });
        scroll.addView(content);
        activity.setContentView(scroll);

        TextView heading = text(title);
        heading.setAccessibilityHeading(true);
        heading.setTextSize(24);
    }

    TextView text(String value) {
        var view = new TextView(activity);
        view.setText(value);
        view.setTextSize(16);
        content.addView(view);
        return view;
    }

    TextView status() {
        TextView view = text("");
        view.setAccessibilityLiveRegion(View.ACCESSIBILITY_LIVE_REGION_POLITE);
        return view;
    }

    EditText field(String label, int limit, boolean password) {
        var input = new EditText(activity);
        input.setId(View.generateViewId());
        input.setSingleLine();
        input.setSaveEnabled(false);
        input.setImportantForAutofill(View.IMPORTANT_FOR_AUTOFILL_NO);
        input.setFilters(new InputFilter[]{new InputFilter.LengthFilter(limit)});
        input.setInputType(InputType.TYPE_CLASS_TEXT |
                (password ? InputType.TYPE_TEXT_VARIATION_PASSWORD : InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS));
        text(label).setLabelFor(input.getId());
        content.addView(input);
        return input;
    }

    Button button(String label, Runnable action) {
        var button = new Button(activity);
        button.setText(label);
        button.setAllCaps(false);
        button.setOnClickListener(view -> action.run());
        content.addView(button);
        return button;
    }

    static char[] takePassphrase(EditText field) {
        var input = field.getText();
        var characters = new char[input.length()];
        input.getChars(0, input.length(), characters, 0);
        input.clear();
        return characters;
    }
}
