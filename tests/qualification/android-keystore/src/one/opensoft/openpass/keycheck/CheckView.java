package one.opensoft.openpass.keycheck;

import android.app.Activity;
import android.content.res.ColorStateList;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.graphics.drawable.RippleDrawable;
import android.view.Gravity;
import android.view.View;
import android.widget.Button;
import android.widget.ImageView;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;

import one.opensoft.openpass.keycheck.CheckReport.Protection;
import one.opensoft.openpass.keycheck.CheckReport.Status;
import one.opensoft.openpass.keycheck.CheckReport.Step;

/** The screen can only display results. All biometric prompts and keys stay in the check. */
final class CheckView {
    private final Activity app;
    private final boolean compatibility;
    private final ScrollView page;
    private final LinearLayout progress;
    private final TextView stepLabel, title, hint, section, footer;
    private final Button primary, again, exit;
    private final Row agreement, encryption, signing;
    private final int[] titles = {R.string.opc_step1, R.string.opc_step2, R.string.opc_step3,
        R.string.opc_step4, R.string.opc_step5};
    private final int[] actions = {R.string.opc_start, R.string.opc_encrypt, R.string.opc_cancel_test,
        R.string.opc_decrypt, R.string.opc_sign};
    private final int[] tips = {R.string.opc_intro, R.string.opc_encrypt_hint, R.string.opc_cancel_hint,
        R.string.opc_decrypt_hint, R.string.opc_sign_hint};

    CheckView(Activity app, String device, boolean compatibility, Runnable close, Runnable repeat) {
        this.app = app;
        this.compatibility = compatibility;
        page = new ScrollView(app);
        page.setFitsSystemWindows(true);
        page.setBackgroundColor(color(R.color.opc_paper));
        page.setImportantForAutofill(View.IMPORTANT_FOR_AUTOFILL_NO_EXCLUDE_DESCENDANTS);
        LinearLayout body = new LinearLayout(app);
        body.setOrientation(LinearLayout.VERTICAL);
        page.addView(body);
        page.addOnLayoutChangeListener((v,l,t,r,b,ol,ot,or,ob) -> {
            int side = Math.max(dp(18), (r - l - dp(520)) / 2);
            body.setPadding(side, dp(18), side, dp(18));
        });

        LinearLayout header = box(body, false, 0);
        ImageView logo = icon(header, R.drawable.opc_mark, 40, 7);
        logo.setBackground(shape(R.color.opc_brand, 12, false));
        LinearLayout name = box(header, true, 0);
        name.setLayoutParams(weight());
        name.setPadding(dp(10), 0, dp(6), 0);
        label(name, 20, R.color.opc_ink, true, 0).setText(R.string.opc_brand_name);
        label(name, 12, R.color.opc_muted, false, 0).setText(R.string.opc_publisher);
        TextView badge = label(header, 12, R.color.opc_accent, true, 0);
        badge.setText(R.string.opc_local);
        badge.setMaxWidth(dp(110));
        badge.setPadding(dp(11), dp(6), dp(11), dp(6));
        badge.setBackground(shape(R.color.opc_tint, 18, false));

        LinearLayout phone = box(body, false, 20);
        icon(phone, R.drawable.opc_phone, 17, 0);
        TextView model = label(phone, 14, R.color.opc_muted, false, 0);
        model.setPadding(dp(6), 0, 0, 0);
        model.setText(device);
        stepLabel = label(body, 14, R.color.opc_accent, true, 18);
        progress = box(body, false, 6);
        for (int i = 0; i < titles.length; i++) {
            View segment = new View(app);
            LinearLayout.LayoutParams part = new LinearLayout.LayoutParams(0, dp(7), 1);
            if (i > 0) part.setMarginStart(dp(5));
            progress.addView(segment, part);
        }
        title = label(body, 26, R.color.opc_ink, true, 12);
        title.setAccessibilityHeading(true);
        hint = label(body, 16, R.color.opc_muted, false, 6);
        hint.setAccessibilityLiveRegion(View.ACCESSIBILITY_LIVE_REGION_POLITE);
        primary = button(body, R.color.opc_accent, R.color.opc_on_accent, 16);
        again = button(body, R.color.opc_tint, R.color.opc_accent, 10);
        again.setText(R.string.opc_repeat);
        again.setOnClickListener(v -> repeat.run());

        section = label(body, 16, R.color.opc_ink, true, 20);
        section.setAccessibilityHeading(true);
        LinearLayout card = box(body, true, 8);
        card.setBackground(shape(R.color.opc_surface, 18, true));
        card.setPadding(dp(14), dp(3), dp(14), dp(3));
        agreement = new Row(card, R.drawable.opc_exchange,
            compatibility ? R.string.opc_compat_agreement : R.string.opc_agreement,
            compatibility ? R.string.opc_compat_exchange : R.string.opc_agreement_help);
        divider(card);
        encryption = new Row(card, R.drawable.opc_lock, R.string.opc_encryption, R.string.opc_encryption_help);
        divider(card);
        signing = new Row(card, R.drawable.opc_sign, R.string.opc_signature, R.string.opc_sign_help);
        footer = label(body, 14, R.color.opc_muted, false, 14);
        exit = button(body, R.color.opc_paper, R.color.opc_accent, 8);
        exit.setText(R.string.opc_exit);
        exit.setOnClickListener(v -> close.run());
        app.setContentView(page);
    }

    private int dp(int n) { return Math.round(n * app.getResources().getDisplayMetrics().density); }
    private int color(int id) { return app.getColor(id); }

    private GradientDrawable shape(int fill, int radius, boolean outline) {
        GradientDrawable bg = new GradientDrawable();
        bg.setColor(color(fill));
        bg.setCornerRadius(dp(radius));
        if (outline) bg.setStroke(dp(1), color(R.color.opc_edge));
        return bg;
    }

    private LinearLayout.LayoutParams weight() {
        return new LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1);
    }

    private void attach(LinearLayout parent, View child, int gap) {
        int width = parent.getOrientation() == LinearLayout.VERTICAL ? -1 : -2;
        LinearLayout.LayoutParams p = new LinearLayout.LayoutParams(width, -2);
        p.topMargin = dp(gap);
        parent.addView(child, p);
    }

    private LinearLayout box(LinearLayout parent, boolean vertical, int gap) {
        LinearLayout view = new LinearLayout(app);
        view.setOrientation(vertical ? LinearLayout.VERTICAL : LinearLayout.HORIZONTAL);
        if (!vertical) view.setGravity(Gravity.CENTER_VERTICAL);
        attach(parent, view, gap);
        return view;
    }

    private ImageView icon(LinearLayout parent, int image, int size, int padding) {
        ImageView view = new ImageView(app);
        view.setImageResource(image);
        view.setImportantForAccessibility(View.IMPORTANT_FOR_ACCESSIBILITY_NO);
        int p = dp(padding);
        view.setPadding(p, p, p, p);
        parent.addView(view, dp(size), dp(size));
        return view;
    }

    private void divider(LinearLayout parent) {
        View rule = new View(app);
        rule.setBackgroundColor(color(R.color.opc_edge));
        parent.addView(rule, -1, dp(1));
    }

    private TextView label(LinearLayout parent, int sp, int ink, boolean bold, int gap) {
        TextView text = new TextView(app);
        text.setTextColor(color(ink));
        text.setTextSize(sp);
        text.setIncludeFontPadding(false);
        if (bold) text.setTypeface(Typeface.DEFAULT_BOLD);
        attach(parent, text, gap);
        return text;
    }

    private Button button(LinearLayout parent, int fill, int ink, int gap) {
        Button button = new Button(app);
        button.setAllCaps(false);
        button.setTextSize(16);
        button.setTypeface(Typeface.DEFAULT_BOLD);
        button.setMinHeight(dp(52));
        button.setTextColor(color(ink));
        button.setStateListAnimator(null);
        button.setBackground(new RippleDrawable(ColorStateList.valueOf(0x284D968A),
                shape(fill, 14, false), null));
        button.setPadding(dp(12), dp(12), dp(12), dp(12));
        attach(parent, button, gap);
        return button;
    }

    private final class Row {
        final int image, help;
        final ImageView icon;
        final TextView description, result;
        Row(LinearLayout parent, int image, int name, int help) {
            this.image = image;
            this.help = help;
            LinearLayout row = box(parent, false, 0);
            row.setScreenReaderFocusable(true);
            row.setPadding(0, dp(13), 0, dp(13));
            icon = icon(row, image, 36, 8);
            LinearLayout copy = box(row, true, 0);
            copy.setLayoutParams(weight());
            copy.setPadding(dp(12), 0, 0, 0);
            label(copy, 16, R.color.opc_ink, true, 0).setText(name);
            result = label(copy, 14, R.color.opc_accent, true, 2);
            description = label(copy, 14, R.color.opc_muted, false, 3);
            set(Status.WAITING, help);
        }

        void set(Status status, int detail) {
            boolean caution = status == Status.UNAVAILABLE || status == Status.SKIPPED;
            boolean failed = status == Status.FAILED;
            int ink = failed ? R.color.opc_error : caution ? R.color.opc_warning : R.color.opc_accent;
            int bg = failed ? R.color.opc_rose : caution ? R.color.opc_amber : R.color.opc_tint;
            icon.setBackground(shape(bg, 11, false));
            icon.setImageResource(status == Status.PASSED ? R.drawable.opc_done :
                failed || caution ? R.drawable.opc_warning : image);
            icon.setImageTintList(ColorStateList.valueOf(color(ink)));
            result.setTextColor(color(ink));
            result.setVisibility(status == Status.WAITING ? View.GONE : View.VISIBLE);
            switch (status) {
                case PASSED: result.setText(R.string.opc_passed); break;
                case READY: result.setText(R.string.opc_ready); break;
                case UNAVAILABLE: result.setText(R.string.opc_unavailable); break;
                case SKIPPED: result.setText(R.string.opc_blocked); break;
                case FAILED: result.setText(R.string.opc_failed); break;
                default: break;
            }
            description.setText(detail);
        }

        void show(Status status, Protection level, int passed, int pending) {
            int detail = pending;
            if (status == Status.PASSED) detail = passed;
            else if (status == Status.FAILED) detail = R.string.opc_failed_check;
            else if (status == Status.SKIPPED) detail = R.string.opc_skipped;
            else if (level == Protection.POLICY) detail = R.string.opc_policy;
            else if (level == Protection.UNPROTECTED) detail = R.string.opc_no_protection;
            else if (status == Status.UNAVAILABLE) detail = R.string.opc_missing;
            set(status, detail);
        }
    }

    private void rows(CheckReport report) {
        section.setText(report == null ? R.string.opc_what : R.string.opc_results);
        if (report == null) {
            for (Row row : new Row[]{agreement, encryption, signing}) row.set(Status.WAITING, row.help);
            return;
        }
        if (report.compatibility) {
            agreement.show(report.exchangeResult(), report.aes, R.string.opc_compat_exchange_ok,
                R.string.opc_compat_exchange);
        } else agreement.show(report.exchangeResult(), report.agreement, R.string.opc_agreement_ok, agreement.help);
        encryption.show(report.encryptionResult(), report.aes, R.string.opc_decrypt_ok,
            report.cancelled() ? R.string.opc_cancel_ok : report.encrypted() ? R.string.opc_encrypted : encryption.help);
        signing.show(report.signingResult(), report.signing, R.string.opc_sign_ok, signing.help);
    }

    void busy(int message, boolean cleaning) {
        hint.setText(message);
        primary.setEnabled(false);
        primary.setText(R.string.opc_working);
        primary.setAlpha(.65f);
        exit.setEnabled(!cleaning);
        again.setVisibility(View.GONE);
    }

    void cleanupError() {
        title.setText(R.string.opc_cleanup_error);
        hint.setText(R.string.opc_cleanup_help);
        primary.setVisibility(View.GONE);
        again.setVisibility(View.GONE);
        exit.setEnabled(true);
        page.post(() -> page.fullScroll(View.FOCUS_DOWN));
    }

    private void renderProgress(CheckReport report, boolean running) {
        StringBuilder failures = new StringBuilder();
        if (report != null) {
            for (int i = 0; i < titles.length; i++) {
                Step part = Step.values()[i];
                Status state = report.progress(part);
                int shade;
                switch (state) {
                    case FAILED: shade = R.color.opc_error; break;
                    case PASSED:
                    case READY: shade = R.color.opc_accent; break;
                    case UNAVAILABLE: shade = R.color.opc_warning; break;
                    default: shade = R.color.opc_edge;
                }
                progress.getChildAt(i).setBackground(shape(shade, 4, false));
                if (state == Status.FAILED && part != report.step()) {
                    if (failures.length() > 0) failures.append(" · ");
                    failures.append(app.getString(R.string.opc_failed_step, i + 1));
                }
            }
        }
        boolean visible = running || failures.length() > 0;
        stepLabel.setVisibility(visible ? View.VISIBLE : View.GONE);
        progress.setVisibility(visible ? View.VISIBLE : View.GONE);
        if (!visible) return;
        boolean retry = report.retrying();
        int format = retry ? R.string.opc_retry_step : R.string.opc_progress;
        String current = running ? app.getString(format, report.step().ordinal() + 1) : "";
        stepLabel.setTextColor(color(retry || failures.length() > 0 ? R.color.opc_error : R.color.opc_accent));
        stepLabel.setText(failures.length() > 0 && running ? current + "\n" + failures : current + failures);
    }

    void offer(CheckReport report, int message, Runnable action) {
        Step step = report == null ? Step.CHECK : report.step();
        boolean done = report != null && report.completed();
        boolean running = step != Step.CHECK && !done;
        rows(report);
        renderProgress(report, running);
        exit.setText(done ? R.string.opc_done : R.string.opc_exit);
        if (done) {
            title.setText(report.aes == Protection.SKIPPED || report.passed() == 0
                    ? app.getString(R.string.opc_not_ready)
                    : app.getString(R.string.opc_pass_count, report.passed()));
            if ("qualified".equals(KeyCheck.localStatus()))
                title.setText(report.compatibility ? R.string.opc_compat_pass : R.string.opc_qualified);
            if (report.compatibility && "qualified".equals(KeyCheck.localStatus())) hint.setText(R.string.opc_compat_finish);
            else if (report.aes == Protection.SKIPPED) hint.setText(report.biometric);
            else if (report.passed() == 3) hint.setText("qualified".equals(KeyCheck.localStatus())
                ? R.string.opc_all_passed : R.string.opc_old_keystore);
            else if (report.encryptionResult() == Status.PASSED && report.signingResult() == Status.PASSED)
                hint.setText(R.string.opc_try_passphrase);
            else hint.setText(R.string.opc_partial);
            footer.setText(R.string.opc_clean);
        } else {
            title.setText(running ? titles[step.ordinal()] : R.string.opc_title);
            hint.setText(message != 0 ? message : tips[step.ordinal()]);
            if (report == null && compatibility && message == 0) {
                title.setText(R.string.opc_compat_intro_title);
                hint.setText(R.string.opc_compat_intro);
            }
            if (report != null && report.compatibility && step == Step.ENCRYPT && message == 0)
                hint.setText(R.string.opc_compat_step);
            footer.setText(R.string.opc_privacy);
        }
        primary.setText(done ? R.string.opc_review : actions[step.ordinal()]);
        primary.setAlpha(1);
        primary.setEnabled(true);
        primary.setVisibility(View.VISIBLE);
        primary.setOnClickListener(v -> action.run());
        again.setVisibility(done ? View.VISIBLE : View.GONE);
        exit.setEnabled(true);
        page.post(() -> page.scrollTo(0, 0));
    }
}
