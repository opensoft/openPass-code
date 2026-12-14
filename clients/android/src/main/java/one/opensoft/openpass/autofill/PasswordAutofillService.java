package one.opensoft.openpass.autofill;

import android.app.PendingIntent;
import android.content.Context;
import android.content.Intent;
import android.net.Uri;
import android.os.Build;
import android.os.CancellationSignal;
import android.os.SystemClock;
import android.service.autofill.AutofillService;
import android.service.autofill.Dataset;
import android.service.autofill.Field;
import android.service.autofill.FillCallback;
import android.service.autofill.FillRequest;
import android.service.autofill.FillResponse;
import android.service.autofill.Presentations;
import android.service.autofill.SaveCallback;
import android.service.autofill.SaveRequest;
import android.view.autofill.AutofillValue;
import android.widget.RemoteViews;

import java.util.UUID;

public final class PasswordAutofillService extends AutofillService {
    private static final long APPROVAL_TIMEOUT_MS = 90_000;
    private static long generation;
    private static Request pending;

    record Request(UUID token, long generation, long deadline, FillForm form, TransferStore.Copy copy) {}

    @Override
    public void onFillRequest(FillRequest request, CancellationSignal cancellation, FillCallback callback) {
        var contexts = request.getFillContexts();
        var structure = contexts.isEmpty() ? null : contexts.get(contexts.size() - 1).getStructure();
        var activity = structure == null ? null : structure.getActivityComponent();
        if (cancellation.isCanceled() || activity == null || getPackageName().equals(activity.getPackageName())) {
            callback.onSuccess(null);
            return;
        }
        invalidate();
        var copy = new TransferStore(this).available();
        if (copy == null) {
            callback.onSuccess(null);
            return;
        }

        var form = FillForm.inspect(structure, copy.target().packageName());
        if (form == null || !copy.target().equals(TargetApp.installed(getPackageManager(), copy.target().packageName()))) {
            callback.onSuccess(null);
            return;
        }

        Request approval = prepare(form, copy);
        // The framework owns cancellation of the initial response. After the
        // authentication activity claims it, that activity owns cancellation.
        cancellation.setOnCancelListener(() -> cancelPending(approval));
        var intent = new Intent(this, FillActivity.class)
                .setData(Uri.fromParts("openpass-fill", approval.token().toString(), null));
        var auth = PendingIntent.getActivity(this, 0, intent, PendingIntent.FLAG_MUTABLE | PendingIntent.FLAG_ONE_SHOT);
        Dataset suggestion = fields(this, form, null).setAuthentication(auth.getIntentSender()).build();
        callback.onSuccess(new FillResponse.Builder().addDataset(suggestion).build());
    }

    @Override
    public void onSaveRequest(SaveRequest request, SaveCallback callback) {
        callback.onFailure("Save the login in your openPass vault.");
    }

    static Dataset.Builder fields(Context context, FillForm form, PasswordTransfer.Login login) {
        // The system picker can inflate its default row with a different theme than its surface.
        var label = new RemoteViews(context.getPackageName(), R.layout.autofill_suggestion);
        // The android12Qa build also runs on API 31 and 32.
        //noinspection ObsoleteSdkInt
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.TIRAMISU) {
            return android12Fields(label, form, login);
        }
        var presentations = new Presentations.Builder().setMenuPresentation(label).build();
        var dataset = new Dataset.Builder(presentations);
        if (login == null) {
            return dataset.setField(form.username(), null).setField(form.password(), null);
        }
        return dataset.setField(form.username(),
                        new Field.Builder().setValue(AutofillValue.forText(login.username())).build())
                .setField(form.password(),
                        new Field.Builder().setValue(AutofillValue.forText(login.password())).build());
    }

    @SuppressWarnings("deprecation")
    private static Dataset.Builder android12Fields(RemoteViews label, FillForm form, PasswordTransfer.Login login) {
        // As on API 33+, the locked dataset contains only field IDs and a generic label.
        return new Dataset.Builder(label)
                .setValue(form.username(), login == null ? null : AutofillValue.forText(login.username()))
                .setValue(form.password(), login == null ? null : AutofillValue.forText(login.password()));
    }

    private static synchronized Request prepare(FillForm form, TransferStore.Copy copy) {
        pending = new Request(UUID.randomUUID(), generation, SystemClock.elapsedRealtime() + APPROVAL_TIMEOUT_MS, form, copy);
        return pending;
    }

    static synchronized Request claim(Uri uri) {
        if (uri == null || !"openpass-fill".equals(uri.getScheme()) || !active(pending) ||
                !pending.token().toString().equals(uri.getSchemeSpecificPart())) return null;
        Request request = pending;
        pending = null;
        return request;
    }

    static synchronized boolean active(Request approval) {
        return approval != null && generation == approval.generation() && SystemClock.elapsedRealtime() < approval.deadline();
    }

    private static synchronized void cancelPending(Request approval) {
        if (pending == approval) invalidate();
    }

    static synchronized void discard(Request approval) {
        if (approval != null && generation == approval.generation()) invalidate();
    }

    static synchronized void invalidate() {
        generation++;
        pending = null;
    }
}
