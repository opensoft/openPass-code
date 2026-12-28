package one.opensoft.openpass.vault;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.content.Context;
import android.content.Intent;
import android.content.SharedPreferences;
import java.util.UUID;
import org.json.JSONException;
import org.json.JSONObject;

final class IncidentNotices {
    private static final String TARGET_PREFERENCES = "openpass-incident-target-v1";
    private IncidentNotices() {}

    // Private app data survives sign-out and app updates, but not uninstall.
    // Android backup is disabled for this application.
    static synchronized String targetId(Context context) {
        SharedPreferences store = context.getSharedPreferences(TARGET_PREFERENCES, Context.MODE_PRIVATE);
        String current = store.getString("android", null);
        if (IncidentNoticeContract.validToken(current)) return current;
        String created = UUID.randomUUID().toString();
        if (!store.edit().putString("android", created).commit()) {
            throw new IllegalStateException("Notification target storage unavailable");
        }
        return created;
    }

    static boolean enabled(Context context) {
        NotificationManager manager = context.getSystemService(NotificationManager.class);
        return manager != null && manager.areNotificationsEnabled();
    }

    // No incident, vault, site or account data crosses this boundary. Reusing
    // the opaque tag updates an outstanding notice after an uncertain reply.
    static JSONObject show(VaultActivity activity, String token) throws JSONException {
        String tag = IncidentNoticeContract.tag(token);
        if (!enabled(activity)) throw new SecurityException();
        NotificationManager manager = activity.getSystemService(NotificationManager.class);
        manager.createNotificationChannel(new NotificationChannel(IncidentNoticeContract.CHANNEL,
            activity.getString(R.string.security_notice_channel), NotificationManager.IMPORTANCE_DEFAULT));
        Intent open = new Intent(activity, VaultActivity.class)
            .putExtra(IncidentNoticeContract.REVIEW_EXTRA, true)
            .addFlags(Intent.FLAG_ACTIVITY_CLEAR_TOP | Intent.FLAG_ACTIVITY_SINGLE_TOP);
        PendingIntent intent = PendingIntent.getActivity(activity, 0, open,
            PendingIntent.FLAG_IMMUTABLE | PendingIntent.FLAG_UPDATE_CURRENT);
        Notification notice = new Notification.Builder(activity, IncidentNoticeContract.CHANNEL)
            .setSmallIcon(R.drawable.vault_monochrome)
            .setContentTitle(IncidentNoticeContract.TITLE)
            .setContentText(IncidentNoticeContract.BODY)
            .setContentIntent(intent)
            .setAutoCancel(true)
            .setOnlyAlertOnce(true)
            .setVisibility(Notification.VISIBILITY_PRIVATE)
            .build();
        manager.notify(tag, 1, notice);
        return new JSONObject().put("receipt", UUID.randomUUID().toString());
    }
}
