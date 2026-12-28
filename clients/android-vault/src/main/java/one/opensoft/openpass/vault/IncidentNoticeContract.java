package one.opensoft.openpass.vault;

import java.util.Locale;
import java.util.regex.Pattern;

final class IncidentNoticeContract {
    static final String TITLE = "openPass";
    static final String BODY = "openPass has a security notice to review.";
    static final String CHANNEL = "openpass-security-notices";
    private static final Pattern TOKEN = Pattern.compile(
        "[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}");

    private IncidentNoticeContract() {}

    static boolean validToken(String token) {
        return token != null && TOKEN.matcher(token).matches();
    }

    static String tag(String token) {
        if (!validToken(token)) {
            throw new IllegalArgumentException("Invalid notification token");
        }
        return "openpass-security-" + token.toLowerCase(Locale.ROOT);
    }
}
