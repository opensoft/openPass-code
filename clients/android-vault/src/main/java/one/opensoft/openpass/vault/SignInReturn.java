package one.opensoft.openpass.vault;

/** Validate the raw redirect before giving a one-use code to the original vault page. */
final class SignInReturn {
    static final long TIMEOUT_MS = 300_000;
    static final String FINISH = "/auth/android/finish";
    private static final String APP_LINK = "/auth/android/return";

    private SignInReturn() {}

    static String code(String origin, String uri, boolean viaAppLink, long expires, long now) {
        String prefix = origin + (viaAppLink ? APP_LINK : FINISH) + "#";
        if (now >= expires || uri == null || uri.length() != prefix.length() + 43 ||
                !uri.startsWith(prefix)) return null;
        String value = uri.substring(prefix.length());
        return value.matches("[a-zA-Z0-9_-]{43}") ? value : null;
    }
}
