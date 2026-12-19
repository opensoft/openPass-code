package one.opensoft.openpass.vault;

/** Host-side checks for the two separate Android return channels. */
public final class SignInReturnTest {
    private static final String ORIGIN = "https://vault.invalid";
    private static final String FINISH = ORIGIN + "/auth/android/finish#";
    private static final String LINK = ORIGIN + "/auth/android/return#";
    private static final String CODE = "a_-".repeat(14) + "Z";

    private SignInReturnTest() {}

    private static void check(String input, boolean link, long now, String expected) {
        String result = SignInReturn.code(ORIGIN, input, link, 300_000, now);
        if (!java.util.Objects.equals(expected, result)) throw new AssertionError("Unexpected sign-in result");
    }

    public static void main(String[] args) {
        for (boolean link : new boolean[] {false, true}) {
            String url = (link ? LINK : FINISH) + CODE;
            check(url, link, 299_999, CODE);
            check(url, link, 300_000, null);
            check(url, !link, 1, null);
            check(null, link, 1, null);
            for (String invalid : new String[] {
                    url.replace("https:", "http:"), url.replace(ORIGIN, ORIGIN + ".example"),
                    url.replace(ORIGIN, ORIGIN + "@other.invalid"), url.replace(ORIGIN, ORIGIN + ":444"),
                    url.replace("android/", "android/../android/"), url.replace("#", "?code="),
                    url.replace("#", "?x#"), url + "#", url + "x", url.substring(0, url.length() - 1),
                    url.replace("-", "%"), url.replace("_", "/"), url.replace("Z", "\\n") }) {
                check(invalid, link, 1, null);
            }
        }
        System.out.println("Auth Tab and App Link origin, path, fragment and deadline checks passed");
    }
}
