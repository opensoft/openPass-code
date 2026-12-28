package one.opensoft.openpass.vault;

/** Host-side checks for the Android notification's fixed, private envelope. */
public final class IncidentNoticeContractTest {
    private IncidentNoticeContractTest() {}

    public static void main(String[] args) {
        String token = "11111111-1111-4111-8111-111111111111";
        if (!IncidentNoticeContract.validToken(token) ||
                IncidentNoticeContract.validToken("https://example.test")) {
            throw new AssertionError("Notification target must be opaque");
        }
        String tag = IncidentNoticeContract.tag(token);
        if (!tag.equals("openpass-security-" + token) ||
                !tag.equals(IncidentNoticeContract.tag(token.toUpperCase(java.util.Locale.ROOT)))) {
            throw new AssertionError("Retry must replace the same opaque notice");
        }
        String envelope = IncidentNoticeContract.TITLE + IncidentNoticeContract.BODY +
            IncidentNoticeContract.CHANNEL + tag;
        for (String protectedValue : new String[] { "example.test", "@", "vault-", "password" }) {
            if (envelope.contains(protectedValue)) throw new AssertionError("Protected detail in notice");
        }
        for (String invalid : new String[] { "", "https://example.test", token + "\nsite", "account@example.test" }) {
            try {
                IncidentNoticeContract.tag(invalid);
                throw new AssertionError("Accepted an untrusted notification tag");
            } catch (IllegalArgumentException expected) { /* Refused. */ }
        }
        String home = "https://vault.example.test/";
        String review = IncidentNoticeContract.reviewUrl(home);
        if (!review.equals(home + "?security=review") ||
                !IncidentNoticeContract.isVaultEntry(home, home) ||
                !IncidentNoticeContract.isVaultEntry(home, review) ||
                IncidentNoticeContract.isVaultEntry(home, home + "?security=example.test") ||
                IncidentNoticeContract.isVaultEntry(home, home + "other") ||
                review.contains(token) || review.contains("example.test/login")) {
            throw new AssertionError("Review entry must be exact and generic");
        }
        System.out.println("Android generic notice, replacement tag and review entry checks passed");
    }
}
