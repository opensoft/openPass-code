package one.opensoft.openpass.autofill;

import org.json.JSONObject;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.util.Arrays;
import java.util.Base64;

public final class TransferTests {
    private static final String TARGET = "one.opensoft.openpass.fixture";
    private static final String SIGNER = "31".repeat(32);
    private static final String PASSPHRASE = "café-only-synthetic-transfer";
    private static final String USERNAME = "android-qa@example.test";
    private static final String PASSWORD = "synthetic-transfer-password";

    public static void main(String[] arguments) throws Exception {
        byte[] file = Files.readAllBytes(Path.of(arguments[0]));
        long now = Long.parseLong(arguments[1]);
        var login = open(file, PASSPHRASE, TARGET, SIGNER, now);
        check(login.username().equals(USERNAME) && login.password().equals(PASSWORD), "login field round-trip");
        check(login.revision() == 2 && login.expiresAt() == now + 3_600_000, "revision and expiry round-trip");

        rejects(() -> open(file, "incorrect-synthetic-passphrase", TARGET, SIGNER, now), "wrong passphrase");
        rejects(() -> open(file, PASSPHRASE, TARGET + ".other", SIGNER, now), "wrong package");
        rejects(() -> open(file, PASSPHRASE, TARGET, "32".repeat(32), now), "wrong signer");
        rejects(() -> open(file, PASSPHRASE, TARGET, SIGNER, now - 1), "future issue time");
        rejects(() -> open(file, PASSPHRASE, TARGET, SIGNER, login.expiresAt()), "expired copy");

        JSONObject envelope = new JSONObject(new String(file, StandardCharsets.UTF_8));
        byte[] sealed = Base64.getUrlDecoder().decode(envelope.getString("data"));
        sealed[0] ^= 1;
        envelope.put("data", Base64.getUrlEncoder().withoutPadding().encodeToString(sealed));
        byte[] tampered = envelope.toString().getBytes(StandardCharsets.UTF_8);
        rejects(() -> open(tampered, PASSPHRASE, TARGET, SIGNER, now), "tampered copy");
        envelope.put("format", "openpass-ios-password-autofill-v1");
        byte[] substituted = envelope.toString().getBytes(StandardCharsets.UTF_8);
        rejects(() -> open(substituted, PASSPHRASE, TARGET, SIGNER, now), "different format");
        rejects(() -> open(new byte[16_385], PASSPHRASE, TARGET, SIGNER, now), "oversized copy");
        System.out.println("Android transfer: two round-trip checks and eight refusal checks passed.");
    }

    private static PasswordTransfer.Login open(byte[] data, String passphrase, String target, String signer, long now)
            throws Exception {
        char[] characters = passphrase.toCharArray();
        try {
            return PasswordTransfer.open(data, characters, target, signer, now);
        } finally {
            Arrays.fill(characters, '\0');
        }
    }

    private static void check(boolean matched, String label) {
        if (!matched) throw new AssertionError(label);
    }

    private static void rejects(TestCase test, String label) throws Exception {
        try {
            test.run();
        } catch (GeneralSecurityException | IllegalArgumentException expected) {
            return;
        }
        throw new AssertionError("Expected refusal: " + label);
    }

    @FunctionalInterface
    interface TestCase {
        void run() throws Exception;
    }
}
