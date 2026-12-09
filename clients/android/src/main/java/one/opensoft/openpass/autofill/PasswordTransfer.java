package one.opensoft.openpass.autofill;

import org.json.JSONException;
import org.json.JSONObject;
import org.json.JSONTokener;

import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.util.Arrays;
import java.util.Base64;
import javax.crypto.Cipher;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.PBEKeySpec;
import javax.crypto.spec.SecretKeySpec;

final class PasswordTransfer {
    static final int MAX_FILE_BYTES = 16_384;
    private static final long LIFETIME_MS = 3_600_000;
    private static final long MAX_SAFE_INTEGER = 9_007_199_254_740_991L;
    private static final String FORMAT = "openpass-android-password-autofill-v1";

    private PasswordTransfer() {}

    record Login(String username, String password, long revision, long expiresAt) {}

    static Login open(byte[] file, char[] passphrase, String packageName, String signerSha256, long now)
            throws GeneralSecurityException, JSONException, CharacterCodingException {
        if (file.length == 0 || file.length > MAX_FILE_BYTES || passphrase.length < 16 || passphrase.length > 256 ||
                !validTarget(packageName, signerSha256)) {
            throw invalid();
        }

        JSONObject envelope = decodeObject(file);
        if (envelope.length() != 4 || !FORMAT.equals(envelope.get("format"))) throw invalid();
        byte[] salt = decodeBase64(envelope, "salt");
        byte[] iv = decodeBase64(envelope, "iv");
        byte[] sealed = decodeBase64(envelope, "data");
        if (salt.length != 16 || iv.length != 12 || sealed.length <= 16) throw invalid();

        byte[] key = derive(passphrase, salt);
        byte[] cleartext = null;
        try {
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.DECRYPT_MODE, new SecretKeySpec(key, "AES"), new GCMParameterSpec(128, iv));
            cipher.updateAAD(String.join("\n", FORMAT, packageName, signerSha256).getBytes(StandardCharsets.UTF_8));
            cleartext = cipher.doFinal(sealed);
            return parseLogin(cleartext, packageName, signerSha256, now);
        } finally {
            Arrays.fill(key, (byte) 0);
            if (cleartext != null) Arrays.fill(cleartext, (byte) 0);
        }
    }

    private static Login parseLogin(byte[] cleartext, String packageName, String signerSha256, long now)
            throws JSONException, CharacterCodingException {
        JSONObject login = decodeObject(cleartext);
        if (login.length() != 7 || !packageName.equals(login.get("packageName")) ||
                !signerSha256.equals(login.get("signerSha256"))) throw invalid();

        long issuedAt = integer(login, "issuedAt");
        long expiresAt = integer(login, "expiresAt");
        if (issuedAt > now || expiresAt != issuedAt + LIFETIME_MS || now >= expiresAt) throw invalid();

        String username = string(login, "username", 0, 240);
        String password = string(login, "password", 1, 400);
        return new Login(username, password, integer(login, "revision"), expiresAt);
    }

    private static boolean validTarget(String packageName, String signerSha256) {
        return packageName.length() <= 255 &&
                packageName.matches("[a-zA-Z][a-zA-Z0-9_]*(\\.[a-zA-Z][a-zA-Z0-9_]*)+") &&
                signerSha256.matches("[0-9a-f]{64}");
    }

    private static JSONObject decodeObject(byte[] data) throws JSONException, CharacterCodingException {
        var decoder = StandardCharsets.UTF_8.newDecoder();
        var input = new JSONTokener(decoder.decode(ByteBuffer.wrap(data)).toString());
        Object value = input.nextValue();
        if (!(value instanceof JSONObject object) || input.nextClean() != 0) throw invalid();
        return object;
    }

    private static byte[] decodeBase64(JSONObject object, String name) throws JSONException {
        String text = string(object, name, 1, MAX_FILE_BYTES);
        if (!text.matches("[A-Za-z0-9_-]+")) throw invalid();
        byte[] bytes = Base64.getUrlDecoder().decode(text);
        if (!Base64.getUrlEncoder().withoutPadding().encodeToString(bytes).equals(text)) throw invalid();
        return bytes;
    }

    private static String string(JSONObject object, String name, int min, int max) throws JSONException {
        if (!(object.get(name) instanceof String text) || text.length() < min || text.length() > max) throw invalid();
        return text;
    }

    private static long integer(JSONObject object, String name) throws JSONException {
        Object value = object.get(name);
        if (!(value instanceof Integer || value instanceof Long)) throw invalid();
        long number = ((Number) value).longValue();
        if (number < 1 || number > MAX_SAFE_INTEGER) throw invalid();
        return number;
    }

    private static byte[] derive(char[] passphrase, byte[] salt) throws GeneralSecurityException {
        var spec = new PBEKeySpec(passphrase, salt, 600_000, 256);
        try {
            return SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256").generateSecret(spec).getEncoded();
        } finally {
            spec.clearPassword();
        }
    }

    private static IllegalArgumentException invalid() {
        return new IllegalArgumentException("Invalid Android password transfer");
    }
}
