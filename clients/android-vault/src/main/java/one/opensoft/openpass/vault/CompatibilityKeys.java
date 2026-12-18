package one.opensoft.openpass.vault;

import android.content.Context;
import android.content.SharedPreferences;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyInfo;
import android.security.keystore.KeyProperties;
import android.util.Base64;
import java.nio.charset.StandardCharsets;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.PrivateKey;
import java.security.Signature;
import java.security.spec.ECGenParameterSpec;
import java.util.Arrays;
import java.util.UUID;
import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.GCMParameterSpec;
import one.opensoft.openpass.keycheck.WrappedAgreement;
import org.json.JSONObject;

/** Two non-exportable, per-operation biometric keys, separate from the standard method.
 * Only the sealed agreement key and public metadata are local. No vault envelope or offline unlock. */
final class CompatibilityKeys {
    private static final String STORE = "AndroidKeyStore";
    private static final int BIO = KeyProperties.AUTH_BIOMETRIC_STRONG;
    private final SharedPreferences records;
    private final String scope, signing, wrapping;
    private final KeyStore store;

    CompatibilityKeys(Context context, String scope) throws Exception {
        if (!scope.matches("[a-zA-Z0-9_-]{43}") ||
                context.getSharedPreferences("vault-devices", Context.MODE_PRIVATE).contains(scope)) {
            throw new SecurityException();
        }
        this.scope = scope;
        records = context.getSharedPreferences("openpass-compat-v1", Context.MODE_PRIVATE);
        signing = "openpass.compat.sign." + scope;
        wrapping = "openpass.compat.wrap." + scope;
        store = KeyStore.getInstance(STORE);
        store.load(null);
    }

    boolean exists() { return records.contains(scope); }

    private static KeyGenParameterSpec.Builder policy(String name, int usage) {
        return new KeyGenParameterSpec.Builder(name, usage)
                .setUserAuthenticationRequired(true).setUserAuthenticationParameters(0, BIO)
                .setInvalidatedByBiometricEnrollment(true);
    }

    private static void enforce(KeyInfo info, int purposes) {
        int level = info.getSecurityLevel();
        int duration = info.getUserAuthenticationValidityDurationSeconds();
        if ((level != KeyProperties.SECURITY_LEVEL_TRUSTED_ENVIRONMENT &&
             level != KeyProperties.SECURITY_LEVEL_STRONGBOX) ||
             info.getKeySize() != 256 || info.getPurposes() != purposes ||
             !info.isUserAuthenticationRequired() || info.getUserAuthenticationType() != BIO ||
             (duration != 0 && duration != -1) ||
             !info.isUserAuthenticationRequirementEnforcedBySecureHardware() ||
             !info.isInvalidatedByBiometricEnrollment()) throw new SecurityException();
    }

    private PrivateKey signingKey() throws Exception {
        PrivateKey key = (PrivateKey) store.getKey(signing, null);
        if (key == null || key.getEncoded() != null) throw new SecurityException();
        enforce(KeyFactory.getInstance("EC", STORE).getKeySpec(key, KeyInfo.class), KeyProperties.PURPOSE_SIGN);
        return key;
    }

    private SecretKey wrappingKey() throws Exception {
        SecretKey key = (SecretKey) store.getKey(wrapping, null);
        if (key == null || key.getEncoded() != null) throw new SecurityException();
        enforce((KeyInfo) SecretKeyFactory.getInstance("AES", STORE).getKeySpec(key, KeyInfo.class),
                KeyProperties.PURPOSE_ENCRYPT | KeyProperties.PURPOSE_DECRYPT);
        return key;
    }

    private String signingPoint() throws Exception {
        signingKey();
        return DeviceKeys.encode(WrappedAgreement.point(store.getCertificate(signing).getPublicKey()));
    }

    Cipher beginCreation() throws Exception {
        if (exists()) throw new SecurityException();
        discardUnregistered();
        KeyPairGenerator sig = KeyPairGenerator.getInstance("EC", STORE);
        sig.initialize(policy(signing, KeyProperties.PURPOSE_SIGN)
            .setAlgorithmParameterSpec(new ECGenParameterSpec("secp256r1"))
            .setDigests(KeyProperties.DIGEST_SHA256).build());
        sig.generateKeyPair();
        signingKey();
        KeyGenerator aes = KeyGenerator.getInstance("AES", STORE);
        aes.init(policy(wrapping, KeyProperties.PURPOSE_ENCRYPT | KeyProperties.PURPOSE_DECRYPT)
            .setKeySize(256).setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE).build());
        aes.generateKey();
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.ENCRYPT_MODE, wrappingKey());
        return cipher;
    }

    private byte[] binding(String id) throws Exception {
        return ("openpass-compat-v1:" + scope + ":" + id + ":" + signingPoint())
            .getBytes(StandardCharsets.US_ASCII);
    }

    JSONObject create(Cipher approved) throws Exception {
        if (exists()) throw new SecurityException();
        String id = UUID.randomUUID().toString();
        KeyPair pair = WrappedAgreement.generate();
        byte[] sealed = WrappedAgreement.seal(approved, pair, binding(id));
        JSONObject record = new JSONObject().put("id", id)
            .put("agreement", DeviceKeys.encode(WrappedAgreement.point(pair.getPublic())))
            .put("iv", DeviceKeys.encode(approved.getIV())).put("sealed", DeviceKeys.encode(sealed));
        if (!records.edit().putString(scope, record.toString()).commit()) throw new SecurityException();
        return lookup();
    }

    private JSONObject read(String id) throws Exception {
        JSONObject saved = new JSONObject(records.getString(scope, ""));
        if (!id.equals(saved.getString("id"))) throw new SecurityException();
        return saved;
    }

    JSONObject lookup() throws Exception {
        if (!exists()) return new JSONObject();
        JSONObject saved = new JSONObject(records.getString(scope, ""));
        wrappingKey();
        return new JSONObject().put("id", saved.getString("id")).put("signing", signingPoint())
            .put("agreement", saved.getString("agreement"));
    }

    Signature beginProof(String id) throws Exception {
        read(id);
        Signature s = Signature.getInstance("SHA256withECDSA");
        s.initSign(signingKey());
        return s;
    }

    static String sign(Signature approved, String nonce, boolean verifyOnly) throws Exception {
        if (!nonce.matches("[a-zA-Z0-9_-]{43}")) throw new SecurityException();
        String challenge = verifyOnly ? "openpass-verify-only-v1:" + nonce : nonce;
        approved.update(challenge.getBytes(StandardCharsets.US_ASCII));
        return DeviceKeys.encode(approved.sign());
    }

    private static byte[] bytes(String value) {
        byte[] raw = Base64.decode(value, Base64.URL_SAFE | Base64.NO_WRAP | Base64.NO_PADDING);
        if (!DeviceKeys.encode(raw).equals(value)) throw new SecurityException();
        return raw;
    }

    Cipher beginExchange(String id) throws Exception {
        byte[] iv = bytes(read(id).getString("iv"));
        if (iv.length != 12) throw new SecurityException();
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.DECRYPT_MODE, wrappingKey(), new GCMParameterSpec(128, iv));
        return cipher;
    }

    JSONObject finish(String id, String peer, String proof, Cipher approved) throws Exception {
        JSONObject record = read(id);
        if (!Arrays.equals(approved.getIV(), bytes(record.getString("iv")))) throw new SecurityException();
        byte[] shared = WrappedAgreement.exchange(approved, bytes(record.getString("sealed")), binding(id),
            bytes(record.getString("agreement")), bytes(peer));
        try {
            return new JSONObject().put("proof", proof).put("shared", DeviceKeys.encode(shared));
        } finally { Arrays.fill(shared, (byte) 0); }
    }

    void forget(String id) throws Exception {
        read(id);
        destroyKeys();
        if (!records.edit().remove(scope).commit()) throw new SecurityException();
    }

    void discardUnregistered() throws Exception {
        if (!exists()) destroyKeys();
    }

    private void destroyKeys() throws Exception {
        try { store.deleteEntry(wrapping); } finally { store.deleteEntry(signing); }
    }
}
