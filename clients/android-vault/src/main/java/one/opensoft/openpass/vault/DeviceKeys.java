package one.opensoft.openpass.vault;

import android.content.Context;
import android.content.SharedPreferences;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyInfo;
import android.security.keystore.KeyProperties;
import android.util.Base64;
import java.security.KeyFactory;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.PrivateKey;
import java.security.Signature;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.Arrays;
import java.util.UUID;
import javax.crypto.KeyAgreement;
import org.json.JSONObject;

/** One hardware-backed signing gate and one agreement key per vault and provider binding. */
final class DeviceKeys {
    private static final String STORE = "AndroidKeyStore";
    private static final int AUTH = KeyProperties.AUTH_BIOMETRIC_STRONG | KeyProperties.AUTH_DEVICE_CREDENTIAL;
    private static final int B64 = Base64.NO_WRAP | Base64.NO_PADDING | Base64.URL_SAFE;
    private final SharedPreferences ids;
    private final KeyStore store;
    private final String scope;
    private final boolean account;
    private final int auth;
    private final String signing;
    private final String agreement;

    static String encode(byte[] data) { return Base64.encodeToString(data, B64); }

    DeviceKeys(Context context, String scope, boolean account, boolean biometricOnly) throws Exception {
        this.account = account;
        auth = biometricOnly ? KeyProperties.AUTH_BIOMETRIC_STRONG : AUTH;
        if (!scope.matches("[a-zA-Z0-9_-]{43}")) throw new SecurityException();
        this.scope = scope;
        ids = context.getSharedPreferences(account ? "account-devices" : "vault-devices", Context.MODE_PRIVATE);
        store = KeyStore.getInstance(STORE);
        store.load(null);
        signing = (account ? "openpass.account." : "openpass.verify.") + scope;
        agreement = "openpass.agree." + scope;
    }

    private void generate(String alias, boolean verify) throws Exception {
        KeyGenParameterSpec.Builder spec = new KeyGenParameterSpec.Builder(alias,
            verify ? KeyProperties.PURPOSE_SIGN : KeyProperties.PURPOSE_AGREE_KEY)
            .setAlgorithmParameterSpec(new ECGenParameterSpec("secp256r1"));
        if (verify) spec.setDigests(KeyProperties.DIGEST_SHA256)
            .setUserAuthenticationRequired(true).setUserAuthenticationParameters(0, auth);
        KeyPairGenerator generator = KeyPairGenerator.getInstance("EC", STORE);
        generator.initialize(spec.build());
        generator.generateKeyPair();
    }

    private PrivateKey key(String alias) throws Exception {
        PrivateKey privateKey = (PrivateKey) store.getKey(alias, null);
        KeyInfo info = KeyFactory.getInstance("EC", STORE).getKeySpec(privateKey, KeyInfo.class);
        if (privateKey.getEncoded() != null ||
            (info.getSecurityLevel() != KeyProperties.SECURITY_LEVEL_TRUSTED_ENVIRONMENT &&
             info.getSecurityLevel() != KeyProperties.SECURITY_LEVEL_STRONGBOX)) throw new SecurityException();
        if (alias.equals(signing) && (!info.isUserAuthenticationRequired() ||
            info.getUserAuthenticationType() != auth ||
            info.getUserAuthenticationValidityDurationSeconds() > 0 ||
            !info.isUserAuthenticationRequirementEnforcedBySecureHardware())) throw new SecurityException();
        return privateKey;
    }

    private String point(String alias) throws Exception {
        key(alias);
        byte[] spki = store.getCertificate(alias).getPublicKey().getEncoded();
        if (spki.length != 91 || spki[26] != 4) throw new SecurityException();
        return encode(Arrays.copyOfRange(spki, 26, 91));
    }

    JSONObject lookup() throws Exception {
        String id = ids.getString(scope, null);
        if (id == null) return new JSONObject();
        JSONObject device = new JSONObject().put("id", id).put("signing", point(signing));
        return account ? device : device.put("agreement", point(agreement));
    }

    JSONObject create() throws Exception {
        // A retried or cancelled request never overwrites an existing private key.
        if (ids.contains(scope)) return lookup();
        generate(signing, true);
        if (!account) generate(agreement, false);
        key(signing);
        if (!account) key(agreement);
        if (!ids.edit().putString(scope, UUID.randomUUID().toString()).commit()) throw new SecurityException();
        return lookup();
    }

    void check(String id) {
        if (!id.equals(ids.getString(scope, null))) throw new SecurityException();
    }

    void forget(String id) throws Exception {
        if (account) throw new SecurityException();
        check(id);
        store.deleteEntry(signing);
        store.deleteEntry(agreement);
        ids.edit().remove(scope).apply();
    }

    Signature begin() throws Exception {
        Signature proof = Signature.getInstance("SHA256withECDSA");
        proof.initSign(key(signing));
        return proof;
    }

    // Sign a purpose-specific proof. This path never opens the agreement key.
    JSONObject verifyOnly(Signature proof, String nonce) throws Exception {
        if (!nonce.matches("[a-zA-Z0-9_-]{43}")) throw new SecurityException();
        String prefix = account ? "openpass-account-device-v1:" : "openpass-verify-only-v1:";
        proof.update((prefix + nonce).getBytes(java.nio.charset.StandardCharsets.US_ASCII));
        return new JSONObject().put("proof", encode(proof.sign()));
    }

    // Called only inside the successful, matching BiometricPrompt operation.
    JSONObject finish(Signature proof, String nonce, String peer) throws Exception {
        if (account || !nonce.matches("[a-zA-Z0-9_-]{43}") || !peer.matches("[a-zA-Z0-9_-]{87}")) throw new SecurityException();
        proof.update(nonce.getBytes(java.nio.charset.StandardCharsets.US_ASCII));
        byte[] signed = proof.sign();
        byte[] raw = Base64.decode(peer, B64);
        byte[] spki = store.getCertificate(agreement).getPublicKey().getEncoded().clone();
        if (spki.length != 91 || raw.length != 65 || raw[0] != 4) throw new SecurityException();
        System.arraycopy(raw, 0, spki, 26, 65);
        KeyAgreement exchange = KeyAgreement.getInstance("ECDH", STORE);
        exchange.init(key(agreement));
        exchange.doPhase(KeyFactory.getInstance("EC").generatePublic(new X509EncodedKeySpec(spki)), true);
        byte[] secret = exchange.generateSecret();
        try {
            return new JSONObject().put("proof", encode(signed)).put("shared", encode(secret));
        } finally { Arrays.fill(secret, (byte) 0); }
    }
}
