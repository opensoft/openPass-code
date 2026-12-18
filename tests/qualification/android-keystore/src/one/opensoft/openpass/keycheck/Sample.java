package one.opensoft.openpass.keycheck;

import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyInfo;
import android.security.keystore.KeyProperties;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.SecureRandom;
import java.security.Signature;
import java.security.spec.ECGenParameterSpec;
import java.util.Arrays;
import javax.crypto.Cipher;
import javax.crypto.KeyAgreement;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.GCMParameterSpec;
import one.opensoft.openpass.keycheck.CheckReport.Protection;

/** Single worker only. No vault code, app storage, network, or caller-supplied samples. */
final class Sample {
    private static final String STORE = "AndroidKeyStore";
    private static final String AES = "keycheck.synthetic.aes";
    private static final String EC = "keycheck.synthetic.sign";
    private static final String AGREEMENT = "keycheck.synthetic.agree";
    private final SecureRandom random = new SecureRandom();
    private byte[] iv, sealed, digest;
    private byte[] ours, peer;
    private static final byte[] TEST = "openpass-qualification-v1".getBytes(java.nio.charset.StandardCharsets.US_ASCII);

    private KeyStore store() throws Exception {
        KeyStore ks = KeyStore.getInstance(STORE);
        ks.load(null);
        return ks;
    }

    void clear() throws Exception {
        for (byte[] b : new byte[][] {iv, sealed, digest}) if (b != null) Arrays.fill(b, (byte) 0);
        iv = sealed = digest = ours = peer = null;
        KeyStore ks = store();
        boolean clean = true;
        for (String alias : new String[] {AES, EC, AGREEMENT}) {
            try {
                ks.deleteEntry(alias);
                if (ks.containsAlias(alias)) clean = false;
            } catch (GeneralSecurityException e) {
                clean = false; // Still attempt to clear the other aliases.
            }
        }
        if (!clean) throw new GeneralSecurityException();
    }

    private static KeyGenParameterSpec.Builder policy(String alias, int purpose) {
        return new KeyGenParameterSpec.Builder(alias, purpose)
            .setUserAuthenticationRequired(true)
            .setUserAuthenticationParameters(0, KeyProperties.AUTH_BIOMETRIC_STRONG)
            .setInvalidatedByBiometricEnrollment(true);
    }

    private static Protection hardware(KeyInfo info) {
        if (info.getKeySize() != 256) return Protection.POLICY;
        int level = info.getSecurityLevel();
        if (level == KeyProperties.SECURITY_LEVEL_TRUSTED_ENVIRONMENT) return Protection.TEE;
        if (level == KeyProperties.SECURITY_LEVEL_STRONGBOX) return Protection.STRONGBOX;
        return Protection.UNPROTECTED;
    }

    private static Protection check(KeyInfo info) {
        Protection backing = hardware(info);
        if (!backing.ready()) return backing;
        int duration = info.getUserAuthenticationValidityDurationSeconds();
        if (!info.isUserAuthenticationRequired() || (duration != 0 && duration != -1)
                || info.getUserAuthenticationType() != KeyProperties.AUTH_BIOMETRIC_STRONG
                || !info.isUserAuthenticationRequirementEnforcedBySecureHardware()
                || !info.isInvalidatedByBiometricEnrollment()) return Protection.POLICY;
        return backing;
    }

    // Exercise the vault's hardware agreement primitive with a disposable local peer.
    // No server, registration or key material from the vault participates.
    Protection testAgreement() throws Exception {
        ECGenParameterSpec curve = new ECGenParameterSpec("secp256r1");
        KeyPairGenerator device = KeyPairGenerator.getInstance("EC", STORE);
        device.initialize(new KeyGenParameterSpec.Builder(AGREEMENT, KeyProperties.PURPOSE_AGREE_KEY)
                .setAlgorithmParameterSpec(curve).build());
        KeyPair local = device.generateKeyPair();
        if (local.getPrivate().getEncoded() != null) return Protection.UNPROTECTED;
        Protection backing = hardware(KeyFactory.getInstance("EC", STORE)
                .getKeySpec(local.getPrivate(), KeyInfo.class));
        if (!backing.ready()) return backing;
        KeyPairGenerator other = KeyPairGenerator.getInstance("EC");
        other.initialize(curve);
        KeyPair peer = other.generateKeyPair();
        KeyAgreement a = KeyAgreement.getInstance("ECDH", STORE);
        KeyAgreement b = KeyAgreement.getInstance("ECDH");
        a.init(local.getPrivate());
        b.init(peer.getPrivate());
        a.doPhase(peer.getPublic(), true);
        b.doPhase(local.getPublic(), true);
        byte[] left = a.generateSecret();
        byte[] right = null;
        try {
            right = b.generateSecret();
            if (left.length != 32 || !MessageDigest.isEqual(left, right)) return Protection.MISMATCH;
            return backing;
        } finally {
            Arrays.fill(left, (byte) 0);
            if (right != null) Arrays.fill(right, (byte) 0);
        }
    }

    Protection prepareAes() throws Exception {
        KeyGenerator g = KeyGenerator.getInstance("AES", STORE);
        g.init(policy(AES, KeyProperties.PURPOSE_ENCRYPT | KeyProperties.PURPOSE_DECRYPT)
            .setKeySize(256).setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE).build());
        SecretKey k = g.generateKey();
        if (k.getEncoded() != null) throw new GeneralSecurityException();
        return check((KeyInfo) SecretKeyFactory.getInstance("AES", STORE).getKeySpec(k, KeyInfo.class));
    }

    Protection prepareSigning() throws Exception {
        KeyPairGenerator g = KeyPairGenerator.getInstance("EC", STORE);
        g.initialize(policy(EC, KeyProperties.PURPOSE_SIGN)
            .setAlgorithmParameterSpec(new ECGenParameterSpec("secp256r1"))
            .setDigests(KeyProperties.DIGEST_SHA256).build());
        PrivateKey k = g.generateKeyPair().getPrivate();
        if (k.getEncoded() != null) throw new GeneralSecurityException();
        return check(KeyFactory.getInstance("EC", STORE).getKeySpec(k, KeyInfo.class));
    }

    Cipher cipher(boolean encrypt) throws Exception {
        Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
        SecretKey key = (SecretKey) store().getKey(AES, null);
        if (encrypt) c.init(Cipher.ENCRYPT_MODE, key);
        else c.init(Cipher.DECRYPT_MODE, key, new GCMParameterSpec(128, iv));
        return c;
    }

    // Exercise the same binding, sealing and exchange as compatibility enrollment.
    // Retain only public points, sealed data and a digest of the expected test secret.
    void encryptAgreement(Cipher c) throws Exception {
        KeyPair device = WrappedAgreement.generate();
        KeyPair remote = WrappedAgreement.generate();
        ours = WrappedAgreement.point(device.getPublic());
        peer = WrappedAgreement.point(remote.getPublic());
        KeyAgreement expected = KeyAgreement.getInstance("ECDH");
        expected.init(remote.getPrivate());
        expected.doPhase(device.getPublic(), true);
        byte[] left = expected.generateSecret();
        try {
            digest = MessageDigest.getInstance("SHA-256").digest(left);
            sealed = WrappedAgreement.seal(c, device, TEST);
            iv = c.getIV();
        } finally { Arrays.fill(left, (byte) 0); }
    }

    void encrypt(Cipher c) throws Exception {
        byte[] data = new byte[32];
        random.nextBytes(data);
        try {
            digest = MessageDigest.getInstance("SHA-256").digest(data);
            sealed = c.doFinal(data);
            iv = c.getIV();
            if (iv.length != 12 || sealed.length != 48) throw new GeneralSecurityException();
        } finally {
            Arrays.fill(data, (byte) 0);
        }
    }

    // Use the same ciphertext and IV as the prompted positive control, but a fresh
    // operation with no prompt. A rejected operation alone cannot pass this test.
    boolean refusedWithoutPrompt() throws Exception {
        Cipher c = cipher(false);
        try {
            byte[] data = openSample(c);
            Arrays.fill(data, (byte) 0);
            return false;
        } catch (javax.crypto.BadPaddingException | javax.crypto.IllegalBlockSizeException ex) {
            return true;
        }
    }

    void decrypt(Cipher c) throws Exception {
        byte[] data = openSample(c);
        try {
            if (!MessageDigest.isEqual(digest, MessageDigest.getInstance("SHA-256").digest(data)))
                throw new GeneralSecurityException();
        } finally {
            Arrays.fill(data, (byte) 0);
        }
    }

    private byte[] openSample(Cipher c) throws Exception {
        return ours == null ? c.doFinal(sealed) : WrappedAgreement.exchange(c, sealed, TEST, ours, peer);
    }

    Signature signer() throws Exception {
        Signature s = Signature.getInstance("SHA256withECDSA");
        s.initSign((PrivateKey) store().getKey(EC, null));
        return s;
    }

    void signAndVerify(Signature s) throws Exception {
        byte[] challenge = new byte[32];
        random.nextBytes(challenge);
        s.update(challenge);
        byte[] proof = s.sign();
        Signature verifier = Signature.getInstance("SHA256withECDSA");
        verifier.initVerify(store().getCertificate(EC));
        verifier.update(challenge);
        if (!verifier.verify(proof)) throw new GeneralSecurityException();
        challenge[0] ^= 1;
        verifier.update(challenge);
        if (verifier.verify(proof)) throw new GeneralSecurityException();
    }
}
