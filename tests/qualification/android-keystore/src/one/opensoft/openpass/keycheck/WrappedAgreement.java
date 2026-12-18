package one.opensoft.openpass.keycheck;

import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.Arrays;
import javax.crypto.Cipher;
import javax.crypto.KeyAgreement;

/** Compatibility transport only. The Keystore AES key never leaves secure hardware.
 * The P-256 private key is software material, used transiently after authentication. */
public final class WrappedAgreement {
    private WrappedAgreement() {}

    public static KeyPair generate() throws GeneralSecurityException {
        KeyPairGenerator gen = KeyPairGenerator.getInstance("EC");
        gen.initialize(new ECGenParameterSpec("secp256r1"));
        return gen.generateKeyPair();
    }

    public static byte[] point(PublicKey key) throws GeneralSecurityException {
        byte[] spki = key.getEncoded();
        if (spki.length != 91 || spki[26] != 4) throw new GeneralSecurityException();
        return Arrays.copyOfRange(spki, 26, 91);
    }

    public static byte[] seal(Cipher operation, KeyPair pair, byte[] binding) throws GeneralSecurityException {
        if (operation.getIV().length != 12) throw new GeneralSecurityException();
        byte[] pkcs8 = pair.getPrivate().getEncoded();
        try {
            operation.updateAAD(binding);
            operation.updateAAD(point(pair.getPublic()));
            return operation.doFinal(pkcs8);
        } finally { Arrays.fill(pkcs8, (byte) 0); }
    }

    public static byte[] exchange(Cipher operation, byte[] sealed, byte[] binding, byte[] ours, byte[] peer)
            throws GeneralSecurityException {
        if (ours.length != 65 || ours[0] != 4 || peer.length != 65 || peer[0] != 4 ||
                operation.getIV().length != 12) throw new GeneralSecurityException();
        KeyFactory factory = KeyFactory.getInstance("EC");
        // The prefix is the X.509 SubjectPublicKeyInfo for id-ecPublicKey and prime256v1.
        byte[] spki = new byte[91];
        byte[] prefix = {48,89,48,19,6,7,42,(byte)134,72,(byte)206,61,2,1,6,8,42,(byte)134,72,
            (byte)206,61,3,1,7,3,66,0};
        System.arraycopy(prefix, 0, spki, 0, prefix.length);
        System.arraycopy(peer, 0, spki, prefix.length, peer.length);
        PublicKey remote = factory.generatePublic(new X509EncodedKeySpec(spki));
        operation.updateAAD(binding);
        operation.updateAAD(ours);
        byte[] encoded = operation.doFinal(sealed);
        try {
            PrivateKey key = factory.generatePrivate(new PKCS8EncodedKeySpec(encoded));
            KeyAgreement agreement = KeyAgreement.getInstance("ECDH");
            agreement.init(key);
            agreement.doPhase(remote, true);
            byte[] secret = agreement.generateSecret();
            if (secret.length != 32) throw new GeneralSecurityException();
            return secret;
        } finally { Arrays.fill(encoded, (byte) 0); }
    }
}
