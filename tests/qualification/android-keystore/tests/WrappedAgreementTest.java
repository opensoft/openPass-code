package one.opensoft.openpass.keycheck;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.MessageDigest;
import java.util.Arrays;
import javax.crypto.Cipher;
import javax.crypto.KeyAgreement;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;
import static one.opensoft.openpass.keycheck.CheckReport.Protection.*;
import static one.opensoft.openpass.keycheck.CheckReport.Step.*;

/** Plain JCA interoperability and negative controls. No claim of device hardware protection. */
public final class WrappedAgreementTest {
    static void check(boolean passed) {
        if (!passed) throw new AssertionError();
    }
    static Cipher decrypt(SecretKey key, byte[] iv) throws Exception {
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.DECRYPT_MODE, key, new GCMParameterSpec(128, iv));
        return cipher;
    }
    static void reject(SecretKey key, byte[] iv, byte[] sealed, byte[] binding, byte[] own, byte[] remote)
            throws Exception {
        try {
            WrappedAgreement.exchange(decrypt(key, iv), sealed, binding, own, remote);
        } catch (GeneralSecurityException expected) { return; }
        throw new AssertionError("Modified material accepted");
    }
    static byte[] changed(byte[] b) {
        byte[] result = b.clone();
        result[b.length - 1] ^= 1;
        return result;
    }
    public static void main(String[] args) throws Exception {
        KeyGenerator aes = KeyGenerator.getInstance("AES");
        aes.init(256);
        SecretKey key = aes.generateKey();
        byte[] binding = "openpass-compat-v1:test:id:signer".getBytes(StandardCharsets.US_ASCII);
        KeyPair phone = WrappedAgreement.generate();
        Cipher wrap = Cipher.getInstance("AES/GCM/NoPadding");
        wrap.init(Cipher.ENCRYPT_MODE,key);
        byte[] sealed = WrappedAgreement.seal(wrap, phone, binding);
        byte[] own = WrappedAgreement.point(phone.getPublic());
        byte[] iv = wrap.getIV();
        for (int i = 0; i < 3; ++i) {
            KeyPair peer = WrappedAgreement.generate();
            KeyAgreement other = KeyAgreement.getInstance("ECDH");
            other.init(peer.getPrivate());
            other.doPhase(phone.getPublic(), true);
            byte[] point = WrappedAgreement.point(peer.getPublic());
            byte[] shared = WrappedAgreement.exchange(decrypt(key,iv), sealed, binding, own, point);
            check(MessageDigest.isEqual(shared, other.generateSecret()));
            Arrays.fill(shared, (byte)0);
            reject(aes.generateKey(),iv,sealed,binding,own,point);
            reject(key,changed(iv),sealed,binding,own,point);
            reject(key,iv,changed(sealed),binding,own,point);
            reject(key,iv,sealed,changed(binding),own,point);
            reject(key,iv,sealed,binding,changed(own),point);
            reject(key,iv,sealed,binding,own,new byte[65]);
            reject(key,iv,sealed,binding,own,Arrays.copyOf(point,64));
        }
        for (int i = 0; i <= 4; i++) {
            CheckReport r = new CheckReport(SKIPPED, TEE, STRONGBOX, "Available", true);
            while (r.step() != FINISH) r.record(r.step(), r.step().ordinal() != i);
            check(!r.qualifies(false));
            r.keysRemoved();
            check(!r.qualifies(true));
            check(r.qualifies(false) == (i == 0));
            CheckReport.ReturnHint hint = new CheckReport.ReturnHint();
            hint.complete(r, false);
            check("qualified".equals(hint.status()) == (i == 0));
            check(r.summary("test","12","test","41").contains("Compatibility mode"));
        }
        for (CheckReport.Protection missing : new CheckReport.Protection[]{UNPROTECTED,POLICY,UNAVAILABLE,SKIPPED}) {
            for (boolean aesMissing : new boolean[]{true,false}) {
                CheckReport r = new CheckReport(SKIPPED, aesMissing ? missing : TEE, aesMissing ? TEE : missing, "", true);
                while (r.step() != FINISH) r.record(r.step(),true);
                r.keysRemoved();
                check(!r.qualifies(false));
            }
        }
        System.out.println("PASS: agreement round trips, binding, tamper, missing hardware and qualification failures");
    }
}
