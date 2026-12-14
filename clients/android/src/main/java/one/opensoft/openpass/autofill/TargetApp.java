package one.opensoft.openpass.autofill;

import android.content.pm.PackageManager;
import android.content.pm.Signature;
import android.content.pm.SigningInfo;
import android.os.Build;

import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;

record TargetApp(String packageName, String signerSha256) {
    @SuppressWarnings("deprecation")
    private static SigningInfo signingInfo(PackageManager packages, String packageName)
            throws PackageManager.NameNotFoundException {
        // The android12Qa build also runs on API 31 and 32.
        //noinspection ObsoleteSdkInt
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.TIRAMISU) {
            return packages.getPackageInfo(packageName, PackageManager.GET_SIGNING_CERTIFICATES).signingInfo;
        }
        return packages.getPackageInfo(packageName,
                PackageManager.PackageInfoFlags.of(PackageManager.GET_SIGNING_CERTIFICATES)).signingInfo;
    }

    static TargetApp installed(PackageManager packages, String packageName) {
        if (packageName.isEmpty() || packageName.length() > 255) return null;
        try {
            SigningInfo signing = signingInfo(packages, packageName);
            if (signing == null || signing.hasMultipleSigners()) return null;
            Signature[] history = signing.getSigningCertificateHistory();
            if (history == null || history.length == 0) return null;
            byte[] current = history[history.length - 1].toByteArray();
            byte[] digest = MessageDigest.getInstance("SHA-256").digest(current);
            var fingerprint = new StringBuilder(64);
            for (byte value : digest) {
                fingerprint.append(Character.forDigit((value >>> 4) & 15, 16));
                fingerprint.append(Character.forDigit(value & 15, 16));
            }
            return new TargetApp(packageName, fingerprint.toString());
        } catch (PackageManager.NameNotFoundException | NoSuchAlgorithmException | SecurityException unavailable) {
            return null;
        }
    }
}
