package one.opensoft.openpass.keycheck;

/** A local capability report, never a device enrollment or an authorization decision. */
final class CheckReport {
    enum Protection {
        TEE("TEE"), STRONGBOX("StrongBox"), UNPROTECTED("No protected key"),
        POLICY("Key policy not confirmed"), UNAVAILABLE("Unavailable"),
        MISMATCH("Agreement failed"), SKIPPED("Not tested");

        final String label;
        Protection(String label) { this.label = label; }
        boolean ready() { return this == TEE || this == STRONGBOX; }
    }

    enum Step { CHECK, ENCRYPT, CANCEL, DECRYPT, SIGN, FINISH }
    enum Status { WAITING, READY, PASSED, UNAVAILABLE, FAILED, SKIPPED }

    final Protection agreement, aes, signing;
    final String biometric;
    private Step step;
    private boolean encrypted, cancelled, decrypted, signed, aesFailed, signFailed, clean;

    CheckReport(Protection agreement, Protection aes, Protection signing, String biometric) {
        this.agreement = agreement;
        this.aes = aes;
        this.signing = signing;
        this.biometric = biometric;
        step = aes.ready() ? Step.ENCRYPT : signingStep();
    }

    private Step signingStep() { return signing.ready() ? Step.SIGN : Step.FINISH; }
    Step step() { return step; }
    boolean completed() { return step == Step.FINISH && clean; }
    // Only a complete run with confirmed key cleanup can report qualification.
    boolean qualifies(boolean supportsAgreement) {
        return completed() && supportsAgreement && passed() == 3;
    }
    boolean encrypted() { return encrypted; }
    boolean cancelled() { return cancelled; }

    // Called only after a matching operation finished or the deliberate Cancel was received.
    void record(Step performed, boolean success) {
        if (step != performed || step == Step.FINISH) throw new IllegalStateException();
        if (step == Step.SIGN) {
            signed = success;
            signFailed = !success;
            step = Step.FINISH;
        } else if (!success) {
            aesFailed = true;
            step = signingStep();
        } else if (step == Step.ENCRYPT) {
            encrypted = true;
            step = Step.CANCEL;
        } else if (step == Step.CANCEL) {
            cancelled = true;
            step = Step.DECRYPT;
        } else if (step == Step.DECRYPT) {
            decrypted = true;
            step = signingStep();
        }
    }

    void keysRemoved() {
        if (step != Step.FINISH) throw new IllegalStateException();
        clean = true;
    }

    Status exchangeResult() {
        if (agreement == Protection.MISMATCH) return Status.FAILED;
        return agreement.ready() ? Status.PASSED : Status.UNAVAILABLE;
    }

    private static Status result(Protection level, boolean passed, boolean failed) {
        if (level == Protection.SKIPPED) return Status.SKIPPED;
        if (!level.ready()) return Status.UNAVAILABLE;
        if (failed) return Status.FAILED;
        return passed ? Status.PASSED : Status.READY;
    }

    Status encryptionResult() { return result(aes, encrypted && cancelled && decrypted, aesFailed); }
    Status signingResult() { return result(signing, signed, signFailed); }
    int passed() {
        int count = 0;
        for (Status status : new Status[]{exchangeResult(), encryptionResult(), signingResult()})
            if (status == Status.PASSED) count++;
        return count;
    }

    // Only allowlisted diagnostic fields. No serial, Android ID, account, exception text or keys.
    String summary(String model, String androidVersion, String appVersion, String keystore) {
        if (!completed()) throw new IllegalStateException();
        return "openPass Key Check " + appVersion + "\n" + model + " • " + androidVersion
            + "\nHardware Keystore: " + keystore
            + "\n\nP-256 ECDH: " + exchangeResult() + " (" + agreement.label + ")"
            + "\nAES-256-GCM: " + encryptionResult() + " (" + aes.label + ")"
            + "\nP-256 ECDSA: " + signingResult() + " (" + signing.label + ")"
            + "\n\n" + (aes == Protection.SKIPPED ? biometric : "Strong biometrics: " + biometric)
            + (encrypted ? "\nUnprompted decryption refused." : "")
            + (cancelled ? "\nCancel kept the sample closed." : "")
            + (decrypted ? "\nDecrypted sample matched." : "")
            + (signed ? "\nSignature verified. Changed data rejected." : "")
            + "\n\nTest keys removed. Vault unlock and PIN were not tested.";
    }
}
