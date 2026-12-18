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
    final boolean compatibility;
    private Step step;
    private boolean encrypted, cancelled, decrypted, signed, signFailed, clean, retry;
    private Step failedAesStep;

    CheckReport(Protection agreement, Protection aes, Protection signing, String biometric) {
        this(agreement, aes, signing, biometric, false);
    }

    CheckReport(Protection agreement, Protection aes, Protection signing, String biometric, boolean compatibility) {
        if (compatibility && agreement != Protection.SKIPPED) throw new IllegalArgumentException();
        this.compatibility = compatibility;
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
        return completed() && (compatibility ? !supportsAgreement : supportsAgreement) && passed() == 3;
    }
    // Only this display hint survives a return to the vault. No samples or account details.
    static final class ReturnHint {
        private String status = "unchecked";
        private boolean highlight;

        void reset() {
            status = "unchecked";
            highlight = false;
        }

        void complete(CheckReport report, boolean supportsAgreement) {
            if (!report.completed()) throw new IllegalStateException();
            highlight = report.qualifies(supportsAgreement);
            status = highlight ? "qualified" : "incomplete";
        }

        String status() { return status; }
        boolean takeHighlight() {
            boolean pending = highlight;
            highlight = false;
            return pending;
        }
    }

    boolean encrypted() { return encrypted; }
    boolean cancelled() { return cancelled; }

    // A retry is a display state. It never completes an operation or changes a result.
    void retry(Step attempt) {
        if (attempt != step || step == Step.FINISH) throw new IllegalStateException();
        retry = true;
    }

    boolean retrying() { return retry; }

    Status progress(Step part) {
        if (part == Step.FINISH) throw new IllegalArgumentException();
        if (part == Step.CHECK) return exchangeResult();
        if (part == failedAesStep || (part == step && retry)) return Status.FAILED;
        if (part == Step.SIGN && (signFailed || signed || !signing.ready())) return signingResult();
        if (part == Step.ENCRYPT && !aes.ready()) return encryptionResult();
        if ((part == Step.ENCRYPT && encrypted) || (part == Step.CANCEL && cancelled)
                || (part == Step.DECRYPT && decrypted)) return Status.PASSED;
        if (part == step) return Status.READY;
        return part.ordinal() < step.ordinal() ? Status.SKIPPED : Status.WAITING;
    }

    // Called only after a matching operation finished or the deliberate Cancel was received.
    void record(Step performed, boolean success) {
        if (step != performed || step == Step.FINISH) throw new IllegalStateException();
        retry = false;
        if (step == Step.SIGN) {
            signed = success;
            signFailed = !success;
            step = Step.FINISH;
        } else if (!success) {
            failedAesStep = step;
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
        if (compatibility) return encryptionResult();
        if (agreement == Protection.MISMATCH) return Status.FAILED;
        return agreement.ready() ? Status.PASSED : Status.UNAVAILABLE;
    }

    private static Status result(Protection level, boolean passed, boolean failed) {
        if (level == Protection.SKIPPED) return Status.SKIPPED;
        if (!level.ready()) return Status.UNAVAILABLE;
        if (failed) return Status.FAILED;
        return passed ? Status.PASSED : Status.READY;
    }

    Status encryptionResult() { return result(aes, encrypted && cancelled && decrypted, failedAesStep != null); }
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
            + (compatibility ? "\n\nCompatibility mode · AES-protected P-256 agreement: " + exchangeResult()
                             : "\n\nP-256 ECDH: " + exchangeResult() + " (" + agreement.label + ")")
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
