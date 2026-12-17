package one.opensoft.openpass.keycheck;

import static one.opensoft.openpass.keycheck.CheckReport.Protection.*;
import static one.opensoft.openpass.keycheck.CheckReport.Step.*;
import one.opensoft.openpass.keycheck.CheckReport.Status;

/** Plain JVM tests, outside both the APK and the embedded library. No keystore simulation. */
public final class CheckReportTest {
    private static void expect(boolean ok) {
        if (!ok) throw new AssertionError();
    }
    private static void rejected(Runnable operation) {
        try { operation.run(); } catch (IllegalStateException expected) { return; }
        throw new AssertionError("Unexpected transition accepted");
    }
    private static String summary(CheckReport report) {
        return report.summary("test phone", "Android 12", "QA", "41");
    }

    public static void main(String[] args) {
        CheckReport modern = new CheckReport(STRONGBOX, TEE, STRONGBOX, "Available");
        expect(modern.passed() == 1 && modern.step() == ENCRYPT);
        rejected(modern::keysRemoved);
        rejected(() -> summary(modern));
        rejected(() -> modern.record(SIGN, true));
        CheckReport.ReturnHint hint = new CheckReport.ReturnHint();
        expect("unchecked".equals(hint.status()) && !hint.takeHighlight());
        rejected(() -> hint.complete(modern, true));
        rejected(() -> modern.retry(CANCEL));
        modern.retry(ENCRYPT);
        expect(modern.progress(ENCRYPT) == Status.FAILED);
        modern.record(ENCRYPT, true);
        expect(!modern.retrying() && modern.progress(ENCRYPT) == Status.PASSED);
        // The user authenticated during the negative test. Multiple mistakes stay on step 3.
        modern.retry(CANCEL);
        modern.retry(CANCEL);
        expect(modern.step() == CANCEL && modern.retrying() && !modern.cancelled());
        expect(modern.progress(CANCEL) == Status.FAILED && modern.progress(DECRYPT) == Status.WAITING);
        expect(!modern.qualifies(true) && modern.encryptionResult() == Status.READY);
        expect(!modern.cancelled() && modern.step() == CANCEL);
        rejected(() -> modern.record(DECRYPT, true));
        modern.record(CANCEL, true);
        expect(!modern.retrying() && modern.progress(CANCEL) == Status.PASSED);
        expect(modern.step() == DECRYPT && modern.progress(DECRYPT) == Status.READY);
        rejected(() -> modern.record(CANCEL, true));
        expect(modern.encryptionResult() == Status.READY);
        modern.record(DECRYPT, true);
        modern.record(SIGN, true);
        rejected(() -> summary(modern));
        expect(!modern.qualifies(true));
        rejected(() -> hint.complete(modern, true));
        modern.keysRemoved();
        hint.complete(modern, true);
        expect("qualified".equals(hint.status()) && hint.takeHighlight() && !hint.takeHighlight());
        expect("qualified".equals(hint.status()));
        hint.complete(modern, false);
        expect("incomplete".equals(hint.status()) && !hint.takeHighlight());
        hint.complete(modern, true);
        hint.reset();
        expect("unchecked".equals(hint.status()) && !hint.takeHighlight());
        expect(modern.qualifies(true) && !modern.qualifies(false));
        expect(modern.completed() && modern.passed() == 3);
        expect(summary(modern).contains("Changed data rejected"));
        expect(summary(modern).contains("Test keys removed"));
        rejected(() -> modern.record(SIGN, true));

        CheckReport older = new CheckReport(UNAVAILABLE, TEE, TEE, "Available");
        older.record(ENCRYPT, true);
        older.record(CANCEL, true);
        older.record(DECRYPT, true);
        older.record(SIGN, true);
        older.keysRemoved();
        hint.complete(older, true);
        expect("incomplete".equals(hint.status()) && !hint.takeHighlight());
        expect(!older.qualifies(true));
        expect(older.passed() == 2 && older.exchangeResult() == Status.UNAVAILABLE);
        expect(summary(older).contains("AES-256-GCM: PASSED (TEE)"));
        expect(summary(older).contains("P-256 ECDH: UNAVAILABLE"));

        CheckReport noAuth = new CheckReport(UNPROTECTED, SKIPPED, SKIPPED, "No biometric");
        noAuth.keysRemoved();
        expect(noAuth.passed() == 0 && noAuth.encryptionResult() == Status.SKIPPED);
        expect(!summary(noAuth).contains("PASSED") && !summary(noAuth).contains("sample matched"));

        CheckReport software = new CheckReport(UNPROTECTED, UNPROTECTED, POLICY, "Available");
        expect(software.passed() == 0 && software.step() == FINISH);
        CheckReport signingOnly = new CheckReport(MISMATCH, POLICY, TEE, "Available");
        expect(signingOnly.step() == SIGN && signingOnly.exchangeResult() == Status.FAILED);
        signingOnly.record(SIGN, true);
        expect(signingOnly.passed() == 1);

        for (CheckReport.Step failure : new CheckReport.Step[]{ENCRYPT, CANCEL, DECRYPT}) {
            CheckReport failed = new CheckReport(TEE, TEE, TEE, "Available");
            while (failed.step() != failure) failed.record(failed.step(), true);
            failed.record(failure, false);
            expect(failed.encryptionResult() == Status.FAILED && failed.step() == SIGN);
            failed.record(SIGN, false);
            failed.keysRemoved();
            expect(failed.progress(failure) == Status.FAILED && failed.progress(SIGN) == Status.FAILED);
            if (failure == ENCRYPT) expect(failed.progress(CANCEL) == Status.SKIPPED);
            if (failure != DECRYPT) expect(failed.progress(DECRYPT) == Status.SKIPPED);
            hint.complete(failed, true);
            expect(!hint.takeHighlight());
            expect(failed.signingResult() == Status.FAILED && failed.passed() == 1);
            expect(!summary(failed).contains("Signature verified"));
        }
        System.out.println("Key Check report and transition tests passed");
    }
}
