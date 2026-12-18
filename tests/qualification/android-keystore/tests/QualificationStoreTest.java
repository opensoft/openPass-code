package one.opensoft.openpass.keycheck;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import static one.opensoft.openpass.keycheck.CheckReport.Protection.*;
import static one.opensoft.openpass.keycheck.CheckReport.Step.*;
import static one.opensoft.openpass.keycheck.QualificationStore.Method.*;

/** Run the write and restore phases in separate JVMs. No device, enrollment or test credentials. */
public final class QualificationStoreTest {
    private static void expect(boolean ok) {
        if (!ok) throw new AssertionError();
    }

    private static CheckReport run(boolean compatibility, boolean success) {
        CheckReport report = new CheckReport(compatibility ? SKIPPED : TEE, TEE, STRONGBOX,
            "synthetic", compatibility);
        while (report.step() != FINISH) {
            report.record(report.step(), success || report.step() != SIGN);
        }
        return report;
    }

    public static void main(String[] args) throws IOException {
        Path directory = Path.of(args[1]);
        QualificationStore nativeStore = new QualificationStore(directory.toFile(), NATIVE);
        QualificationStore compat = new QualificationStore(directory.toFile(), COMPATIBILITY);
        QualificationStore unsupported = new QualificationStore(directory.toFile(), UNSUPPORTED);
        Path standardDirectory = directory.resolve("native");
        QualificationStore separateNative = new QualificationStore(standardDirectory.toFile(), NATIVE);
        if ("write".equals(args[0])) {
            Files.createDirectory(standardDirectory);
            CheckReport nativeReport = run(false, true);
            nativeReport.keysRemoved();
            separateNative.record(nativeReport);
            expect(!compat.passed());
            compat.begin();
            CheckReport report = run(true, true);
            compat.record(report);
            expect(!compat.passed()); // A successful run with keys outstanding is insufficient.
            report.keysRemoved();
            compat.record(report);
            expect(compat.passed());
            return;
        }

        expect("restore".equals(args[0]));
        expect(separateNative.passed());
        expect(!new QualificationStore(standardDirectory.toFile(), COMPATIBILITY).passed());
        expect(compat.passed() && !nativeStore.passed() && !unsupported.passed());
        expect(!new CheckReport.ReturnHint().takeHighlight());
        Path marker = directory.resolve("phone-check.bin");
        byte[] valid = Files.readAllBytes(marker);
        expect(valid.length == 4);
        for (byte[] invalid : new byte[][] {new byte[4], Arrays.copyOf(valid, 3), Arrays.copyOf(valid, 5)}) {
            Files.write(marker, invalid);
            expect(!compat.passed());
        }
        Files.write(marker, valid);
        compat.begin();
        expect(!Files.exists(marker)); // Simulate process death during the next run.
        CheckReport incomplete = run(true, false);
        incomplete.keysRemoved();
        compat.record(incomplete);
        expect(!compat.passed());
        CheckReport standard = run(false, true);
        standard.keysRemoved();
        compat.record(standard);
        unsupported.record(standard);
        expect(!Files.exists(marker));
        nativeStore.record(standard);
        expect(new QualificationStore(directory.toFile(), NATIVE).passed());
        expect(!compat.passed());
        nativeStore.begin();
        System.out.println("PASS: cold start, hardware modes, cleanup, interrupted and failed retests, corrupt state");
    }
}
