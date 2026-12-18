package one.opensoft.openpass.keycheck;

import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.nio.file.Files;

/** Display only. One success marker per installation, never a credential or a report. */
final class QualificationStore {
    enum Method { UNSUPPORTED, NATIVE, COMPATIBILITY }

    private final File marker;
    private final Method method;
    // Bump the schema if the requirements for a passing diagnostic change.
    private static final int NATIVE_V1 = 0x4f500101;
    private static final int COMPAT_V1 = 0x4f500102;

    QualificationStore(File noBackupDirectory, Method method) {
        marker = new File(noBackupDirectory, "phone-check.bin");
        this.method = method;
    }

    private int expected() {
        return method == Method.NATIVE ? NATIVE_V1 : COMPAT_V1;
    }

    boolean passed() {
        if (method == Method.UNSUPPORTED) return false;
        try (DataInputStream in = new DataInputStream(new FileInputStream(marker))) {
            return in.readInt() == expected() && in.read() == -1;
        } catch (IOException | SecurityException unavailable) {
            return false;
        }
    }

    // Invalidate before the first probe, even if the app dies during a new test.
    void begin() throws IOException {
        Files.deleteIfExists(marker.toPath());
    }

    void record(CheckReport report) throws IOException {
        if (method == Method.UNSUPPORTED || !report.qualifies(method == Method.NATIVE)) return;
        try (FileOutputStream file = new FileOutputStream(marker);
             DataOutputStream out = new DataOutputStream(file)) {
            out.writeInt(expected());
            file.getFD().sync();
        }
    }
}
