package one.opensoft.openpass.autofill;

import android.content.Context;
import android.util.AtomicFile;

import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.File;
import java.io.FileNotFoundException;
import java.io.IOException;
import java.io.InputStream;
import java.util.Arrays;

final class TransferStore {
    private static final int VERSION = 1;
    private final AtomicFile file;

    record Copy(TargetApp target, long expiresAt, byte[] envelope) {
        boolean matches(Copy other) {
            return other != null && target.equals(other.target) && expiresAt == other.expiresAt &&
                    Arrays.equals(envelope, other.envelope);
        }
    }

    TransferStore(Context context) {
        file = new AtomicFile(new File(context.getNoBackupFilesDir(), "android-password-transfer"));
    }

    Copy available() {
        try (var input = new DataInputStream(file.openRead())) {
            if (input.readInt() != VERSION) return null;
            String packageName = input.readUTF();
            String fingerprint = input.readUTF();
            long expiresAt = input.readLong();
            int size = input.readInt();
            if (packageName.length() > 255 || !fingerprint.matches("[0-9a-f]{64}") ||
                    System.currentTimeMillis() >= expiresAt || size < 1 || size > PasswordTransfer.MAX_FILE_BYTES) {
                return null;
            }
            var envelope = new byte[size];
            input.readFully(envelope);
            if (input.read() != -1) return null;
            return new Copy(new TargetApp(packageName, fingerprint), expiresAt, envelope);
        } catch (FileNotFoundException missing) {
            return null;
        } catch (IOException corrupted) {
            return null;
        }
    }

    void save(Copy copy) throws IOException {
        var stream = file.startWrite();
        boolean committed = false;
        try {
            var output = new DataOutputStream(stream);
            output.writeInt(VERSION);
            output.writeUTF(copy.target().packageName());
            output.writeUTF(copy.target().signerSha256());
            output.writeLong(copy.expiresAt());
            output.writeInt(copy.envelope().length);
            output.write(copy.envelope());
            output.flush();
            file.finishWrite(stream);
            committed = true;
        } finally {
            if (!committed) file.failWrite(stream);
        }
    }

    boolean remove() {
        file.delete();
        try (var remaining = file.openRead()) {
            return false;
        } catch (FileNotFoundException missing) {
            return !file.getBaseFile().exists();
        } catch (IOException failure) {
            return false;
        }
    }

    static byte[] readEnvelope(InputStream input) throws IOException {
        if (input == null) throw new IOException("No transfer file");
        // InputStream.readNBytes(int) is unavailable on Android 12. Read one
        // extra byte to reject oversize transfers even from a chunked provider.
        byte[] buffer = new byte[PasswordTransfer.MAX_FILE_BYTES + 1];
        int size = 0;
        while (size < buffer.length) {
            int count = input.read(buffer, size, buffer.length - size);
            if (count == -1) break;
            if (count <= 0 || count > buffer.length - size) throw new IOException("Invalid transfer read");
            size += count;
        }
        if (size == 0 || size > PasswordTransfer.MAX_FILE_BYTES) {
            throw new IOException("Invalid transfer file size");
        }
        return Arrays.copyOf(buffer, size);
    }
}
