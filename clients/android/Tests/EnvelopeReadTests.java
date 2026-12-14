package one.opensoft.openpass.autofill;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.util.Arrays;

// Host-side test of the bounded read used with Android document providers.
public final class EnvelopeReadTests {
    public static void main(String[] args) throws IOException {
        int limit = PasswordTransfer.MAX_FILE_BYTES;
        for (int length : new int[] {1, 257, limit}) {
            byte[] input = new byte[length];
            Arrays.fill(input, (byte) 42);
            var chunks = new ByteArrayInputStream(input) {
                @Override public int read(byte[] data, int offset, int count) {
                    return super.read(data, offset, Math.min(count, 3));
                }
            };
            if (!Arrays.equals(input, TransferStore.readEnvelope(chunks))) {
                throw new AssertionError("Short reads must preserve the full envelope");
            }
        }
        rejects(null);
        rejects(new ByteArrayInputStream(new byte[0]));
        var oversize = new ByteArrayInputStream(new byte[limit + 2]);
        rejects(oversize);
        if (oversize.available() != 1) throw new AssertionError("Read beyond size limit plus one");
        rejects(new ByteArrayInputStream(new byte[1]) {
            @Override public int read(byte[] data, int offset, int count) { return 0; }
        });
        System.out.println("Envelope input: three chunked sizes and four refusals passed.");
    }

    private static void rejects(InputStream input) {
        try {
            TransferStore.readEnvelope(input);
            throw new AssertionError("Accepted invalid transfer stream");
        } catch (IOException expected) {
            // Invalid and stalled input must fail closed.
        }
    }
}
