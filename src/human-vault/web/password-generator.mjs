
const lower = "abcdefghijklmnopqrstuvwxyz";
const upper = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
const digits = "0123456789";
const punctuation = "!#$%&*+-=?@^_";
export const minimumGeneratedLength = 8;
export const maximumGeneratedLength = 128;

export function generatePassword(length, symbols = true) {
  if (!Number.isInteger(length) || length < minimumGeneratedLength || length > maximumGeneratedLength) {
    throw new RangeError("Choose a password length from 8 to 128.");
  }
  const alphabet = lower + upper + digits + (symbols ? punctuation : "");
  const limit = 256 - 256 % alphabet.length;
  const random = new Uint8Array(128);
  try {
    // Reject out-of-range bytes and candidates that lack a selected character class.
    let candidate = "";
    for (;;) {
      crypto.getRandomValues(random);
      for (const byte of random) {
        if (byte >= limit) continue;
        candidate += alphabet[byte % alphabet.length];
        if (candidate.length !== length) continue;
        if (/[a-z]/.test(candidate) && /[A-Z]/.test(candidate) && /[0-9]/.test(candidate) &&
            (!symbols || /[^a-zA-Z0-9]/.test(candidate))) return candidate;
        candidate = "";
      }
    }
  } finally {
    random.fill(0);
  }
}
