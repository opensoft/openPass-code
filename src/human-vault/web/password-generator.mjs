
const lower = "abcdefghijklmnopqrstuvwxyz";
const upper = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
const digits = "0123456789";
const punctuation = "!#$%&*+-=?@^_";
export const minimumGeneratedLength = 8;
export const maximumGeneratedLength = 128;
export const defaultUpgradeLength = 32;

// A site adapter supplies verified limits and character rules. An unknown maximum
// uses the owner's strong default; it is never treated as a discovered site limit.
export function generatePasswordForSite({ maximumLength, minimumLength = 16,
  defaultLength = defaultUpgradeLength, allowedCharacters = lower + upper + digits + punctuation,
  requiredGroups = [lower, upper, digits] } = {}) {
  if (!Number.isInteger(minimumLength) || minimumLength < 16 || minimumLength > maximumGeneratedLength ||
      !Number.isInteger(defaultLength) || defaultLength < 16 || defaultLength > maximumGeneratedLength ||
      (maximumLength !== undefined && (!Number.isInteger(maximumLength) ||
        maximumLength < minimumLength || maximumLength > maximumGeneratedLength))) {
    throw new RangeError("Unsupported site password length");
  }
  const length = maximumLength ?? Math.max(minimumLength, defaultLength);
  if (typeof allowedCharacters !== "string" || allowedCharacters.length < 16 ||
      allowedCharacters.length > 94 || /[^!-~]/u.test(allowedCharacters) ||
      new Set(allowedCharacters).size !== allowedCharacters.length ||
      !Array.isArray(requiredGroups) || requiredGroups.length > length ||
      requiredGroups.some(group => typeof group !== "string" || !group ||
        [...group].some(char => !allowedCharacters.includes(char)))) {
    throw new TypeError("Unsupported site password rules");
  }

  const random = new Uint8Array(256);
  let offset = random.length;
  const choose = bound => {
    const limit = 256 - 256 % bound;
    for (;;) {
      if (offset === random.length) { crypto.getRandomValues(random); offset = 0; }
      const byte = random[offset++];
      if (byte < limit) return byte % bound;
    }
  };
  try {
    const characters = requiredGroups.map(group => group[choose(group.length)]);
    while (characters.length < length) characters.push(allowedCharacters[choose(allowedCharacters.length)]);
    for (let index = characters.length - 1; index > 0; index--) {
      const other = choose(index + 1);
      [characters[index], characters[other]] = [characters[other], characters[index]];
    }
    return characters.join("");
  } finally {
    random.fill(0);
  }
}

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
