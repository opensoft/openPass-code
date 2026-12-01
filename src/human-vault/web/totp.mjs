const base32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
export const totpAlgorithms = Object.freeze(["SHA-1", "SHA-256", "SHA-512"]);
export const totpDigits = Object.freeze(["6", "8"]);

export class TotpSetupError extends TypeError {
  constructor() {
    super("Invalid one-time code setup");
  }
}

function setupSymbols(seed) {
  if (typeof seed !== "string" || seed.length > 256) throw new TotpSetupError();
  const match = /^([A-Za-z2-7]+)(=*)$/.exec(seed.replace(/[ \t\r\n-]/g, ""));
  if (!match) throw new TotpSetupError();
  const [, symbols, padding] = match;
  const remainder = symbols.length % 8;
  const requiredPadding = (8 - remainder) % 8;
  if (![0, 2, 4, 5, 7].includes(remainder) || (padding.length && padding.length !== requiredPadding)) {
    throw new TotpSetupError();
  }
  if (symbols.length < 16) throw new TotpSetupError();
  return symbols.toUpperCase();
}

function decodeSetupKey(seed) {
  const symbols = setupSymbols(seed);
  const decoded = new Uint8Array(Math.floor(symbols.length * 5 / 8));
  let bits = 0;
  let pending = 0;
  let index = 0;
  for (const symbol of symbols) {
    pending = (pending << 5) | base32.indexOf(symbol);
    bits += 5;
    if (bits >= 8) {
      bits -= 8;
      decoded[index++] = pending >> bits;
      pending &= (1 << bits) - 1;
    }
  }
  if (pending !== 0) {
    decoded.fill(0);
    throw new TotpSetupError();
  }
  return decoded;
}

function intervalMs(period) {
  if (typeof period !== "string" || !/^(?:[1-9]\d?|[12]\d{2}|300)$/.test(period)) throw new TotpSetupError();
  return Number(period) * 1000;
}

function readSetup({ setupKey, algorithm, digits, period }) {
  if (!totpAlgorithms.includes(algorithm) || !totpDigits.includes(digits)) throw new TotpSetupError();
  const periodMs = intervalMs(period);
  return { algorithm, digits: Number(digits), periodMs, bytes: decodeSetupKey(setupKey) };
}

export function validateTotpSetup(setup) {
  readSetup(setup).bytes.fill(0);
}

export async function createTotp(setup) {
  const { algorithm, digits, periodMs, bytes } = readSetup(setup);
  let key;
  try {
    key = await crypto.subtle.importKey("raw", bytes, { name: "HMAC", hash: algorithm }, false, ["sign"]);
  } finally {
    bytes.fill(0);
  }

  return async timeMs => {
    if (!Number.isSafeInteger(timeMs) || timeMs < 0) throw new RangeError("Invalid time for one-time code");
    const step = Math.floor(timeMs / periodMs);
    const counter = new DataView(new ArrayBuffer(8));
    counter.setBigUint64(0, BigInt(step));
    const digest = new DataView(await crypto.subtle.sign("HMAC", key, counter));
    const offset = digest.getUint8(digest.byteLength - 1) & 0xf;
    const truncated = digest.getUint32(offset) & 0x7fffffff;
    return {
      code: String(truncated % (10 ** digits)).padStart(digits, "0"),
      startsAt: step * periodMs,
      expiresAt: (step + 1) * periodMs,
    };
  };
}
