export const walletPreviewVersion = "openpass-wallet-preview-1";

export function walletSite(value) {
  if (typeof value !== "string" || value.length > 500) return null;
  try {
    const url = new URL(value);
    return url.protocol === "https:" && !url.username && !url.password ? url.origin : null;
  } catch {
    return null;
  }
}

export function parseWalletReference(value) {
  if (!value || typeof value !== "object" || Array.isArray(value)
      || Object.keys(value).length !== 4 || !["provider", "version", "credentialRef", "origin"].every(key => Object.hasOwn(value, key))
      || value.provider !== "openWallet" || value.version !== walletPreviewVersion
      || typeof value.credentialRef !== "string" || value.credentialRef.length !== 43 || !/^[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$/.test(value.credentialRef)
      || typeof value.origin !== "string" || walletSite(value.origin) !== value.origin) return null;
  const { provider, version, credentialRef, origin } = value;
  return { provider, version, credentialRef, origin };
}
