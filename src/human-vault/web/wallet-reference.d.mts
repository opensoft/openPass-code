export interface WalletReference {
  provider: "openWallet";
  version: typeof walletPreviewVersion;
  credentialRef: string;
  origin: string;
}
export const walletPreviewVersion: "openpass-wallet-preview-1";
export function walletSite(value: unknown): string | null;
export function parseWalletReference(value: unknown): WalletReference | null;
