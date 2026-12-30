import { totpAlgorithms, totpDigits } from "./totp.mjs";

export function isCalendarDate(value) {
  if (typeof value !== "string" || !/^\d{4}-\d{2}-\d{2}$/.test(value)) return false;
  const timestamp = Date.parse(value);
  return Number.isFinite(timestamp) && new Date(timestamp).toISOString().slice(0, 10) === value;
}

export const itemTypes = {
  login: {
    label: "Login",
    revealLabel: "password",
    visible: [
      { name: "username", label: "Username", limit: 240 },
      { name: "website", label: "Website", limit: 500 },
      { name: "passwordExpiresOn", label: "Password expires on (optional)", limit: 10,
        control: "date", optional: true, searchable: false, validate: isCalendarDate },
    ],
    protected: [
      { name: "password", label: "Password", limit: 400, control: "password", required: true },
    ],
  },
  "secure-note": {
    label: "Secure note",
    visible: [],
    protected: [
      { name: "note", label: "Note", limit: 4000, control: "textarea", required: true },
    ],
  },
  identity: {
    label: "Identity",
    visible: [],
    protected: [
      { name: "firstName", label: "First name", limit: 120 },
      { name: "lastName", label: "Last name", limit: 120 },
      { name: "birthDate", label: "Birth date", limit: 10, control: "date" },
      { name: "email", label: "Email", limit: 254 },
      { name: "phone", label: "Phone number", limit: 80 },
    ],
  },
  "software-license": {
    label: "Software license",
    visible: [],
    protected: [
      { name: "licenseKey", label: "License key", limit: 500, control: "password", required: true },
      { name: "productVersion", label: "Product version", limit: 120 },
      { name: "registeredEmail", label: "Registered email", limit: 254 },
      { name: "downloadPage", label: "Download page", limit: 500 },
    ],
  },
  "shipping-address": {
    label: "Shipping address",
    visible: [],
    protected: [
      { name: "recipient", label: "Full name", limit: 160, required: true },
      { name: "organization", label: "Organization", limit: 160 },
      { name: "line1", label: "Address line 1", limit: 200, required: true },
      { name: "line2", label: "Address line 2", limit: 200 },
      { name: "city", label: "City", limit: 120 },
      { name: "region", label: "State or region", limit: 120 },
      { name: "postalCode", label: "Postal code", limit: 32 },
      { name: "country", label: "Two-letter country code", limit: 2, pattern: /^[A-Za-z]{2}$/, required: true },
      { name: "phone", label: "Phone number", limit: 80 },
    ],
  },
  "payment-card": {
    label: "Payment card",
    visible: [],
    protected: [
      { name: "cardholder", label: "Name on card", limit: 160 },
      { name: "number", label: "Card number", limit: 37, control: "password", inputMode: "numeric",
        pattern: /^(?:\d[ \-]?){12,18}\d$/, required: true },
      { name: "expiryMonth", label: "Expiry month (1 to 12)", limit: 2, inputMode: "numeric",
        pattern: /^(?:0?[1-9]|1[0-2])$/, required: true },
      { name: "expiryYear", label: "Expiry year (YYYY)", limit: 4, inputMode: "numeric",
        pattern: /^\d{4}$/, required: true },
    ],
  },
  "one-time-code": {
    label: "One-time code",
    revealLabel: "one-time code",
    visible: [],
    protected: [
      { name: "setupKey", label: "Base32 setup key", limit: 256, control: "password", required: true },
      { name: "algorithm", label: "Algorithm", limit: 7, choices: totpAlgorithms, defaultValue: "SHA-1", required: true },
      { name: "digits", label: "Code digits", limit: 1, choices: totpDigits, defaultValue: "6", required: true },
      { name: "period", label: "Time step (seconds)", limit: 3, inputMode: "numeric",
        defaultValue: "30", required: true },
      // Set through the explicit saved-login picker, never by matching titles.
      { name: "linkedLoginId", label: "Linked login ID", limit: 128, optional: true },
      { name: "linkedAccount", label: "Linked account", limit: 240, optional: true },
      { name: "linkedOrigin", label: "Linked HTTPS origin", limit: 500, optional: true },
    ],
  },
  "recovery-codes": {
    label: "Recovery codes",
    revealLabel: "recovery codes",
    visible: [],
    protected: [
      { name: "codes", label: "Recovery codes (one per line)", limit: 4000,
        control: "textarea", pattern: /\S/, required: true },
    ],
  },
  document: {
    label: "Document",
    visible: [],
    protected: [{ name: "notes", label: "Notes", limit: 4000, control: "textarea" }],
  },
};
