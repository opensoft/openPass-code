export const itemTypes = {
  login: {
    label: "Login",
    visible: [
      { name: "username", label: "Username", limit: 240 },
      { name: "website", label: "Website", limit: 500 },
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
        pattern: /^(?:[0-9](?: |-)?){12,18}[0-9]$/, required: true },
      { name: "expiryMonth", label: "Expiry month (1 to 12)", limit: 2, inputMode: "numeric",
        pattern: /^(?:0?[1-9]|1[0-2])$/, required: true },
      { name: "expiryYear", label: "Expiry year (YYYY)", limit: 4, inputMode: "numeric",
        pattern: /^[0-9]{4}$/, required: true },
    ],
  },
};
