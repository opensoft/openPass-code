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
};
