export type EmployeeDeliveryEntry = {
  key: string;
  token: string;
  target: string;
  state: "claimed" | "delivered";
  receipt: string | null;
  deliveredAt: string | null;
};
export type EmployeeDeliveryLedger = {
  format: 1;
  entries: EmployeeDeliveryEntry[];
};

export function employeeDeliveryKey(record: unknown, site: string): string;
export function checkEmployeeDeliveryLedger(value: unknown): EmployeeDeliveryLedger;
export function emptyEmployeeDeliveryLedger(): EmployeeDeliveryLedger;
export function claimEmployeeDelivery(ledger: EmployeeDeliveryLedger, key: string,
  token: string, target: string): EmployeeDeliveryLedger;
export function recordEmployeeDelivery(ledger: EmployeeDeliveryLedger, key: string,
  token: string, target: string, receipt: string, at: string): EmployeeDeliveryLedger;
