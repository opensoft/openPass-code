import { breachAlertAllowed, checkBreachMonitoring, defaultBreachMonitoring,
  setBreachAlertTarget } from "./breach-monitoring.mjs";

const asMonitoring = choice => ({ ...defaultBreachMonitoring(), enabled: true,
  externalAlerts: choice.alertTargets.length > 0, alertTargets: choice.alertTargets });

// A company's incident records and one person's installation choice have
// separate ciphertext. A grant change must not reveal that person's old
// audit domains through a reused coverage record.
export function checkEmployeeNoticeChoice(choice) {
  if (!choice || typeof choice !== "object" || Array.isArray(choice) ||
      Object.keys(choice).length !== 2 || choice.format !== 1 ||
      !Array.isArray(choice.alertTargets)) {
    throw new TypeError("Invalid Employee notice choice");
  }
  checkBreachMonitoring(asMonitoring(choice));
  return choice;
}

export const emptyEmployeeNoticeChoice = () => ({ format: 1, alertTargets: [] });

export function setEmployeeNoticeTarget(choice, target, allowed) {
  checkEmployeeNoticeChoice(choice);
  const next = setBreachAlertTarget(asMonitoring(choice), target, allowed);
  return checkEmployeeNoticeChoice({ format: 1, alertTargets: next.alertTargets });
}

export function employeeNoticeAllowed(choice, target) {
  checkEmployeeNoticeChoice(choice);
  return breachAlertAllowed(asMonitoring(choice), target);
}
