import { exact, record } from "../config/protected-file.ts";
import type { OrganizationScope } from "./organizations.ts";
import type { FamilyScope } from "./families.ts";
import type { DirectoryBinding } from "./directory.ts";
import type { SignInPolicy } from "./sign-in.ts";
import type { Actor } from "./store.ts";
import type { ManagedTravelMembership } from "./travel.ts";

export interface RecoveryScope {
  kind: "household" | "organization";
  id: string;
  role: "member" | "approver";
}

export type VaultAccount = Omit<Actor, "issuer"> & {
  recoveryScope?: RecoveryScope;
  managedTravel?: ManagedTravelMembership;
  sharedGuest?: boolean;
  family?: FamilyScope;
  organization?: OrganizationScope;
  signIn?: SignInPolicy;
  directory?: DirectoryBinding;
  familyBenefit?: { personalSubject: string };
};
export type RecoveryPolicy = (actor: Actor) => RecoveryScope | undefined;

export function recoveryScope(value: unknown): RecoveryScope | undefined {
  if (value === undefined) return undefined;
  const scope = record(value);
  exact(scope, ["kind", "id", "role"]);
  const { kind, id, role } = scope;
  if ((kind !== "household" && kind !== "organization") ||
      (role !== "member" && role !== "approver") ||
      typeof id !== "string" || id.length > 64 || !/^[a-z0-9]/.test(id) || /[^a-z0-9_-]/.test(id)) {
    throw new TypeError("Invalid vault recovery scope");
  }
  return { kind, id, role };
}
