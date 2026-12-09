// Tipos generados desde contracts/openapi/shield.v1.yaml (pnpm gen:ts).
import type { components, paths } from "./shield.v1";

export type { components, paths };
export type Schemas = components["schemas"];

export type User = Schemas["User"];
export type Role = Schemas["Role"];
export type Me = Schemas["Me"];
export type LoginResponse = Schemas["LoginResponse"];
export type TOTPEnrollStart = Schemas["TOTPEnrollStart"];
export type Host = Schemas["Host"];
export type Level = Schemas["Level"];
export type Mode = Schemas["Mode"];
export type SignalType = Schemas["SignalType"];
export type SignalRecord = Schemas["SignalRecord"];
export type DecisionRecord = Schemas["DecisionRecord"];
export type Timeline = Schemas["Timeline"];
export type Incident = Schemas["Incident"];
export type IncidentStatus = Schemas["IncidentStatus"];
export type IncidentEvent = Schemas["IncidentEvent"];
export type IncidentDetail = Schemas["IncidentDetail"];
export type Alert = Schemas["Alert"];
export type AllowlistEntry = Schemas["AllowlistEntry"];
export type Policy = Schemas["Policy"];
export type PolicyInfo = Schemas["PolicyInfo"];
export type Violation = Schemas["Violation"];
export type EnrollmentToken = Schemas["EnrollmentToken"];
export type AuditRecord = Schemas["AuditRecord"];
export type Tenant = Schemas["Tenant"];
export type Dashboard = Schemas["Dashboard"];
export type ErrorBody = Schemas["ErrorBody"];
export type Action = Schemas["Action"];
