// Mock del contrato (shield.v1.yaml) para los tests: objetos tipados con los
// tipos generados, así un cambio del OpenAPI rompe el typecheck de los tests.
import type {
  Alert,
  DecisionRecord,
  Host,
  Incident,
  IncidentDetail,
  Me,
  Role,
  SignalRecord,
  User,
} from "@shield/contracts";

export const TENANT_ID = "11111111-1111-4111-8111-111111111111";

export function user(role: Role, over: Partial<User> = {}): User {
  return {
    id: `00000000-0000-4000-8000-00000000000${role.length}`,
    email: `${role}@cliente.example`,
    role,
    tenant_id: TENANT_ID,
    tenant_name: "Cliente Demo",
    totp_enrolled: true,
    disabled: false,
    locked_until: null,
    created_at: "2026-12-01T12:00:00Z",
    last_login_at: "2026-12-09T10:00:00Z",
    ...over,
  };
}

export function me(role: Role = "owner"): Me {
  return { user: user(role), csrf_token: "csrf-abc" };
}

export const HOST_ONLINE: Host = {
  id: "22222222-2222-4222-8222-222222222222",
  hostname: "WS-CONTA-01",
  os_version: "Windows 11 23H2",
  agent_version: "1.0.0",
  protected: false,
  mode: "shadow",
  isolation_state: "none",
  last_seen_at: "2026-12-09T12:00:00Z",
  online: true,
  score: 85,
  level: "high",
  max_score_24h: 92,
  policy_version_applied: 3,
  policy_version_current: 4,
  enrolled_at: "2026-12-01T12:00:00Z",
  skipped_canary_locations: ["documents"],
  sensors: { etw_file: "ok", defender: "degradado" },
};

export const HOST_OFFLINE: Host = {
  ...HOST_ONLINE,
  id: "33333333-3333-4333-8333-333333333333",
  hostname: "DC-01",
  online: false,
  last_seen_at: "2026-12-09T09:15:30Z",
  score: 0,
  level: "none",
  protected: true,
  skipped_canary_locations: [],
};

export const SIGNAL: SignalRecord = {
  id: "sig-1",
  host_id: HOST_ONLINE.id,
  ts: "2026-12-09T11:59:00Z",
  type: "canary_modified",
  severity: 1,
  confidence: 1,
  p: 1,
  pid: 4242,
  image: "C:\\Users\\ana\\AppData\\Local\\Temp\\x.exe",
  image_sha256: "A".repeat(64),
  signer: "Proveedor SA",
  path: "C:\\Users\\ana\\Documents\\!0001.docx",
  allowed: false,
};

export const DECISION: DecisionRecord = {
  id: "dec-1",
  host_id: HOST_ONLINE.id,
  ts: "2026-12-09T11:59:01Z",
  level: "critical",
  prev_level: "none",
  score: 100,
  contributors: [{ type: "canary_modified", p: 1, n: 1 }],
  mode: "shadow",
  protected: false,
  actions: [
    { kind: "kill_process", would_have: true, target_pid: 4242 },
    { kind: "isolate_full", would_have: true },
  ],
  attributed_pid: 4242,
  attributed_image: "x.exe",
  policy_version: 4,
};

export const INCIDENT_SHADOW: Incident = {
  id: "44444444-4444-4444-8444-444444444444",
  host_id: HOST_ONLINE.id,
  hostname: HOST_ONLINE.hostname,
  status: "open",
  level: "critical",
  max_score: 100,
  title: "Canario modificado en WS-CONTA-01",
  opened_at: "2026-12-09T11:59:01Z",
  updated_at: "2026-12-09T11:59:01Z",
  closed_at: null,
  shadow: true,
  would_have: DECISION.actions,
};

export const INCIDENT_DETAIL: IncidentDetail = {
  incident: INCIDENT_SHADOW,
  events: [
    {
      id: "55555555-5555-4555-8555-555555555555",
      ts: "2026-12-09T11:59:01Z",
      kind: "created",
      actor: null,
      message: "Incidente creado",
    },
  ],
  decisions: [DECISION],
  signals: [SIGNAL],
};

export const GUARDRAIL_ALERT: Alert = {
  id: "66666666-6666-4666-8666-666666666666",
  ts: "2026-12-09T11:00:00Z",
  host_id: HOST_ONLINE.id,
  hostname: HOST_ONLINE.hostname,
  kind: "policy_rejected_guardrail",
  message: "Regla thresholds: High fuera de 60 a 85",
  acknowledged: false,
};
