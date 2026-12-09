// Cliente tipado de la API del plano de control (contracts/openapi/shield.v1.yaml).
// Mismo origen: Caddy manda /api/* a shieldd. La sesión viaja en la cookie
// __Host-shield_session; acá solo se agregan X-CSRF-Token (toda mutación con
// sesión) y X-TOTP-Code (mutaciones sensibles del contrato).
import type {
  AllowlistEntry,
  Me,
  Policy,
  Violation,
  paths,
} from "@shield/contracts";

export const API_BASE = "/api/v1";

// ── Tipos derivados del contrato ────────────────────────────────────
type JsonContent<T> = T extends { content: { "application/json": infer B } } ? B : undefined;
type Operation<P extends keyof paths, M extends keyof paths[P]> = NonNullable<paths[P][M]>;
type SuccessOf<O> = O extends { responses: infer R } ? R[Extract<keyof R, 200 | 201 | 204>] : never;
export type ResponseOf<P extends keyof paths, M extends keyof paths[P]> = JsonContent<SuccessOf<Operation<P, M>>>;
export type BodyOf<P extends keyof paths, M extends keyof paths[P]> =
  Operation<P, M> extends { requestBody: { content: { "application/json": infer B } } } ? B : never;

export type CreatedTokens = ResponseOf<"/enrollment-tokens", "post">;
export type CreateTokensRequest = BodyOf<"/enrollment-tokens", "post">;
export type CreateUserRequest = BodyOf<"/users", "post">;
export type UpdateUserRequest = BodyOf<"/users/{id}", "patch">;
export type CreateTenantRequest = BodyOf<"/admin/tenants", "post">;
export type IncidentStatusChange = BodyOf<"/incidents/{id}/status", "post">;
export type HealthStatus = ResponseOf<"/healthz", "get">;

// ── Errores ─────────────────────────────────────────────────────────
export class ApiError extends Error {
  readonly status: number;
  readonly code: string;
  readonly details: unknown;

  constructor(status: number, code: string, message: string, details?: unknown) {
    super(message);
    this.name = "ApiError";
    this.status = status;
    this.code = code;
    this.details = details;
  }

  /** Violaciones de policyguard cuando el server responde 422. */
  get violations(): Violation[] {
    return isViolationList(this.details) ? this.details : [];
  }

  /** Error de red o del servidor: los datos en pantalla quedan desactualizados. */
  get transient(): boolean {
    return this.status === 0 || this.status >= 500;
  }
}

export function isApiError(e: unknown): e is ApiError {
  return e instanceof ApiError;
}

export function isTotpError(e: unknown): e is ApiError {
  return isApiError(e) && (e.code === "totp_required" || e.code === "totp_invalid");
}

export function toApiError(e: unknown): ApiError {
  if (isApiError(e)) return e;
  const message = e instanceof Error && e.message ? e.message : "Error inesperado.";
  return new ApiError(0, "internal", message);
}

function isViolationList(v: unknown): v is Violation[] {
  return (
    Array.isArray(v) &&
    v.every(
      (x) =>
        typeof x === "object" &&
        x !== null &&
        typeof (x as Violation).rule === "string" &&
        typeof (x as Violation).message === "string",
    )
  );
}

const FALLBACK_BY_CODE: Record<string, string> = {
  unauthorized: "Tu sesión no es válida o venció. Volvé a ingresar.",
  forbidden: "No tenés permiso para hacer esto.",
  totp_required: "Esta acción pide tu código TOTP.",
  totp_invalid: "El código TOTP no es válido. Probá con el código nuevo.",
  csrf: "La sesión de seguridad venció. Volvé a intentar.",
  not_found: "No encontrado.",
  validation: "Hay datos inválidos.",
  guardrail_violation: "El cambio viola los límites de seguridad del agente.",
  locked: "La cuenta está bloqueada temporalmente. Esperá 15 minutos o pedile a otro owner que la desbloquee.",
  rate_limited: "Demasiados intentos. Esperá un minuto y volvé a probar.",
  conflict: "El dato cambió mientras lo editabas. Recargá y volvé a intentar.",
  e1_not_allowed: "En la Entrega 1 el sistema funciona solo en modo sombra.",
  internal: "Error interno del servidor.",
};

const CODE_BY_STATUS: Record<number, string> = {
  400: "validation",
  401: "unauthorized",
  403: "forbidden",
  404: "not_found",
  409: "conflict",
  422: "validation",
  423: "locked",
  429: "rate_limited",
};

function isErrorBody(v: unknown): v is { error: string; code: string; details?: unknown } {
  return (
    typeof v === "object" &&
    v !== null &&
    typeof (v as { code?: unknown }).code === "string" &&
    typeof (v as { error?: unknown }).error === "string"
  );
}

async function parseError(res: Response): Promise<ApiError> {
  let body: unknown = null;
  try {
    body = await res.json();
  } catch {
    body = null;
  }
  if (isErrorBody(body)) {
    const message = body.error.trim() || FALLBACK_BY_CODE[body.code] || `Error ${res.status}.`;
    return new ApiError(res.status, body.code, message, body.details);
  }
  const code = CODE_BY_STATUS[res.status] ?? "internal";
  const message =
    res.status >= 500
      ? `El servidor no respondió correctamente (${res.status}).`
      : (FALLBACK_BY_CODE[code] ?? `Error ${res.status}.`);
  return new ApiError(res.status, code, message);
}

// ── Estado del cliente: CSRF y manejo de 401 ────────────────────────
let csrfToken: string | null = null;
let csrfInFlight: Promise<string | null> | null = null;

export function setCsrfToken(token: string | null): void {
  csrfToken = token;
}

export function getCsrfToken(): string | null {
  return csrfToken;
}

// Marca (solo en esta pestaña) que hubo una sesión válida: así un 401 dice
// "tu sesión venció" únicamente a quien ya había entrado.
const SESSION_FLAG = "shield.had_session";

function sessionFlag(op: "set" | "take"): boolean {
  try {
    if (op === "set") {
      window.sessionStorage.setItem(SESSION_FLAG, "1");
      return true;
    }
    const had = window.sessionStorage.getItem(SESSION_FLAG) === "1";
    window.sessionStorage.removeItem(SESSION_FLAG);
    return had;
  } catch {
    return false;
  }
}

/** Ruta de login tras un 401: con aviso de sesión vencida solo si la hubo. */
export function loginPathAfter401(): string {
  return sessionFlag("take") ? "/login/?vencida=1" : "/login/";
}

function defaultUnauthorized(): void {
  if (typeof window === "undefined") return;
  if (window.location.pathname.startsWith("/login")) return;
  // Recarga completa a propósito: descarta todo el estado en memoria de la sesión.
  window.location.assign(loginPathAfter401());
}

let unauthorizedHandler: () => void = defaultUnauthorized;

/** Reemplaza la acción ante un 401 (por defecto, ir a /login). Para tests. */
export function setUnauthorizedHandler(fn: (() => void) | null): void {
  unauthorizedHandler = fn ?? defaultUnauthorized;
}

// ── Núcleo ──────────────────────────────────────────────────────────
type Method = "GET" | "POST" | "PUT" | "PATCH" | "DELETE";

export interface RequestOptions {
  query?: Record<string, string | number | boolean | undefined | null>;
  body?: unknown;
  /** Código TOTP de re-autenticación (header X-TOTP-Code). */
  totp?: string;
  /** false en el login: todavía no hay sesión ni token CSRF. */
  csrf?: boolean;
  /** No ir a /login ante un 401 (pantallas de login). */
  skipAuthRedirect?: boolean;
}

function buildUrl(path: string, query?: RequestOptions["query"]): string {
  let url = `${API_BASE}${path}`;
  if (query) {
    const qs = new URLSearchParams();
    for (const [k, v] of Object.entries(query)) {
      if (v !== undefined && v !== null && v !== "") qs.set(k, String(v));
    }
    const s = qs.toString();
    if (s) url += `?${s}`;
  }
  return url;
}

async function ensureCsrf(): Promise<string | null> {
  if (csrfToken) return csrfToken;
  if (!csrfInFlight) {
    csrfInFlight = request<Me>("GET", "/auth/me")
      .then((me) => {
        csrfToken = me.csrf_token;
        return csrfToken;
      })
      .finally(() => {
        csrfInFlight = null;
      });
  }
  return csrfInFlight;
}

export async function request<T>(method: Method, path: string, opts: RequestOptions = {}, retried = false): Promise<T> {
  const mutation = method !== "GET";
  const useCsrf = mutation && opts.csrf !== false;
  const headers: Record<string, string> = { Accept: "application/json" };
  if (opts.body !== undefined) headers["Content-Type"] = "application/json";
  if (useCsrf) {
    const token = await ensureCsrf();
    if (token) headers["X-CSRF-Token"] = token;
  }
  if (opts.totp !== undefined) headers["X-TOTP-Code"] = opts.totp;

  let res: Response;
  try {
    res = await fetch(buildUrl(path, opts.query), {
      method,
      headers,
      body: opts.body !== undefined ? JSON.stringify(opts.body) : undefined,
      credentials: "same-origin",
      cache: "no-store",
    });
  } catch {
    throw new ApiError(0, "network", "No hay conexión con el servidor.");
  }

  if (!res.ok) {
    const err = await parseError(res);
    if (err.code === "csrf" && useCsrf && !retried) {
      csrfToken = null;
      return request<T>(method, path, opts, true);
    }
    if (res.status === 401 && !isTotpError(err) && !opts.skipAuthRedirect) {
      csrfToken = null;
      unauthorizedHandler();
    }
    throw err;
  }

  if (res.status === 204) return undefined as T;
  const text = await res.text();
  return (text ? JSON.parse(text) : undefined) as T;
}

const enc = encodeURIComponent;

function rememberCsrf(me: Me): Me {
  csrfToken = me.csrf_token;
  if (typeof window !== "undefined" && me.user.totp_enrolled) sessionFlag("set");
  return me;
}

// ── Endpoints ───────────────────────────────────────────────────────
export const api = {
  // Auth (sin sesión todavía: sin CSRF ni redirección automática)
  login: (body: BodyOf<"/auth/login", "post">) =>
    request<ResponseOf<"/auth/login", "post">>("POST", "/auth/login", { body, csrf: false, skipAuthRedirect: true }),
  verifyTotp: (code: string) =>
    request<Me>("POST", "/auth/totp", { body: { code }, csrf: false, skipAuthRedirect: true }).then(rememberCsrf),
  enrollStart: () =>
    request<ResponseOf<"/auth/totp/enroll", "get">>("GET", "/auth/totp/enroll", { skipAuthRedirect: true }),
  enrollConfirm: (code: string) =>
    request<Me>("POST", "/auth/totp/enroll", { body: { code }, csrf: false, skipAuthRedirect: true }).then(rememberCsrf),
  me: (opts: { skipAuthRedirect?: boolean } = {}) => request<Me>("GET", "/auth/me", opts).then(rememberCsrf),
  logout: async () => {
    try {
      await request<void>("POST", "/auth/logout", { skipAuthRedirect: true });
    } finally {
      csrfToken = null;
      if (typeof window !== "undefined") sessionFlag("take");
    }
  },

  // Dashboard y hosts
  dashboard: () => request<ResponseOf<"/dashboard", "get">>("GET", "/dashboard"),
  hosts: () => request<ResponseOf<"/hosts", "get">>("GET", "/hosts"),
  host: (id: string) => request<ResponseOf<"/hosts/{id}", "get">>("GET", `/hosts/${enc(id)}`),
  setHostProtected: (id: string, value: boolean, totp: string) =>
    request<ResponseOf<"/hosts/{id}", "patch">>("PATCH", `/hosts/${enc(id)}`, { body: { protected: value }, totp }),
  timeline: (id: string, hours: number) =>
    request<ResponseOf<"/hosts/{id}/timeline", "get">>("GET", `/hosts/${enc(id)}/timeline`, { query: { hours } }),

  // Incidentes y alertas
  incidents: (filter: { status?: string; host_id?: string } = {}) =>
    request<ResponseOf<"/incidents", "get">>("GET", "/incidents", { query: filter }),
  incident: (id: string) => request<ResponseOf<"/incidents/{id}", "get">>("GET", `/incidents/${enc(id)}`),
  setIncidentStatus: (id: string, body: IncidentStatusChange) =>
    request<ResponseOf<"/incidents/{id}/status", "post">>("POST", `/incidents/${enc(id)}/status`, { body }),
  addComment: (id: string, text: string) =>
    request<ResponseOf<"/incidents/{id}/comments", "post">>("POST", `/incidents/${enc(id)}/comments`, {
      body: { text },
    }),
  alerts: () => request<ResponseOf<"/alerts", "get">>("GET", "/alerts"),
  ackAlert: (id: string) => request<void>("POST", `/alerts/${enc(id)}/ack`),

  // Política y allowlist
  policy: () => request<ResponseOf<"/policy", "get">>("GET", "/policy"),
  putPolicy: (body: Policy, totp: string) =>
    request<ResponseOf<"/policy", "put">>("PUT", "/policy", { body: { body }, totp }),
  allowlist: () => request<ResponseOf<"/allowlist", "get">>("GET", "/allowlist"),
  addAllowlist: (entry: AllowlistEntry, totp: string) =>
    request<ResponseOf<"/allowlist", "post">>("POST", "/allowlist", { body: entry, totp }),
  deleteAllowlist: (id: string, totp: string) => request<void>("DELETE", `/allowlist/${enc(id)}`, { totp }),

  // Tokens de enrolamiento
  tokens: () => request<ResponseOf<"/enrollment-tokens", "get">>("GET", "/enrollment-tokens"),
  createTokens: (body: CreateTokensRequest, totp: string) =>
    request<CreatedTokens>("POST", "/enrollment-tokens", { body, totp }),

  // Usuarios, auditoría, tenants
  users: () => request<ResponseOf<"/users", "get">>("GET", "/users"),
  createUser: (body: CreateUserRequest, totp: string) =>
    request<ResponseOf<"/users", "post">>("POST", "/users", { body, totp }),
  updateUser: (id: string, body: UpdateUserRequest, totp: string) =>
    request<ResponseOf<"/users/{id}", "patch">>("PATCH", `/users/${enc(id)}`, { body, totp }),
  unlockUser: (id: string) => request<void>("POST", `/users/${enc(id)}/unlock`),
  resetUserTotp: (id: string, totp: string) => request<void>("POST", `/users/${enc(id)}/reset-totp`, { totp }),
  audit: (limit: number) => request<ResponseOf<"/audit", "get">>("GET", "/audit", { query: { limit } }),
  tenants: () => request<ResponseOf<"/admin/tenants", "get">>("GET", "/admin/tenants"),
  createTenant: (body: CreateTenantRequest, totp: string) =>
    request<ResponseOf<"/admin/tenants", "post">>("POST", "/admin/tenants", { body, totp }),
};
