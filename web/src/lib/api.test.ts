import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { HOST_ONLINE, me } from "@/test/fixtures";
import { mockFetch } from "@/test/mockFetch";
import { ApiError, api, getCsrfToken, isTotpError, loginPathAfter401, setCsrfToken, setUnauthorizedHandler } from "./api";

describe("aviso de sesión vencida", () => {
  beforeEach(() => window.sessionStorage.clear());

  it("sin sesión previa en la pestaña, el 401 lleva a /login sin aviso", () => {
    expect(loginPathAfter401()).toBe("/login/");
  });

  it("después de una sesión válida, el 401 avisa que venció (una sola vez)", async () => {
    mockFetch({ "GET /api/v1/auth/me": { body: me("analyst") } });
    await api.me();
    expect(loginPathAfter401()).toBe("/login/?vencida=1");
    expect(loginPathAfter401()).toBe("/login/");
  });

  it("salir no deja el aviso de sesión vencida", async () => {
    mockFetch({ "GET /api/v1/auth/me": { body: me("analyst") }, "POST /api/v1/auth/logout": { status: 204 } });
    await api.me();
    await api.logout();
    expect(loginPathAfter401()).toBe("/login/");
  });
});

describe("cliente de API", () => {
  const onUnauthorized = vi.fn();

  beforeEach(() => {
    setCsrfToken(null);
    onUnauthorized.mockReset();
    setUnauthorizedHandler(onUnauthorized);
  });

  afterEach(() => {
    setUnauthorizedHandler(null);
  });

  it("un GET va a /api/v1 con la cookie del mismo origen y sin CSRF ni TOTP", async () => {
    const { calls, fn } = mockFetch({ "GET /api/v1/hosts": { body: { hosts: [HOST_ONLINE] } } });
    const res = await api.hosts();
    expect(res.hosts[0]?.hostname).toBe("WS-CONTA-01");
    expect(calls[0]?.url).toBe("/api/v1/hosts");
    expect(fn.mock.calls[0]?.[1]?.credentials).toBe("same-origin");
    expect(calls[0]?.headers["x-csrf-token"]).toBeUndefined();
    expect(calls[0]?.headers["x-totp-code"]).toBeUndefined();
  });

  it("arma la query string y omite los filtros vacíos", async () => {
    const { calls } = mockFetch({ "GET /api/v1/incidents": { body: { incidents: [] } } });
    await api.incidents({ status: "open", host_id: undefined });
    expect(calls[0]?.url).toBe("/api/v1/incidents?status=open");
  });

  it("toda mutación manda X-CSRF-Token", async () => {
    setCsrfToken("tok-1");
    const { calls } = mockFetch({ "POST /api/v1/alerts/a1/ack": { status: 204 } });
    await api.ackAlert("a1");
    expect(calls[0]?.headers["x-csrf-token"]).toBe("tok-1");
    expect(calls[0]?.headers["x-totp-code"]).toBeUndefined();
  });

  it("si no tiene el token CSRF lo pide a /auth/me antes de mutar", async () => {
    const { calls } = mockFetch({
      "GET /api/v1/auth/me": { body: me("analyst") },
      "POST /api/v1/incidents/i1/comments": { status: 201, body: { id: "e", ts: "", kind: "comment", message: "x" } },
    });
    await api.addComment("i1", "revisado");
    expect(calls.map((c) => `${c.method} ${c.url}`)).toEqual([
      "GET /api/v1/auth/me",
      "POST /api/v1/incidents/i1/comments",
    ]);
    expect(calls[1]?.headers["x-csrf-token"]).toBe("csrf-abc");
    expect(calls[1]?.body).toEqual({ text: "revisado" });
  });

  it("las mutaciones sensibles mandan X-TOTP-Code además del CSRF", async () => {
    setCsrfToken("tok-1");
    const { calls } = mockFetch({
      [`PATCH /api/v1/hosts/${HOST_ONLINE.id}`]: { body: { ...HOST_ONLINE, protected: true } },
      "POST /api/v1/allowlist": { status: 201, body: { id: "x", kind: "sha256", reason: "r" } },
      "PUT /api/v1/policy": { status: 422, body: { error: "inválida", code: "validation" } },
    });
    await api.setHostProtected(HOST_ONLINE.id, true, "123456");
    await api.addAllowlist({ id: "x", kind: "sha256", sha256: "a".repeat(64), reason: "r" }, "654321");
    expect(calls[0]?.headers["x-totp-code"]).toBe("123456");
    expect(calls[0]?.headers["x-csrf-token"]).toBe("tok-1");
    expect(calls[0]?.body).toEqual({ protected: true });
    expect(calls[1]?.headers["x-totp-code"]).toBe("654321");
  });

  it("el login no manda CSRF ni redirige ante un 401", async () => {
    const { calls } = mockFetch({
      "POST /api/v1/auth/login": { status: 401, body: { error: "Email o contraseña incorrectos.", code: "unauthorized" } },
    });
    await expect(api.login({ email: "a@b.c", password: "x" })).rejects.toMatchObject({
      status: 401,
      message: "Email o contraseña incorrectos.",
    });
    expect(calls).toHaveLength(1);
    expect(calls[0]?.headers["x-csrf-token"]).toBeUndefined();
    expect(onUnauthorized).not.toHaveBeenCalled();
  });

  it("al completar el TOTP guarda el token CSRF de la sesión", async () => {
    mockFetch({ "POST /api/v1/auth/totp": { body: me("viewer") } });
    await api.verifyTotp("123456");
    expect(getCsrfToken()).toBe("csrf-abc");
  });

  it("convierte {error, code, details} en ApiError con las violaciones del 422", async () => {
    setCsrfToken("tok-1");
    const violations = [{ rule: "allowlist", field: "allowlist[0].signer", message: "Firmante comodín" }];
    mockFetch({
      "POST /api/v1/allowlist": {
        status: 422,
        body: { error: "La política viola los guardrails.", code: "guardrail_violation", details: violations },
      },
    });
    const err = await api
      .addAllowlist({ id: "x", kind: "signer", signer: "*", path_prefix: "C:\\", reason: "r" }, "111111")
      .catch((e: unknown) => e);
    expect(err).toBeInstanceOf(ApiError);
    const e = err as ApiError;
    expect(e.status).toBe(422);
    expect(e.code).toBe("guardrail_violation");
    expect(e.message).toBe("La política viola los guardrails.");
    expect(e.violations).toEqual(violations);
  });

  it("un 401 de sesión lleva a /login", async () => {
    mockFetch({ "GET /api/v1/dashboard": { status: 401, body: { error: "Sesión vencida.", code: "unauthorized" } } });
    await expect(api.dashboard()).rejects.toBeInstanceOf(ApiError);
    expect(onUnauthorized).toHaveBeenCalledTimes(1);
  });

  it("totp_invalid no lleva a /login: se vuelve a pedir el código", async () => {
    setCsrfToken("tok-1");
    mockFetch({
      [`PATCH /api/v1/hosts/${HOST_ONLINE.id}`]: { status: 401, body: { error: "Código inválido.", code: "totp_invalid" } },
    });
    const err = await api.setHostProtected(HOST_ONLINE.id, true, "000000").catch((e: unknown) => e);
    expect(isTotpError(err)).toBe(true);
    expect(onUnauthorized).not.toHaveBeenCalled();
  });

  it("si el CSRF venció, lo renueva y reintenta una sola vez", async () => {
    setCsrfToken("viejo");
    let attempts = 0;
    const { calls } = mockFetch({
      "POST /api/v1/alerts/a1/ack": (req) => {
        attempts++;
        return req.headers["x-csrf-token"] === "csrf-abc"
          ? { status: 204 }
          : { status: 403, body: { error: "CSRF inválido", code: "csrf" } };
      },
      "GET /api/v1/auth/me": { body: me("analyst") },
    });
    await api.ackAlert("a1");
    expect(attempts).toBe(2);
    expect(calls.map((c) => c.method)).toEqual(["POST", "GET", "POST"]);
  });

  it("un error de red queda como ApiError transitorio", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn(async () => {
        throw new TypeError("Failed to fetch");
      }),
    );
    const err = (await api.hosts().catch((e: unknown) => e)) as ApiError;
    expect(err.status).toBe(0);
    expect(err.transient).toBe(true);
    expect(err.message).toBe("No hay conexión con el servidor.");
  });
});
