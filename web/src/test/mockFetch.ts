import { vi } from "vitest";

export interface Recorded {
  method: string;
  url: string;
  headers: Record<string, string>;
  body: unknown;
}

export type Responder = (req: Recorded) => { status?: number; body?: unknown } | undefined;

/** Reemplaza fetch por un enrutador de pruebas y registra cada pedido. */
export function mockFetch(routes: Record<string, Responder | { status?: number; body?: unknown }>) {
  const calls: Recorded[] = [];
  const fn = vi.fn(async (input: RequestInfo | URL, init: RequestInit = {}) => {
    const url = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
    const method = (init.method ?? "GET").toUpperCase();
    const headers: Record<string, string> = {};
    new Headers(init.headers).forEach((v, k) => {
      headers[k.toLowerCase()] = v;
    });
    const body = typeof init.body === "string" ? JSON.parse(init.body) : undefined;
    const req: Recorded = { method, url, headers, body };
    calls.push(req);
    const path = url.split("?")[0] ?? url;
    const route = routes[`${method} ${path}`] ?? routes[`${method} ${url}`];
    const res = typeof route === "function" ? route(req) : route;
    if (!res) return new Response(JSON.stringify({ error: "no encontrado", code: "not_found" }), { status: 404 });
    const status = res.status ?? 200;
    if (status === 204) return new Response(null, { status });
    return new Response(res.body === undefined ? "" : JSON.stringify(res.body), {
      status,
      headers: { "Content-Type": "application/json" },
    });
  });
  vi.stubGlobal("fetch", fn);
  return { fn, calls };
}
