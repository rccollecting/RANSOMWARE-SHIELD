import type { paths } from '@contracts/shield.v1';
import { vi } from 'vitest';

/**
 * Typed fake of the Shield API for tests. Route keys are derived from the OpenAPI
 * contract, so a path that is not in shield.v1.yaml does not compile.
 */
type Method = 'GET' | 'POST' | 'PUT';
export type RouteKey = `${Method} ${keyof paths & string}`;

export type Reply = { status: number; json?: unknown; text?: string };
export type Call = { key: string; headers: Headers; body: unknown; credentials: RequestCredentials };
export type Routes = Partial<Record<RouteKey, (call: Call) => Reply>>;

const API_PREFIX = '/api/v1';

function matches(template: string, path: string): boolean {
  const re = new RegExp(`^${template.replace(/\{[^}]+\}/g, '[^/]+')}$`);
  return re.test(path);
}

export function installFakeApi(routes: Routes) {
  const calls: Call[] = [];
  const fake = vi.fn(async (input: Request) => {
    const url = new URL(input.url);
    const path = url.pathname.slice(API_PREFIX.length);
    const text = await input.text();
    const entry = Object.entries(routes).find(([key]) => {
      const [method, template] = key.split(' ');
      return method === input.method && matches(template, path);
    });
    if (!entry) return new Response('not found', { status: 404 });
    const call: Call = {
      key: `${input.method} ${path}`,
      headers: input.headers,
      body: text ? JSON.parse(text) : undefined,
      credentials: input.credentials,
    };
    calls.push(call);
    const reply = entry[1](call);
    if (reply.json !== undefined) {
      return new Response(JSON.stringify(reply.json), {
        status: reply.status,
        headers: { 'Content-Type': 'application/json' },
      });
    }
    const empty = reply.status === 204;
    return new Response(empty ? null : (reply.text ?? ''), {
      status: reply.status,
      headers: empty ? undefined : { 'Content-Type': 'text/plain' },
    });
  });
  vi.stubGlobal('fetch', fake);
  return { calls };
}
