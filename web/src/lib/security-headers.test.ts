// @vitest-environment node
import { NextRequest } from 'next/server';
import { describe, expect, it } from 'vitest';
import { buildCsp, securityHeaders } from './security-headers';
import { proxy } from '../proxy';

describe('buildCsp', () => {
  const csp = buildCsp('abc123', { dev: false });
  const directive = (name: string) =>
    csp.split(';').map((d) => d.trim()).find((d) => d.startsWith(`${name} `)) ?? '';

  it('allows scripts only by nonce, never eval or inline', () => {
    expect(directive('script-src')).toContain("'nonce-abc123'");
    expect(csp).not.toContain('unsafe-eval');
    expect(directive('script-src')).not.toContain('unsafe-inline');
  });

  it('denies framing and restricts the rest to same origin', () => {
    expect(directive('frame-ancestors')).toBe("frame-ancestors 'none'");
    expect(directive('default-src')).toBe("default-src 'self'");
    expect(directive('connect-src')).toBe("connect-src 'self'");
    expect(directive('object-src')).toBe("object-src 'none'");
    expect(directive('base-uri')).toBe("base-uri 'none'");
    expect(directive('form-action')).toBe("form-action 'self'");
  });

  it('relaxes eval only in development', () => {
    expect(buildCsp('n', { dev: true })).toContain("'unsafe-eval'");
  });
});

describe('securityHeaders', () => {
  it('sets the fixed hardening headers', () => {
    const h = securityHeaders();
    expect(h['Referrer-Policy']).toBe('no-referrer');
    expect(h['X-Content-Type-Options']).toBe('nosniff');
    expect(h['Permissions-Policy']).toBe('camera=(), microphone=(), geolocation=(), payment=(), usb=()');
    expect(h['Strict-Transport-Security']).toContain('max-age=');
  });
});

describe('proxy', () => {
  it('stamps every response with a fresh-nonce CSP and the hardening headers', () => {
    const a = proxy(new NextRequest('https://console.example/login'));
    const b = proxy(new NextRequest('https://console.example/login'));
    const cspA = a.headers.get('Content-Security-Policy') ?? '';
    const cspB = b.headers.get('Content-Security-Policy') ?? '';
    expect(cspA).toMatch(/'nonce-[A-Za-z0-9+/=_-]{16,}'/);
    expect(cspA).not.toEqual(cspB);
    expect(a.headers.get('Referrer-Policy')).toBe('no-referrer');
    expect(a.headers.get('X-Content-Type-Options')).toBe('nosniff');
    expect(cspA).toContain("frame-ancestors 'none'");
  });
});
