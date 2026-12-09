// @vitest-environment node
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';

const snippet = readFileSync(
  fileURLToPath(new URL('../../../deploy/caddy/console.caddy', import.meta.url)),
  'utf8',
);

// The console is static, so the hardening headers that proxy.ts used to set per request
// now live in the Caddy snippet shared by the Windows and the compose Caddyfiles.
describe('deploy/caddy/console.caddy', () => {
  it('sets the fixed hardening headers with the strictest values', () => {
    expect(snippet).toContain('Referrer-Policy "no-referrer"');
    expect(snippet).toContain('X-Content-Type-Options "nosniff"');
    expect(snippet).toContain('Permissions-Policy "camera=(), microphone=(), geolocation=(), payment=(), usb=()"');
    expect(snippet).toContain('Strict-Transport-Security "max-age=63072000; includeSubDomains"');
  });

  it('serves the export as plain files and imports the generated CSP', () => {
    expect(snippet).toContain('file_server');
    expect(snippet).toContain('import {$SHIELD_CONSOLE_ROOT}/_shield/csp.caddy');
  });

  it('caches only the content-hashed assets as immutable', () => {
    expect(snippet).toMatch(/@static path \/_next\/static\/\*/);
    expect(snippet).toContain('Cache-Control "public, max-age=31536000, immutable"');
    expect(snippet.match(/immutable/g)).toHaveLength(1);
  });
});
