import { afterEach, describe, expect, it, vi } from 'vitest';
import config from '../../next.config';

afterEach(() => vi.unstubAllEnvs());

describe('next.config', () => {
  it('exports a static site with directory URLs for Caddy to serve', () => {
    expect(config.output).toBe('export');
    expect(config.trailingSlash).toBe(true);
  });

  it('does not advertise the framework', () => {
    expect(config.poweredByHeader).toBe(false);
  });

  it('proxies /api/v1 to the Go server only while developing', async () => {
    vi.stubEnv('NODE_ENV', 'development');
    vi.stubEnv('SHIELD_API_ORIGIN', 'http://127.0.0.1:8080');
    expect(await config.rewrites?.()).toEqual([
      { source: '/api/v1/:path*', destination: 'http://127.0.0.1:8080/api/v1/:path*' },
    ]);
  });

  it('declares no rewrites in production, where the export has no server', async () => {
    vi.stubEnv('NODE_ENV', 'production');
    vi.stubEnv('SHIELD_API_ORIGIN', 'http://127.0.0.1:8080');
    expect(await config.rewrites?.()).toEqual([]);
  });
});
