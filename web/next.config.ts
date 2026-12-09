import type { NextConfig } from 'next';

const config: NextConfig = {
  // Static export: Caddy serves `out/`, there is no Node.js runtime on the server (design 19.6).
  // Directory URLs (/login/) map to out/login/index.html with a plain file_server.
  output: 'export',
  trailingSlash: true,
  poweredByHeader: false,
  reactStrictMode: true,
  // Same origin in production (Caddy). Only `next dev` has a server to forward /api/v1 to the Go API.
  async rewrites() {
    const api = process.env.SHIELD_API_ORIGIN;
    if (process.env.NODE_ENV !== 'development' || !api) return [];
    return [{ source: '/api/v1/:path*', destination: `${api}/api/v1/:path*` }];
  },
};

export default config;
