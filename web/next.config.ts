import type { NextConfig } from 'next';

const config: NextConfig = {
  // The container image runs `node web/server.js` from the standalone output.
  output: 'standalone',
  poweredByHeader: false,
  reactStrictMode: true,
  // Same origin in production (reverse proxy). For `next dev`, forward /api/v1 to the Go server.
  async rewrites() {
    const api = process.env.SHIELD_API_ORIGIN;
    return api ? [{ source: '/api/v1/:path*', destination: `${api}/api/v1/:path*` }] : [];
  },
};

export default config;
