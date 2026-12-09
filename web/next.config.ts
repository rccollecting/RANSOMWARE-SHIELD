import type { NextConfig } from "next";

// Producción: exportación estática (`out/`) que sirve Caddy; `/api/*` va a
// shieldd en el mismo origen. En `next dev` se reenvía `/api/*` al backend
// local. Los rewrites solo existen en desarrollo: con `output: "export"` el
// build falla si están definidos.
const isDev = process.env.NODE_ENV === "development";
const devApi = process.env.SHIELD_DEV_API ?? "http://localhost:8080";

const nextConfig: NextConfig = {
  output: "export",
  trailingSlash: true,
  images: { unoptimized: true },
  reactStrictMode: true,
  poweredByHeader: false,
};

if (isDev) {
  // Sin esto, trailingSlash redirige /api/v1/x a /api/v1/x/ antes del rewrite.
  nextConfig.skipTrailingSlashRedirect = true;
  nextConfig.rewrites = async () => [
    { source: "/api/:path*", destination: `${devApi}/api/:path*` },
  ];
}

export default nextConfig;
