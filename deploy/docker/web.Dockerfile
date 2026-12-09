# Next.js console, standalone output, non-root. Build context is the repo root.
# Requires `output: 'standalone'` in web/next.config.ts.
FROM node:24-alpine@sha256:c20202e30389495313c0525dea9595a486ff2b09dda6bdf40bf95706e2498a54 AS build
WORKDIR /repo
RUN corepack enable
COPY package.json pnpm-lock.yaml pnpm-workspace.yaml ./
COPY web/package.json ./web/
COPY mobile/package.json ./mobile/
RUN --mount=type=cache,target=/root/.local/share/pnpm/store \
    pnpm install --frozen-lockfile --filter @shield/web...
COPY web ./web
ENV NEXT_TELEMETRY_DISABLED=1
RUN pnpm --filter @shield/web build

FROM node:24-alpine@sha256:c20202e30389495313c0525dea9595a486ff2b09dda6bdf40bf95706e2498a54
ENV NODE_ENV=production NEXT_TELEMETRY_DISABLED=1
WORKDIR /app
COPY --from=build --chown=65532:65532 /repo/web/.next/standalone ./
COPY --from=build --chown=65532:65532 /repo/web/.next/static ./web/.next/static
USER 65532:65532
EXPOSE 3000
CMD ["node", "web/server.js"]
