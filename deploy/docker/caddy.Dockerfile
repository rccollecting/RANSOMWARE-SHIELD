# Edge proxy image for the compose (Linux) alternative: Caddy plus the static console.
# There is no Node.js at runtime; Node only exists in the build stage. Build context is the
# repo root. `pnpm build` runs next build and then web/scripts/csp-from-export.mjs, which
# writes out/_shield/csp.caddy (the per-page CSP that deploy/caddy/console.caddy imports).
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
RUN pnpm --filter @shield/web build && test -s web/out/_shield/csp.caddy

FROM caddy:2@sha256:05d7be1eb161002c57802c6e55758fb833decec4de0ad085a91306d42c7dba41
ENV SHIELD_CONSOLE_ROOT=/srv/console
COPY --from=build /repo/web/out /srv/console
