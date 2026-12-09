# Imagen de Caddy con la consola web (export estático de Next.js) adentro.
# Contexto de build: la raíz del repo.

FROM node:26-alpine AS web
WORKDIR /src
RUN npm install -g pnpm@12 --no-fund --no-audit
COPY package.json pnpm-workspace.yaml pnpm-lock.yaml ./
COPY contracts/gen/ts contracts/gen/ts
COPY web web
RUN pnpm install --frozen-lockfile \
 && pnpm --filter web build

FROM caddy:2-alpine
COPY deploy/caddy/Caddyfile /etc/caddy/Caddyfile
COPY --from=web /src/web/out /srv/web
