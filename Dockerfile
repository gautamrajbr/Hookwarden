# syntax=docker/dockerfile:1.7
# Production image: build with the full toolchain, run on distroless (no shell, no package
# manager) as a non-root user. One image, several roles: HOOKWARDEN_ROLE=api|worker|scheduler|all.
#   docker run ... ghcr.io/<owner>/hookwarden                         # server (role from env)
#   docker run ... ghcr.io/<owner>/hookwarden dist/cli/index.js migrate   # CLI

ARG NODE_VERSION=24

FROM node:${NODE_VERSION}-bookworm-slim AS build
WORKDIR /app
COPY package.json package-lock.json ./
# No install scripts: nothing in the production tree needs them (supply-chain hardening).
RUN npm ci --ignore-scripts --no-audit --no-fund
COPY tsconfig.json tsconfig.build.json ./
COPY src ./src
RUN npm run build && npm prune --omit=dev --ignore-scripts

FROM gcr.io/distroless/nodejs${NODE_VERSION}-debian12:nonroot
WORKDIR /app
ENV NODE_ENV=production \
    HOST=0.0.0.0 \
    PORT=8080
COPY --from=build /app/package.json ./package.json
COPY --from=build /app/node_modules ./node_modules
COPY --from=build /app/dist ./dist
COPY migrations ./migrations
USER nonroot
EXPOSE 8080 9464
HEALTHCHECK --interval=15s --timeout=3s --start-period=20s --retries=3 \
  CMD ["/nodejs/bin/node", "-e", "fetch('http://127.0.0.1:'+(process.env.PORT||8080)+'/healthz').then(r=>process.exit(r.ok?0:1),()=>process.exit(1))"]
# The distroless entrypoint is node itself.
CMD ["dist/main.js"]
