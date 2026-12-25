# node:22-alpine, pinned by manifest-list digest. Bump deliberately.
FROM node:22-alpine@sha256:0e1754758c2df4cfa3e68d59e2e1b7374bb7fd9ea6328eaaacf15cc934af8202 AS builder

WORKDIR /app

COPY package*.json ./
RUN npm ci --ignore-scripts

COPY tsconfig.json tsup.config.ts tool-tiers.json ./
COPY src ./src
RUN npm run build && npm prune --omit=dev

FROM node:22-alpine@sha256:0e1754758c2df4cfa3e68d59e2e1b7374bb7fd9ea6328eaaacf15cc934af8202 AS production

# Pull distro updates, then require the busybox packages that fix
# CVE-2026-124747 (Alpine 3.24: busybox, busybox-binsh and ssl_client
# >= 1.37.0-r35). Changing this layer also busts the cached apk upgrade layer,
# and the build fails if any of the three is still below the floor.
RUN apk -U upgrade --no-cache \
  && apk add --no-cache --upgrade 'busybox>=1.37.0-r35' 'busybox-binsh>=1.37.0-r35' 'ssl_client>=1.37.0-r35' \
  && for pkg in busybox busybox-binsh ssl_client; do \
       ver=$(apk list --installed "$pkg" | awk -v p="$pkg-" 'index($1, p) == 1 { print substr($1, length(p) + 1); exit }'); \
       cmp=$(apk version -t "$ver" 1.37.0-r35); \
       echo "runtime $pkg=${ver}"; \
       if [ "$cmp" != "=" ] && [ "$cmp" != ">" ]; then \
         echo "$pkg ${ver} is below 1.37.0-r35 (CVE-2026-124747)" >&2; \
         exit 1; \
       fi; \
     done \
  && addgroup -g 1001 -S traceless \
  && adduser -S traceless -u 1001 -G traceless

WORKDIR /app

COPY --from=builder --chown=traceless:traceless /app/package.json ./
COPY --from=builder --chown=traceless:traceless /app/dist ./dist
COPY --from=builder --chown=traceless:traceless /app/node_modules ./node_modules
COPY --from=builder --chown=traceless:traceless /app/tool-tiers.json ./tool-tiers.json

# npm/npx are not needed at runtime and carry their own CVE surface.
RUN rm -rf /usr/local/lib/node_modules/npm /usr/local/bin/npm /usr/local/bin/npx

USER traceless

EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=10s --start-period=5s --retries=3 \
  CMD wget --no-verbose --tries=1 --spider http://localhost:8080/health || exit 1

# 0.0.0.0 is safe only because startup refuses to listen without a real
# CONDUIT_S2S_SECRET, which is supplied at runtime by the platform and never
# baked into the image. AUTH_MODE=gateway never falls back to env credentials;
# org UUID, signing secret, and API base arrive per request on gateway headers.
# There is no default Traceless API host.
ENV NODE_ENV=production \
    LOG_LEVEL=info \
    MCP_TRANSPORT=http \
    MCP_HTTP_PORT=8080 \
    MCP_HTTP_HOST=0.0.0.0 \
    AUTH_MODE=gateway \
    TRACELESS_TOOL_TIERS=admin \
    TRACELESS_MAX_REPLICAS=1

CMD ["node", "dist/http.js"]

ARG VERSION="unknown"
ARG COMMIT_SHA="unknown"
ARG BUILD_DATE="unknown"

LABEL io.modelcontextprotocol.server.name="io.github.WYRE-AI/traceless-mcp"
LABEL maintainer="engineering@wyre.ai"
LABEL version="${VERSION}"
LABEL description="Traceless MCP Server - WYRE REST sidecar for the Traceless API"
LABEL org.opencontainers.image.title="traceless-mcp"
LABEL org.opencontainers.image.description="Model Context Protocol sidecar for Traceless MFA, Trace, and password APIs"
LABEL org.opencontainers.image.version="${VERSION}"
LABEL org.opencontainers.image.created="${BUILD_DATE}"
LABEL org.opencontainers.image.revision="${COMMIT_SHA}"
LABEL org.opencontainers.image.source="https://github.com/WYRE-AI/traceless-mcp"
LABEL org.opencontainers.image.documentation="https://github.com/WYRE-AI/traceless-mcp/blob/main/README.md"
LABEL org.opencontainers.image.url="https://github.com/WYRE-AI/traceless-mcp/pkgs/container/traceless-mcp"
LABEL org.opencontainers.image.vendor="Wyre Technology"
LABEL org.opencontainers.image.licenses="Apache-2.0"
