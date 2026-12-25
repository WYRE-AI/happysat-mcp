# Multi-stage build for efficient container size
FROM node:22-alpine AS builder

ARG VERSION="unknown"
ARG COMMIT_SHA="unknown"
ARG BUILD_DATE="unknown"

WORKDIR /app

COPY package*.json ./
RUN npm ci --ignore-scripts

COPY . .
RUN npm run build
RUN npm prune --omit=dev

FROM node:22-alpine AS production

# Pull distro updates, then require the busybox packages that fix
# CVE-2026-124747 (Alpine 3.25: busybox, busybox-binsh and ssl_client
# >= 1.38.0-r13). Changing this layer also busts the cached apk upgrade layer,
# and the build fails if any of the three is still below the floor.
RUN apk -U upgrade --no-cache \
  && apk add --no-cache --upgrade 'busybox>=1.38.0-r13' 'busybox-binsh>=1.38.0-r13' 'ssl_client>=1.38.0-r13' \
  && for pkg in busybox busybox-binsh ssl_client; do \
       ver=$(apk list --installed "$pkg" | awk -v p="$pkg-" 'index($1, p) == 1 { print substr($1, length(p) + 1); exit }'); \
       cmp=$(apk version -t "$ver" 1.38.0-r13); \
       echo "runtime $pkg=${ver}"; \
       if [ "$cmp" != "=" ] && [ "$cmp" != ">" ]; then \
         echo "$pkg ${ver} is below 1.38.0-r13 (CVE-2026-124747)" >&2; \
         exit 1; \
       fi; \
     done

RUN addgroup -g 1001 -S happysat && \
    adduser -S happysat -u 1001 -G happysat

WORKDIR /app

COPY --from=builder /app/package.json ./
COPY --from=builder /app/dist ./dist
COPY --from=builder /app/node_modules ./node_modules

RUN mkdir -p /app/logs && chown -R happysat:happysat /app

# Remove bundled npm/npx from the runtime image - not needed at runtime; CMD
# runs node directly, and this trims a class of Trivy findings against npm's
# own bundled dependencies in the base image.
RUN rm -rf /usr/local/lib/node_modules/npm /usr/local/bin/npm /usr/local/bin/npx

USER happysat

EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=10s --start-period=5s --retries=3 \
  CMD wget --no-verbose --tries=1 --spider http://localhost:8080/health || exit 1

ENV NODE_ENV=production
ENV LOG_LEVEL=info
ENV MCP_TRANSPORT=http
ENV MCP_HTTP_PORT=8080
# All interfaces inside the container. Startup still refuses to listen unless
# CONDUIT_S2S_SECRET is a real secret (empty values and known placeholders
# exit). MCP_ALLOW_INSECURE_DEV=1 forces 127.0.0.1 even when this is 0.0.0.0.
ENV MCP_HTTP_HOST=0.0.0.0
# Gateway mode reads the API key from X-HappySat-Api-Key only, exchanges it
# for a PartnerHub Bearer token per request, and never falls back to env.
ENV AUTH_MODE=gateway

CMD ["node", "dist/http.js"]

ARG VERSION="unknown"
ARG COMMIT_SHA="unknown"
ARG BUILD_DATE="unknown"

LABEL io.modelcontextprotocol.server.name="io.github.WYRE-AI/happysat-mcp"
LABEL maintainer="engineering@wyre.ai"
LABEL version="${VERSION}"
LABEL description="HappySat MCP Server - read-only Model Context Protocol server for Invarosoft PartnerHub CSAT"
LABEL org.opencontainers.image.title="happysat-mcp"
LABEL org.opencontainers.image.description="Read-only Model Context Protocol server for Invarosoft PartnerHub CSAT (HappySat)"
LABEL org.opencontainers.image.version="${VERSION}"
LABEL org.opencontainers.image.created="${BUILD_DATE}"
LABEL org.opencontainers.image.revision="${COMMIT_SHA}"
LABEL org.opencontainers.image.source="https://github.com/WYRE-AI/happysat-mcp"
LABEL org.opencontainers.image.documentation="https://github.com/WYRE-AI/happysat-mcp/blob/main/README.md"
LABEL org.opencontainers.image.url="https://github.com/WYRE-AI/happysat-mcp/pkgs/container/happysat-mcp"
LABEL org.opencontainers.image.vendor="Wyre Technology"
LABEL org.opencontainers.image.licenses="Apache-2.0"
