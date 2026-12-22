FROM node:22-bookworm-slim

ENV NODE_ENV=production \
    PORT=10000 \
    STORAGE_DIR=/tmp/cybervault \
    YARA_RULES_DIR=/app/rules \
    YARA_BINARY=/usr/bin/yara

RUN apt-get update \
    && apt-get install -y --no-install-recommends yara ca-certificates \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

COPY package.json ./
RUN npm install --include=dev

COPY . .
RUN npm run build \
    && npm prune --omit=dev \
    && mkdir -p /tmp/cybervault/temporary /tmp/cybervault/reports \
    && chmod +x /app/docker-entrypoint.sh

EXPOSE 10000

ENTRYPOINT ["/bin/sh", "/app/docker-entrypoint.sh"]
