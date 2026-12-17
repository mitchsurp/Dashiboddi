FROM node:20-alpine

WORKDIR /app

# Install backend deps
COPY backend/package.json ./
RUN npm install --omit=dev

# Copy server
COPY backend/server.js ./

# Copy static frontends
COPY frontend/ ./frontend/
COPY admin/ ./admin/

# Data volume for config, uploads, backups, and feedback persistence
VOLUME ["/data"]

EXPOSE 3000

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD wget -qO- "http://127.0.0.1:${PORT:-3000}/api/health" > /dev/null || exit 1

CMD ["node", "server.js"]
