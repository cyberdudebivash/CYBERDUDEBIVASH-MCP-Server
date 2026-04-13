# frontend/Dockerfile
# © 2026 CYBERDUDEBIVASH Ecosystem (Bivash Kumar) – All Rights Reserved
# Production Multi-Stage Build – Next.js 14 + Nginx Alpine

# ── Stage 1: Build ─────────────────────────────────────────────────────────────
FROM node:20-alpine AS builder

WORKDIR /app

# Cache dependencies layer
COPY package*.json ./
RUN npm ci --prefer-offline

# Copy source and build
COPY . .

# Build Next.js with static export
ENV NEXT_TELEMETRY_DISABLED=1
RUN npm run build

# ── Stage 2: Production – Nginx ────────────────────────────────────────────────
FROM nginx:1.27-alpine AS production

# Security: drop unnecessary capabilities
RUN apk add --no-cache curl && \
    rm -rf /usr/share/nginx/html/*

# Copy built static output
COPY --from=builder /app/out /usr/share/nginx/html

# Copy hardened nginx config
COPY nginx.conf /etc/nginx/conf.d/default.conf

EXPOSE 80

HEALTHCHECK --interval=30s --timeout=5s --retries=3 \
    CMD curl -f http://localhost/api/v1/health || exit 1

CMD ["nginx", "-g", "daemon off;"]
