# Self-hosted CyberShield API (Node.js + SQLite). See README.md.
FROM node:22-alpine AS build
WORKDIR /app
COPY package.json package-lock.json tsconfig.json tsconfig.node.json ./
RUN npm ci
COPY src ./src
RUN npm run build:node && npm prune --omit=dev

FROM node:22-alpine
WORKDIR /app
ENV NODE_ENV=production PORT=8787 DATABASE_PATH=/data/cybershield.sqlite SCHEMA_PATH=/app/schema.sql
COPY --from=build /app/node_modules ./node_modules
COPY --from=build /app/dist ./dist
COPY package.json schema.sql ./
RUN mkdir -p /data && chown node:node /data
VOLUME /data
EXPOSE 8787
USER node
CMD ["node", "--no-warnings=ExperimentalWarning", "dist/node.js"]
