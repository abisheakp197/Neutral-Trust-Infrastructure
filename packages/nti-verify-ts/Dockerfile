# syntax=docker/dockerfile:1
FROM node:24-bookworm-slim@sha256:57701ab7c5e907b8a28c043c4ae5dad66156fc2016bc05602f07d688cf2c0202

WORKDIR /app
COPY package.json package-lock.json ./
# The verifier needs no build step and no dev dependencies: Node runs the
# TypeScript directly, so the image is the source plus one crypto library.
RUN npm ci --omit=dev && npm cache clean --force

COPY src ./src

RUN useradd --system --uid 10001 nti && chown -R nti /app
USER nti

ENTRYPOINT ["node", "/app/src/cli.ts"]
CMD ["--help"]
