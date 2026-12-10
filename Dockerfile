# Nightwatch server image: API + web UI in one process.
# Stage 1 builds the React bundle, stage 2 is a slim, non-root Python runtime.
FROM node:22-alpine AS web
WORKDIR /src/web
COPY web/package.json web/package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY web/ ./
RUN mkdir -p ../nightwatch/api && npm run build

FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 \
    NIGHTWATCH_DB=/data/nightwatch.db NIGHTWATCH_RULES=/app/rules NIGHTWATCH_PLAYBOOKS=/app/playbooks
WORKDIR /app
COPY pyproject.toml README.md LICENSE ./
COPY nightwatch/ nightwatch/
COPY --from=web /src/nightwatch/api/static/ nightwatch/api/static/
RUN pip install --no-cache-dir . && rm -rf build
COPY rules/ rules/
COPY playbooks/ playbooks/
RUN useradd --system --uid 10001 --home /data nightwatch && mkdir -p /data && chown nightwatch /data
USER nightwatch
EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=5s --retries=3 \
  CMD python -c "import urllib.request,sys; urllib.request.urlopen('http://127.0.0.1:8000/api/health', timeout=4)" || exit 1
CMD ["nightwatch", "serve", "--host", "0.0.0.0", "--port", "8000"]
