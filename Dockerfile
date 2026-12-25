FROM node:26-slim@sha256:a74d637856659a6f5bb7e8e815a0c9c0be1901711ae0d0279c1e8a53e8d0c27e AS frontend
WORKDIR /src
COPY frontend/package.json frontend/package-lock.json ./
RUN npm ci
COPY frontend/ ./
RUN npm run build

FROM ghcr.io/astral-sh/uv:0.14.0@sha256:63f073253f2826c7776cfd6072c08003422c4ada0ed87c7edc734ad2358f2c7f AS uv

FROM python:3.12-slim@sha256:df5f432ededef71dda688441d1e57f631b2427541ac6cce5cf65da41745d3f76
ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1 UV_LINK_MODE=copy UV_PYTHON_DOWNLOADS=never
COPY --from=uv /uv /usr/local/bin/uv
RUN useradd --system --uid 10001 --home-dir /app cspm
WORKDIR /app
COPY pyproject.toml uv.lock README.md LICENSE NOTICE ./
RUN uv sync --frozen --no-dev --no-install-project --no-cache
COPY backend/ backend/
COPY collectors/ collectors/
COPY analyzers/ analyzers/
COPY attack_paths/ attack_paths/
RUN uv sync --frozen --no-dev --no-cache && mkdir data && chown cspm data
COPY --from=frontend /src/dist frontend/dist
USER cspm
ENV PATH=/app/.venv/bin:$PATH CSPM_HOST=0.0.0.0
EXPOSE 8102
HEALTHCHECK --interval=30s --timeout=5s --start-period=30s CMD ["python", "-c", "import urllib.request as u; u.urlopen(u.Request('http://127.0.0.1:8102/api/v1/health', headers={'Host': 'localhost'}), timeout=4)"]
CMD ["sh", "-c", "cspm migrate && exec cspm serve"]
