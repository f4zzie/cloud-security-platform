FROM node:24-slim AS frontend
WORKDIR /src
COPY frontend/package.json frontend/package-lock.json ./
RUN npm ci
COPY frontend/ ./
RUN npm run build

FROM python:3.12-slim
ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1 UV_LINK_MODE=copy UV_PYTHON_DOWNLOADS=never
RUN pip install --no-cache-dir uv==0.13.13 && useradd --system --uid 10001 --home-dir /app cspm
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
