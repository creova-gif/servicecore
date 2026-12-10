FROM python:3.15-slim

WORKDIR /app
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1

RUN apt-get update && apt-get install -y --no-install-recommends \
    libpango-1.0-0 libpangocairo-1.0-0 libgdk-pixbuf-2.0-0 libffi-dev shared-mime-info \
    && rm -rf /var/lib/apt/lists/*

COPY pyproject.toml ./
COPY src ./src
COPY evals ./evals
RUN pip install --no-cache-dir .

# Playwright browser binaries + system deps for live-URL accessibility scans.
# Must run as root before the USER switch; --with-deps installs the apt packages
# chromium needs on python:3.12-slim.
RUN playwright install --with-deps chromium

RUN addgroup --system servicecore && adduser --system --ingroup servicecore servicecore

EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD ["python", "-c", "import urllib.request; urllib.request.urlopen('http://localhost:8080/readyz', timeout=3)"]
USER servicecore
CMD ["uvicorn", "servicecore.api:create_app", "--factory", "--host", "0.0.0.0", "--port", "8080"]
