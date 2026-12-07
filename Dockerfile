FROM python:3.11-slim

WORKDIR /app

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

COPY pyproject.toml README.md LICENSE LICENSE-COMMERCIAL.md NOTICE ./
COPY src/ ./src/

RUN pip install --no-cache-dir . \
    && useradd --create-home --shell /usr/sbin/nologin appuser

USER appuser

ENTRYPOINT ["cra-csaf-openvex-linter"]
CMD ["--help"]
