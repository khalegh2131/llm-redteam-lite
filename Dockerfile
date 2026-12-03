FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

WORKDIR /app

# Install the package first so dependency layers cache well.
COPY pyproject.toml README.md LICENSE ./
COPY src ./src
COPY attacks ./attacks
RUN pip install --no-cache-dir ".[demo]"

COPY examples ./examples
COPY scripts ./scripts
COPY config.example.yaml ./

RUN useradd --create-home --shell /usr/sbin/nologin appuser \
    && mkdir -p /app/reports \
    && chown -R appuser:appuser /app
USER appuser

EXPOSE 8000

CMD ["llm-redteam-lite", "--help"]
