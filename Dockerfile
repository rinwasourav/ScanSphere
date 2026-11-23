FROM python:3.12-slim-bookworm@sha256:935c3c5b12357a7e10caa9c1e6ca5692344d97cf229832ef584be2cec9fc03df

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    HOME=/home/scanner \
    PLAYWRIGHT_BROWSERS_PATH=/ms-playwright

RUN groupadd --system scanner && useradd --system --gid scanner --create-home scanner
WORKDIR /app
COPY pyproject.toml README.md ./
COPY webscanner ./webscanner
ARG INSTALL_PLAYWRIGHT=false
RUN python -m pip install --no-cache-dir --upgrade pip && \
    python -m pip install --no-cache-dir . && \
    if [ "$INSTALL_PLAYWRIGHT" = "true" ]; then \
        python -m pip install --no-cache-dir '.[js]' && \
        python -m playwright install --with-deps chromium; \
    fi && \
    mkdir -p /reports && chown scanner:scanner /reports

USER scanner
VOLUME ["/reports"]
WORKDIR /reports
HEALTHCHECK --interval=30s --timeout=5s --start-period=5s --retries=3 CMD ["webscan", "--help"]
ENTRYPOINT ["webscan"]
CMD ["--help"]
