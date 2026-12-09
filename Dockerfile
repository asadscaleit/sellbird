FROM python:3.12-slim

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PIP_NO_CACHE_DIR=1 \
    PLAYWRIGHT_BROWSERS_PATH=/ms-playwright \
    SELLBIRD_HOME=/app

# System deps (curl needed for the Claude CLI installer)
RUN apt-get update && apt-get install -y --no-install-recommends \
    curl ca-certificates \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

# Python deps first (cached layer — rebuilds only when the lock file changes),
# then Chromium + its system libraries in the same layer cleanup pass.
# requirements.lock pins every package, direct and transitive, to an exact
# version and file hash (regenerate it with the command in its header), so two
# builds of the same commit install the same code and a swapped package fails.
COPY requirements.lock .
RUN pip install --no-cache-dir --require-hashes --no-deps -r requirements.lock \
    && playwright install --with-deps chromium \
    && rm -rf /var/lib/apt/lists/* /root/.cache

# Match the checkout owner on Linux; remain non-root.
ARG SELLBIRD_UID=1000
ARG SELLBIRD_GID=1000
RUN test "$SELLBIRD_UID" -gt 0 && test "$SELLBIRD_GID" -gt 0 \
    && groupadd --gid "$SELLBIRD_GID" sellbird \
    && useradd --create-home --uid "$SELLBIRD_UID" --gid "$SELLBIRD_GID" sellbird \
    && mkdir -p /app/data \
    && chown -R sellbird:sellbird /app /ms-playwright

# Copy project (config/prompts are typically bind-mounted over these at runtime)
COPY --chown=sellbird:sellbird sellbird/ sellbird/
COPY --chown=sellbird:sellbird prompts/ prompts/
COPY --chown=sellbird:sellbird skills/ skills/
COPY --chown=sellbird:sellbird sellbird.yaml .

USER sellbird
ENV PATH="/home/sellbird/.local/bin:${PATH}"

# Claude Code CLI, installed as the runtime user so ~/.local/bin is correct.
# Download separately so fetch failures cannot be hidden by a shell pipeline.
# Fail the build if installation or Sellbird's CLI isolation check fails.
RUN installer="$(mktemp)" \
    && curl -fsSL https://claude.ai/install.sh -o "$installer" \
    && bash "$installer" \
    && rm "$installer" \
    && python -c "from sellbird.claude_runtime import check_cli; print(check_cli())"

# Healthy = the dashboard is accepting connections on its loopback port. The
# heartbeat loop is started from the dashboard on demand, so database activity
# is not a reliable liveness signal for the container's main process.
HEALTHCHECK --interval=1m --timeout=10s --start-period=1m --retries=3 \
  CMD python -c "import socket; socket.create_connection(('127.0.0.1', 5555), timeout=5).close()"

# WebUI first: `docker run` serves the dashboard; it starts/stops the
# heartbeat loop itself. Any arguments replace the default command, so
# `docker compose run --rm sellbird setup` runs the setup wizard.
ENTRYPOINT ["python", "-m", "sellbird"]
CMD ["dashboard"]
