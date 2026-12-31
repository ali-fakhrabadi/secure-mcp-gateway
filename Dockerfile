# One image for every service of the stack; Compose chooses the command.
FROM python:3.12.16-slim-trixie

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PYTHONPATH=/app/src
WORKDIR /app

COPY requirements.txt ./
RUN pip install --no-cache-dir --no-deps --require-hashes -r requirements.txt \
    && useradd --uid 10001 --no-create-home --shell /usr/sbin/nologin app

COPY src ./src
COPY evals ./evals
COPY policy.yaml tools.lock.json ./
COPY --chmod=755 scripts/gatewayctl /usr/local/bin/gatewayctl

USER 10001
CMD ["python", "-m", "secure_mcp_gateway.server"]
