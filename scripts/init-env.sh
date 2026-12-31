#!/usr/bin/env bash
# Write .env with a fresh random value for every secret. Never overwrites an existing file.
set -euo pipefail
cd "$(dirname "$0")/.."
if [ -e .env ]; then
  echo ".env already exists, nothing changed"
  exit 0
fi
umask 077
{
  for name in POSTGRES_PASSWORD GATEWAY_DB_PASSWORD CONSOLE_DB_PASSWORD CRM_DB_PASSWORD \
      CALENDAR_DB_PASSWORD ERP_DB_PASSWORD TASKS_DB_PASSWORD AUDIT_HMAC_KEY CONSOLE_SESSION_KEY \
      SALES_AGENT_TOKEN OPS_AGENT_TOKEN REPORT_AGENT_TOKEN OPERATOR_TOKEN \
      CRM_SERVICE_TOKEN CALENDAR_SERVICE_TOKEN ERP_SERVICE_TOKEN TASKS_SERVICE_TOKEN; do
    echo "$name=$(openssl rand -hex 32)"
  done
  cat <<'SETTINGS'

# Model for the agent runner: "ollama" (local) or "claude" (needs ANTHROPIC_API_KEY)
AGENT_PROVIDER=ollama
AGENT_MODEL=llama3.1-agent
OLLAMA_URL=http://host.docker.internal:11434
ANTHROPIC_API_KEY=

# The console is published on 127.0.0.1 without TLS. Behind an HTTPS proxy, set this to 0.
CONSOLE_INSECURE_COOKIES=1
SETTINGS
} > .env
echo "wrote .env"
