FROM python:3.12-slim

WORKDIR /app

# Copy all project files
COPY . .

# Explicitly install core dependencies and dev tools
RUN pip install --no-cache-dir sqlglot cryptography opentelemetry-api opentelemetry-sdk pytest pytest-asyncio hypothesis ruff

# Bypass pip script generation entirely; run the Python module directly
ENTRYPOINT ["python", "-m", "argus.interception.mcp_gateway"]
CMD ["--help"]
