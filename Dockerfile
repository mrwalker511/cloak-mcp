# cloak-mcp: zero-egress PII redaction MCP server (stdio transport).
#
# Build:  docker build -t cloak-mcp .
# Run:    docker run -i --rm --network none cloak-mcp
#
# --network none is the recommended way to run it: the server needs no network
# at all, so the kernel enforces the zero-egress guarantee.

FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    FASTMCP_CHECK_FOR_UPDATES=off \
    FASTMCP_SHOW_SERVER_BANNER=false

RUN groupadd --system mcpuser \
    && useradd --system --gid mcpuser --home-dir /home/mcpuser --create-home mcpuser

WORKDIR /app

COPY pyproject.toml README.md LICENSE ./
COPY src ./src

RUN pip install --no-cache-dir . \
    && rm -rf /app/src

USER mcpuser

ENTRYPOINT ["cloak-mcp"]
