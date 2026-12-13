# cloak-mcp: zero-egress PII redaction MCP server (stdio transport).
#
# Pull:   docker pull ghcr.io/mrwalker511/cloak-mcp:latest
# Build:  docker build -t cloak-mcp .
# Run:    docker run -i --rm --network none ghcr.io/mrwalker511/cloak-mcp:latest
#
# --network none is the recommended way to run it: the server needs no network
# at all, so the kernel enforces the zero-egress guarantee.

FROM python:3.12-slim

# The MCP registry reads io.modelcontextprotocol.server.name to confirm that this
# image belongs to the server.json entry. org.opencontainers.image.source links
# the GHCR package to the GitHub repository.
LABEL io.modelcontextprotocol.server.name="io.github.mrwalker511/cloak-mcp" \
      org.opencontainers.image.title="cloak-mcp" \
      org.opencontainers.image.description="Zero-egress PII and secret redaction plus log triage, as a local MCP server." \
      org.opencontainers.image.source="https://github.com/mrwalker511/cloak-mcp" \
      org.opencontainers.image.licenses="Apache-2.0"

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
