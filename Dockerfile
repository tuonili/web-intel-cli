# web-intel-cli MCP server image (used by Glama for MCP introspection).
# Zero runtime dependencies: the package is installed with --no-deps and speaks MCP over stdio.
#   docker build -t web-intel-cli .
#   echo '{"jsonrpc":"2.0","id":1,"method":"tools/list"}' | docker run -i --rm web-intel-cli
FROM python:3.12-slim

LABEL org.opencontainers.image.title="web-intel-cli" \
      org.opencontainers.image.source="https://github.com/tuonili/web-intel-cli" \
      org.opencontainers.image.licenses="MIT" \
      io.modelcontextprotocol.server.name="io.github.tuonili/web-intel-cli"

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app

COPY pyproject.toml README.md LICENSE ./
COPY src ./src

RUN pip install --no-cache-dir --no-deps .

RUN useradd --create-home --shell /usr/sbin/nologin app

USER app

ENTRYPOINT ["web-intel", "mcp"]
