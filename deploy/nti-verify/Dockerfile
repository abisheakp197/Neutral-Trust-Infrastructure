FROM python:3.12-slim

LABEL org.opencontainers.image.source="https://github.com/abisheakp197/Neutral-Trust-Infrastructure"
LABEL org.opencontainers.image.description="NTI verify CLI and MCP server (ML-DSA-87 agent authorization)"

RUN pip install --no-cache-dir ube-foundation==0.4.3 "mcp>=2,<3"

WORKDIR /app
COPY verify.py mcp_server.py ./

ENTRYPOINT ["python"]
CMD ["verify.py", "demo"]
