FROM python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016

WORKDIR /app
COPY proxy.py /app/proxy.py

RUN useradd --system --uid 10001 nti && chown -R nti /app
USER nti

ENV NTI_POLICY=/etc/nti/policy.json \
    NTI_RECEIPTS=/var/log/nti/receipts.jsonl

# The downstream server must be installed in this image, or reachable from it.
# Example: docker run -e NTI_DOWNSTREAM="npx -y @modelcontextprotocol/server-filesystem /srv" ...
ENTRYPOINT ["python", "/app/proxy.py"]
