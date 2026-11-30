# OPA/Kyverno bundle: the policy files sit at the image root, next to .manifest.
FROM scratch
LABEL org.opencontainers.image.source="https://github.com/abisheakp197/Neutral-Trust-Infrastructure"
COPY .manifest /.manifest
COPY policy.rego /policy.rego
COPY data.json /data.json
