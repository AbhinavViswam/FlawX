# FlawX all-in-one scanner image (FX-053).
# Preinstalls FlawX (with packaged Opengrep rules) plus pinned Opengrep, Gitleaks, Trivy and Nuclei.
# Note: ZAP baseline/active runs via the official `zaproxy/zap-stable` Docker image (ADR-002),
# and Nuclei community templates are downloaded at runtime or mounted at /home/flawx/nuclei-templates.

FROM zricethezav/gitleaks:v8.30.1 AS gitleaks
FROM aquasec/trivy:0.77.0 AS trivy

FROM python:3.12-slim-bookworm AS tools
ARG TARGETARCH
ARG OPENGREP_VERSION=2.1.0
ARG NUCLEI_VERSION=3.11.1

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates curl unzip \
    && rm -rf /var/lib/apt/lists/*

RUN set -eu; \
    case "${TARGETARCH}" in \
        amd64) og_arch="x86"; nuc_arch="amd64" ;; \
        arm64) og_arch="aarch64"; nuc_arch="arm64" ;; \
        *) echo "Unsupported architecture: ${TARGETARCH}" >&2; exit 1 ;; \
    esac; \
    curl -fsSL "https://github.com/opengrep/opengrep/releases/download/v${OPENGREP_VERSION}/opengrep_linux_${og_arch}" \
        -o /usr/local/bin/opengrep; \
    chmod 0755 /usr/local/bin/opengrep; \
    curl -fsSL "https://github.com/projectdiscovery/nuclei/releases/download/v${NUCLEI_VERSION}/nuclei_${NUCLEI_VERSION}_linux_${nuc_arch}.zip" \
        -o /tmp/nuclei.zip; \
    curl -fsSL "https://github.com/projectdiscovery/nuclei/releases/download/v${NUCLEI_VERSION}/nuclei_${NUCLEI_VERSION}_checksums.txt" \
        -o /tmp/nuclei_checksums.txt; \
    expected="$(grep "nuclei_${NUCLEI_VERSION}_linux_${nuc_arch}.zip" /tmp/nuclei_checksums.txt | awk '{print $1}')"; \
    test -n "${expected}"; \
    echo "${expected}  /tmp/nuclei.zip" | sha256sum -c -; \
    unzip -q /tmp/nuclei.zip nuclei -d /usr/local/bin; \
    chmod 0755 /usr/local/bin/nuclei; \
    rm -f /tmp/nuclei.zip /tmp/nuclei_checksums.txt

FROM python:3.12-slim-bookworm

LABEL org.opencontainers.image.title="FlawX" \
      org.opencontainers.image.description="Local-first, open-source security scanner for web apps" \
      org.opencontainers.image.licenses="Apache-2.0"

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates git \
    && rm -rf /var/lib/apt/lists/* \
    && git config --system --add safe.directory '*'

COPY --from=gitleaks /usr/bin/gitleaks /usr/local/bin/gitleaks
COPY --from=trivy /usr/local/bin/trivy /usr/local/bin/trivy
COPY --from=tools /usr/local/bin/opengrep /usr/local/bin/opengrep
COPY --from=tools /usr/local/bin/nuclei /usr/local/bin/nuclei

WORKDIR /opt/flawx
COPY pyproject.toml LICENSE NOTICE README.md ./
COPY src ./src
COPY rules ./rules
RUN pip install --no-cache-dir . && rm -rf /opt/flawx /root/.cache/pip

RUN groupadd --system --gid 10001 flawx \
    && useradd --system --uid 10001 --gid flawx --create-home --home-dir /home/flawx flawx \
    && mkdir -p /home/flawx/.flawx /workspace \
    && chown -R flawx:flawx /home/flawx /workspace

ENV HOME=/home/flawx \
    FLAWX_HOME=/home/flawx/.flawx

WORKDIR /workspace
USER flawx

HEALTHCHECK NONE
ENTRYPOINT ["flawx"]
CMD ["--help"]
