# Minimal generic Linux/Node/bash base image for local-sandbox.
FROM amazonlinux:2023

RUN dnf -y install \
    bash \
    ca-certificates \
    curl-minimal \
    findutils \
    git \
    gzip \
    iproute \
    openssl \
    python3 \
    shadow-utils \
    sudo \
    tar \
    which \
    xz \
  && dnf clean all

# Install the official Node.js binary distribution verified by pinned SHA-256
# checksums so 100% of installed RPMs come from official Amazon Linux 2023
# repositories with matching SRPMs in amazonlinux-source.
ARG NODE_VERSION=24.23.0
ARG NODE_SHA256_ARM64=2887a787e600588c0bac69748f8544b5627aff1e6957634225e6f59940297d7b
ARG NODE_SHA256_AMD64=2fc22187ff0f84142061112bb34fa8e1f5161172f0735b8aa98ba45917fa2369

RUN set -eu \
  && arch="$(uname -m)" \
  && case "$arch" in \
       aarch64|arm64) node_arch="arm64"; node_sha256="$NODE_SHA256_ARM64" ;; \
       x86_64|amd64)  node_arch="x64";   node_sha256="$NODE_SHA256_AMD64" ;; \
       *) echo "unsupported architecture: $arch" >&2; exit 1 ;; \
     esac \
  && tarball="node-v${NODE_VERSION}-linux-${node_arch}.tar.xz" \
  && curl -fsSL --retry 3 --retry-delay 5 \
       "https://nodejs.org/dist/v${NODE_VERSION}/${tarball}" \
       -o "/tmp/${tarball}" \
  && printf '%s  /tmp/%s\n' "$node_sha256" "$tarball" | sha256sum -c - \
  && tar -xJf "/tmp/${tarball}" -C /usr/local --strip-components=1 --no-same-owner \
  && rm -f "/tmp/${tarball}" \
  && install -d -m 0755 /usr/share/licenses/local-sandbox/nodejs \
  && mv /usr/local/LICENSE /usr/share/licenses/local-sandbox/nodejs/LICENSE \
  && chmod 0644 /usr/share/licenses/local-sandbox/nodejs/LICENSE \
  && rm -f /usr/local/README.md /usr/local/CHANGELOG.md \
  && ln -sf ../local/bin/node /usr/bin/node \
  && ln -sf ../local/bin/npm /usr/bin/npm \
  && ln -sf ../local/bin/npx /usr/bin/npx \
  && ln -sf ../local/bin/corepack /usr/bin/corepack \
  && corepack enable --install-directory /usr/local/bin \
  && test "$(/usr/local/bin/node --version)" = "v${NODE_VERSION}"

# Embed package inventory, third-party notices, and source attribution inside
# the rootfs so every image carries complete license and SRPM provenance.
RUN set -eu \
  && arch="$(uname -m)" \
  && install -d -m 0755 /usr/share/licenses/local-sandbox \
  && printf '%s\n' "$NODE_VERSION" > /usr/share/licenses/local-sandbox/NODEJS_VERSION \
  && releasever="$(rpm -q --provides system-release 2>/dev/null | sed -n 's/^system-release(releasever) = //p' | head -n 1 || true)" \
  && if [ -z "$releasever" ] && [ -f /etc/dnf/vars/releasever ]; then \
       releasever="$(tr -d '[:space:]' < /etc/dnf/vars/releasever)"; \
     fi \
  && releasever="${releasever:-latest}" \
  && printf '%s\n' "$releasever" > /usr/share/licenses/local-sandbox/AL2023_RELEASEVER \
  && rpm -qa --qf '%{NAME}\t%{EVR}.%{ARCH}\t%{LICENSE}\t%{SOURCERPM}\n' > /tmp/rpm-packages.tsv \
  && printf 'nodejs\t%s.%s\tMIT\tnode-v%s.tar.xz\n' "$NODE_VERSION" "$arch" "$NODE_VERSION" >> /tmp/rpm-packages.tsv \
  && { printf 'NAME\tEVRA\tLICENSE\tSOURCERPM\n'; LC_ALL=C sort /tmp/rpm-packages.tsv; } > /usr/share/licenses/local-sandbox/PACKAGES.tsv \
  && rm -f /tmp/rpm-packages.tsv \
  && printf '%s\n' \
       'local-sandbox runtime-node24 Third-Party Software Notices' \
       '=========================================================' \
       '' \
       'This root filesystem image combines:' \
       '' \
       '1. Amazon Linux 2023 packages (RPM)' \
       '   - Complete package, version, license, and matching SRPM inventory:' \
       '     /usr/share/licenses/local-sandbox/PACKAGES.tsv' \
       '   - Per-package upstream license texts are installed under:' \
       '     /usr/share/licenses/<package>/' \
       "   - Upstream source packages (SRPMs): Amazon Linux 2023 amazonlinux-source (releasever: ${releasever})" \
       '' \
       "2. Node.js v${NODE_VERSION} (official nodejs.org binary distribution)" \
       '   - License: MIT (plus bundled third-party component notices)' \
       '   - Full license and third-party notices:' \
       '     /usr/share/licenses/local-sandbox/nodejs/LICENSE' \
       '   - Official source tarball:' \
       "     https://nodejs.org/dist/v${NODE_VERSION}/node-v${NODE_VERSION}.tar.xz" \
       '' \
       '3. Complete Corresponding Source' \
       '   - See /usr/share/licenses/local-sandbox/SOURCE.txt for retrieval' \
       '     instructions and the published sibling OCI corresponding-source artifact.' \
       > /usr/share/licenses/local-sandbox/THIRD_PARTY_NOTICES.txt \
  && printf '%s\n' \
       'Complete Corresponding Source for local-sandbox runtime-node24' \
       '==============================================================' \
       '' \
       "This image contains Amazon Linux 2023 packages (including GPL/LGPL and other" \
       "open-source software) and the official Node.js v${NODE_VERSION} distribution." \
       '' \
       '- Package & SRPM inventory: /usr/share/licenses/local-sandbox/PACKAGES.tsv' \
       '- Third-party notices:      /usr/share/licenses/local-sandbox/THIRD_PARTY_NOTICES.txt' \
       '- Node.js license:          /usr/share/licenses/local-sandbox/nodejs/LICENSE' \
       '' \
       'For official GHCR-published runtime-node24 images, this file is updated during' \
       'the release build with the exact sibling GHCR OCI artifact reference' \
       '(ghcr.io/<owner>/local-sandbox/runtime-node24-source) archiving all matching' \
       "Amazon Linux 2023 SRPMs and the official Node.js v${NODE_VERSION} source tarball." \
       '' \
       'Upstream source locations:' \
       "- Amazon Linux 2023 SRPMs (releasever ${releasever}):" \
       "  https://cdn.amazonlinux.com/al2023/core/mirrors/${releasever}/SRPMS/mirror.list" \
       "- Node.js v${NODE_VERSION} source tarball and checksums:" \
       "  https://nodejs.org/dist/v${NODE_VERSION}/node-v${NODE_VERSION}.tar.xz" \
       "  https://nodejs.org/dist/v${NODE_VERSION}/SHASUMS256.txt" \
       > /usr/share/licenses/local-sandbox/SOURCE.txt \
  && chmod 0644 \
       /usr/share/licenses/local-sandbox/NODEJS_VERSION \
       /usr/share/licenses/local-sandbox/AL2023_RELEASEVER \
       /usr/share/licenses/local-sandbox/PACKAGES.tsv \
       /usr/share/licenses/local-sandbox/THIRD_PARTY_NOTICES.txt \
       /usr/share/licenses/local-sandbox/SOURCE.txt

RUN useradd -m -s /bin/bash vercel-sandbox \
  && mkdir -p /vercel/sandbox /etc/sudoers.d \
  && chown -R vercel-sandbox:vercel-sandbox /vercel/sandbox \
  && printf 'vercel-sandbox ALL=(ALL) NOPASSWD:ALL\n' > /etc/sudoers.d/vercel-sandbox \
  && chmod 0440 /etc/sudoers.d/vercel-sandbox \
  && visudo -cf /etc/sudoers.d/vercel-sandbox

WORKDIR /vercel/sandbox
