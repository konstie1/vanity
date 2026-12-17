# Reference software for scripts/accept_export.py (Solana, Tor, Monero), built by the operator.
# Debian's tor and monero packages (signatures checked by apt) and solana-keygen from crates.io
# (checksums checked by cargo, its lock file used). Never part of the application.
ARG RUST_IMAGE=rust:1.100.0-slim-trixie@sha256:24516ae4487ab804e3db145c93f7240e58e225587ab9b7c62ea31a218727bf67

FROM ${RUST_IMAGE} AS keygen
RUN apt-get update && apt-get install -y --no-install-recommends pkg-config libudev-dev \
    && rm -rf /var/lib/apt/lists/*
RUN cargo install --locked --jobs 4 solana-keygen --version 4.0.0 --root /opt/solana

FROM ${RUST_IMAGE}
RUN apt-get update \
    && apt-get install -y --no-install-recommends tor=0.4.9.15-0+deb13u1 \
       monero=0.18.4.0+~0+20200826-1 curl ca-certificates \
    && rm -rf /var/lib/apt/lists/*
COPY --from=keygen /opt/solana/bin/solana-keygen /usr/local/bin/solana-keygen
