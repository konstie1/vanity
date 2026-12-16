# syntax=docker/dockerfile:1
ARG PYTHON_IMAGE=python:3.13.9-slim-trixie@sha256:326df678c20c78d465db501563f3492d17c42a4afe33a1f2bf5406a1d56b0e86
ARG RUST_IMAGE=rust:1.100.0-slim-trixie@sha256:24516ae4487ab804e3db145c93f7240e58e225587ab9b7c62ea31a218727bf67
ARG UV_IMAGE=ghcr.io/astral-sh/uv:0.13.10@sha256:a3ea1357342c1a4bf9a0c53a3deb1b55379aefa037338d8113d5771efa01774f

FROM ${UV_IMAGE} AS uv

# The miner binary only; its tests and cross-check run with scripts/test-miner.sh.
FROM ${RUST_IMAGE} AS miner
WORKDIR /miner
COPY miner/Cargo.toml miner/Cargo.lock ./
COPY miner/src ./src
RUN nice -n 19 cargo build --locked --release --bin vanity-miner -j 4

FROM ${PYTHON_IMAGE} AS build
COPY --from=uv /uv /usr/local/bin/uv
ENV UV_COMPILE_BYTECODE=1 UV_LINK_MODE=copy UV_PYTHON_DOWNLOADS=never UV_PROJECT_ENVIRONMENT=/opt/venv
WORKDIR /src
COPY pyproject.toml uv.lock ./
RUN uv sync --locked --no-dev --no-install-project
COPY src ./src
RUN uv sync --locked --no-dev --no-editable

FROM ${PYTHON_IMAGE} AS base
RUN useradd --system --uid 10001 --no-create-home --shell /usr/sbin/nologin vanity
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1

# Test image: the runtime base plus dev dependencies. Used by scripts/test.sh.
FROM base AS test
COPY --from=uv /uv /usr/local/bin/uv
ENV UV_LINK_MODE=copy UV_PYTHON_DOWNLOADS=never UV_PROJECT_ENVIRONMENT=/opt/venv UV_CACHE_DIR=/tmp/uv
WORKDIR /src
COPY pyproject.toml uv.lock ./
RUN uv sync --locked --no-install-project
COPY src ./src
COPY tests ./tests
RUN uv sync --locked && chown -R 10001:10001 /src
COPY --from=miner /miner/target/release/vanity-miner /usr/local/bin/vanity-miner
ENV PATH=/opt/venv/bin:$PATH HYPOTHESIS_STORAGE_DIRECTORY=/tmp/hypothesis
USER 10001:10001
ENTRYPOINT ["pytest", "-p", "no:cacheprovider"]

FROM base AS runtime
COPY --from=build /opt/venv /opt/venv
COPY --from=miner /miner/target/release/vanity-miner /usr/local/bin/vanity-miner
ENV PATH=/opt/venv/bin:$PATH
USER 10001:10001
EXPOSE 8000
HEALTHCHECK --interval=15s --timeout=3s --start-period=20s --retries=3 \
    CMD ["python", "-I", "-c", "import urllib.request as u; u.urlopen('http://127.0.0.1:8000/health', timeout=2)"]
ENTRYPOINT ["vanity-admin"]
CMD ["serve"]
