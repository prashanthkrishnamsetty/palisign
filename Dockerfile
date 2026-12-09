FROM rust:1-slim-bookworm AS build
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY src/ src/
COPY testdata/ testdata/
RUN cargo build --release --locked

FROM debian:bookworm-slim
RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates \
 && rm -rf /var/lib/apt/lists/* \
 && useradd --system --uid 10001 --home-dir /app palisign \
 && mkdir -p /data \
 && chown palisign /data
WORKDIR /app
COPY --from=build /src/target/release/palisign /usr/local/bin/palisign
COPY policies/ policies/
COPY registries/ registries/
# the demo policy trusts this demo Privacy Pass issuer and registry signer;
# replace both for real use
COPY demo/keys/pp-issuer.pub demo/keys/pp-issuer.pub
COPY demo/keys/registry-signer.pub demo/keys/registry-signer.pub

# 0.0.0.0 is the container's own interface. Publish it to loopback only:
#   docker run -p 127.0.0.1:8400:8400 ...
# API keys are required; mount a keys file and set PALISIGN_API_KEYS_FILE.
ENV PALISIGN_BIND=0.0.0.0:8400 \
    PALISIGN_POLICY=/app/policies/default.yaml \
    PALISIGN_REGISTRY_DIR=/app/registries \
    PALISIGN_REGISTRY_STATE=/data/registry-state.json \
    PALISIGN_EVIDENCE_LOG=/data/evidence.log \
    PALISIGN_EVIDENCE_KEY=/data/evidence.key

VOLUME /data
USER palisign
EXPOSE 8400
CMD ["palisign", "serve"]
