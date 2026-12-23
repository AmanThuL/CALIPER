# Build from the repository root:  docker build -f build_tools/Dockerfile -t caliper .
# Gate a checkout:  docker run --rm --user "$(id -u):$(id -g)" -v "$PWD:/repo" caliper gate --base origin/main
# The digest of the multi-platform index. To renew it, take the "Digest" that
# `docker buildx imagetools inspect python:3.12-slim-bookworm` prints.
ARG PYTHON_IMAGE=python:3.12-slim-bookworm@sha256:632b142d1919e68b62ff253ce73cec78dc0ea7ae7809f096f50e36311ac3d0b2

FROM ${PYTHON_IMAGE} AS build
RUN pip install --no-cache-dir uv==0.11.32
WORKDIR /src
COPY . .
RUN uv build --wheel --out-dir /dist \
        --build-constraints build_tools/build-constraints.txt --require-hashes \
    && uv export --frozen --no-dev --no-emit-project --no-hashes -o /dist/constraints.txt

FROM ${PYTHON_IMAGE}
# git reads the analysed repository; the Java runtime is for PMD.
RUN apt-get update \
    && apt-get install -y --no-install-recommends git openjdk-17-jre-headless \
    && rm -rf /var/lib/apt/lists/*
COPY --from=build /dist /tmp/dist
RUN pip install --no-cache-dir -c /tmp/dist/constraints.txt /tmp/dist/*.whl && rm -rf /tmp/dist
ENV CALIPER_ENGINE_DIR=/opt/caliper/engine
RUN install-engines \
    && install -d -m 1777 "$CALIPER_ENGINE_DIR/cache" \
    && git config --system --add safe.directory /repo
USER 65534:65534
ENV HOME=/tmp
WORKDIR /repo
ENTRYPOINT ["caliper"]
