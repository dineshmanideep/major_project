# Build context: the repository root.
#   docker build -f c_device/Dockerfile --target device -t mp1-cdevice .
#   docker build -f c_device/Dockerfile --target test   -t mp1-ctest .
FROM debian:trixie-slim AS build
RUN apt-get update && apt-get install -y --no-install-recommends gcc make libc6-dev libmbedtls-dev libmosquitto-dev
WORKDIR /src
COPY c_device /src
RUN make -j"$(nproc)"

# the same code again with memory and undefined-behaviour checking, used by the tests
RUN make -j"$(nproc)" BUILD=build-asan CFLAGS="-O1 -g -std=c11 -D_DEFAULT_SOURCE -fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer" build-asan/mp1-harness

FROM debian:trixie-slim AS device
RUN apt-get update && apt-get install -y --no-install-recommends libmbedtls-dev libmosquitto1 iproute2 && rm -rf /var/lib/apt/lists/*
COPY --from=build /src/build/mp1-device /usr/local/bin/mp1-device
ENTRYPOINT ["mp1-device"]

FROM python:3.12-slim AS test
RUN apt-get update && apt-get install -y --no-install-recommends libmbedtls-dev libasan8 libubsan1 && rm -rf /var/lib/apt/lists/*
COPY docker_simulation/requirements.txt /tmp/requirements.txt
RUN pip install --no-cache-dir -q -r /tmp/requirements.txt
WORKDIR /repo
COPY src src
COPY docker_simulation docker_simulation
COPY c_device/tests c_device/tests
COPY --from=build /src/build/mp1-harness /usr/local/bin/mp1-harness
COPY --from=build /src/build-asan/mp1-harness /usr/local/bin/mp1-harness-asan
CMD ["python", "-m", "unittest", "discover", "-s", "c_device/tests", "-v"]
