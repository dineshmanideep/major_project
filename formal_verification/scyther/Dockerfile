# Scyther built from the official source, pinned to release v1.3.0.
FROM debian:trixie-slim AS build
RUN apt-get update && apt-get install -y --no-install-recommends git ca-certificates gcc g++ libc6-dev make cmake flex bison python3
RUN git clone --quiet --depth 1 --branch v1.3.0 https://github.com/cascremers/scyther.git /opt/scyther \
 && cd /opt/scyther && make && find /opt/scyther -maxdepth 2 -type f -name 'scyther-linux*' -exec cp {} /usr/local/bin/scyther \; \
 && test -x /usr/local/bin/scyther

FROM debian:trixie-slim
COPY --from=build /usr/local/bin/scyther /usr/local/bin/scyther
WORKDIR /models
ENTRYPOINT ["scyther"]
