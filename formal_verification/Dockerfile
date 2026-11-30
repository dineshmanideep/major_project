# ProVerif built from the official INRIA source release.
FROM debian:trixie-slim AS build
RUN apt-get update && apt-get install -y --no-install-recommends ocaml-nox ocaml-findlib gcc libc6-dev make curl ca-certificates
RUN curl -fsSL https://bblanche.gitlabpages.inria.fr/proverif/proverif2.05.tar.gz -o /tmp/pv.tar.gz \
 && mkdir /opt/pv && tar -xzf /tmp/pv.tar.gz -C /opt/pv --strip-components=1 \
 && cd /opt/pv && ./build -nointeract && test -x proverif

FROM debian:trixie-slim
COPY --from=build /opt/pv/proverif /usr/local/bin/proverif
WORKDIR /models
ENTRYPOINT ["proverif"]
