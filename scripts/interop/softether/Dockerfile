FROM debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0 AS builder
RUN apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends \
    ca-certificates curl xz-utils cmake gcc g++ make pkgconf libncurses-dev libssl-dev libsodium-dev libreadline-dev zlib1g-dev
# The published developer release includes the submodules. Do not patch it.
RUN curl --proto '=https' --proto-redir '=https' -fLsS --retry 2 --max-time 120 -o /release.tar.xz \
    https://github.com/SoftEtherVPN/SoftEtherVPN/releases/download/5.2.5192/SoftEtherVPN-5.2.5192.tar.xz && \
    echo '2f0c529afbc6d2327a5be43d7a0efdbdb913f90c8eaa05d813bec8f0191523a0  /release.tar.xz' | sha256sum -c -
RUN --network=none mkdir /src && tar -xJf /release.tar.xz -C /src && \
    src="$(dirname "$(find /src -maxdepth 2 -name CMakeLists.txt | sort | head -1)")" && \
    cmake -S "$src" -B /build -DCMAKE_BUILD_TYPE=Release -DSE_DBDIR=/tmp -DSE_LOGDIR=/tmp -DSE_PIDDIR=/tmp && \
    cmake --build /build --parallel 3 --target vpnserver vpncmd hamcore-archive-build && \
    mkdir /stock && cp /build/vpncmd /build/vpnserver /build/hamcore.se2 /build/*.so* /stock/
FROM debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0
RUN apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends \
    openssl python3 libreadline8t64 libsodium23 && rm -rf /var/lib/apt/lists/*
COPY --from=builder /stock /stock
COPY fixture.py consumer /fixture/
ENV LD_LIBRARY_PATH=/stock HOME=/tmp
WORKDIR /tmp
USER 65534:65534
ENTRYPOINT ["python3","-I","-B","/fixture/fixture.py"]
