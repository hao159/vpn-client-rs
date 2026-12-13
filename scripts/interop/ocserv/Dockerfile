FROM debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0
# Pin both sides of the independent authentication exchange. A package
# transition must fail visibly, never fall back to a different peer.
RUN apt-get update -qq && \
    DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends \
      ocserv=1.3.0-2 openconnect=9.12-3+deb13u2 openssl iproute2 python3 && \
    rm -rf /var/lib/apt/lists/*
COPY lab.py ocserv.conf live_ocserv /fixture/
ENTRYPOINT ["python3", "-I", "-B", "/fixture/lab.py"]
