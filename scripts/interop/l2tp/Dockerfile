FROM debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0 AS guest
# Extract (do not install or boot) a distro kernel. Only its own modules are
# used; do not bind-mount the host, KVM, TUN, a socket or any host device.
RUN apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      cpio kmod util-linux busybox iproute2 netbase openssl strongswan-charon strongswan-swanctl \
      libcharon-extra-plugins libcharon-extauth-plugins xl2tpd && \
    cd /tmp && kernel="$(apt-cache depends linux-image-amd64 | awk '/Depends: linux-image-[0-9]/{print $2;exit}')" && \
    test -n "$kernel" && apt-get download "$kernel" && dpkg-deb -x linux-image-*.deb / && \
    depmod -a "${kernel#linux-image-}" && cp /boot/vmlinuz-* /kernel
COPY init client consumer /
COPY strongswan.conf /etc/strongswan.conf
COPY swanctl.conf /etc/swanctl/swanctl.conf
COPY xl2tpd.conf /etc/xl2tpd/xl2tpd.conf
RUN chmod 755 /init /client /consumer && mkdir -p /out && \
    find bin sbin lib lib64 etc usr var -xdev \
        \( -path 'usr/lib/modules/*/kernel/drivers' -o -path 'usr/share/doc' -o -path 'var/lib/apt' \) -prune \
        -o -print0 > /tmp/files && \
    find usr/lib/modules/*/kernel/drivers usr/lib/modules/*/kernel/drivers/net -maxdepth 0 -print0 >> /tmp/files && \
    find usr/lib/modules/*/kernel/drivers/net -name 'veth.ko*' -print0 >> /tmp/files && \
    printf 'dev\0proc\0sys\0tmp\0run\0init\0client\0consumer\0' >> /tmp/files && \
    cpio -o -0 --format=newc < /tmp/files > /out/ramfs && chmod 644 /out/ramfs /kernel
FROM debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0
RUN apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends qemu-system-x86
COPY --from=guest /kernel /out/ramfs /
USER 65534:65534
ENTRYPOINT ["qemu-system-x86_64", "-accel", "tcg", "-cpu", "max", "-m", "1536", "-smp", "2", "-nodefaults", "-nic", "none", "-display", "none", "-monitor", "none", "-serial", "stdio", "-no-reboot", "-kernel", "/kernel", "-initrd", "/ramfs", "-append", "console=ttyS0 panic=1 quiet rdinit=/init vpnrs.lab=l2tp"]
