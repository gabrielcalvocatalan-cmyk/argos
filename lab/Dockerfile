# Builds Argos, packs a guest root filesystem and boots it with QEMU.
# Nothing is ever loaded into the host kernel.
FROM ubuntu:24.04 AS build
RUN apt-get update && apt-get install -y --no-install-recommends \
      clang llvm make gcc libc6-dev libbpf-dev libelf-dev zlib1g-dev linux-tools-generic
WORKDIR /src
COPY Makefile ./
COPY bpf bpf
COPY src src
COPY lab/attacks/uring_cat.c lab/attacks/
# Type information of the machine that builds; the guest kernel is different.
COPY build/lab/vmlinux.btf /tmp/vmlinux.btf
RUN make BTF=/tmp/vmlinux.btf BPFTOOL="$(ls /usr/lib/linux-tools*/*/bpftool /usr/lib/linux-tools/*/bpftool 2>/dev/null | head -1)" \
 && gcc -O2 -Wall lab/attacks/uring_cat.c -o build/uring_cat

FROM ubuntu:24.04 AS guest
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      python3 python3-yaml iproute2 kmod netcat-openbsd curl openssh-server openssh-client \
      cron git logrotate sudo procps strace linux-modules-extra-6.8.0-31-generic linux-image-6.8.0-31-generic
COPY argos /opt/argos/argos
COPY rules /opt/argos/rules
COPY lab /opt/argos/lab
COPY --from=build /src/build/argosd /src/build/uring_cat /opt/argos/build/

FROM ubuntu:24.04
RUN apt-get update && apt-get install -y --no-install-recommends qemu-system-x86 e2fsprogs
COPY --from=guest / /guest
COPY lab/boot.sh /boot.sh
CMD ["/boot.sh"]
