# Root filesystem of the disposable KVM guest that runs curated Atomic Red
# Team atomics (docs/adr/0007-atomic-red-team-scenarios.md).
#
# Docker only BUILDS this filesystem. Nothing here runs as a container
# workload: build-art-rootfs.sh exports it, packs it into an initramfs and
# run-atomics.sh boots it in KVM with the host kernel, systemd as init, no
# network device and no disk.
#
# Debian 13: glibc 2.41 covers the GLIBC_2.39 symbols the host-built atala
# binary needs (build-art-rootfs.sh checks this on every build).
FROM debian:13-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0

# Tools the curated atomics and their prerequisites call (see the
# sensor_sources/expect_* notes in tests/atomic/curated.toml):
#   useradd (passwd, in the base), systemctl (systemd), crontab (cron),
#   sudo, gcc + libc6-dev (T1574.006 prerequisite), curl + python3 (T1105
#   loopback download), gawk (T1059.004 awk), setcap (libcap2-bin),
#   ping (iputils-ping), hostname, setpriv (util-linux, in the base),
#   ip (iproute2: guest-run.sh adds the test address to lo).
# cron and at are installed for the crontab and at commands only;
# cron.service and atd.service are masked below so nothing an atomic
# schedules ever runs.
# libsqlite3-0 is a runtime dependency of the atala binary; cpio is used by
# build-art-rootfs.sh to repack this filesystem. dbus: without a system bus,
# `systemctl` run as the unprivileged user fails and the inventory's
# services source is unavailable.
RUN apt-get update \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      systemd systemd-sysv dbus sudo cron at gcc libc6-dev curl python3 gawk \
      libcap2-bin iputils-ping iproute2 hostname procps libsqlite3-0 cpio \
 && apt-get clean \
 && rm -rf /var/lib/apt/lists/* /usr/share/doc /usr/share/man /usr/share/info \
      /usr/share/locale /var/cache/debconf/*-old

# Unprivileged test user (uid 1000), as in test-sensor-vm.sh e2e mode. The
# files below exist so T1098.004 and T1070.003 have something to act on.
RUN useradd -m -u 1000 -s /bin/bash atala \
 && install -d -m 700 -o atala -g atala /home/atala/.ssh \
 && printf '# atala test placeholder, no key\n' > /home/atala/.ssh/authorized_keys \
 && printf 'ls\n' > /home/atala/.bash_history \
 && chown atala:atala /home/atala/.ssh/authorized_keys /home/atala/.bash_history \
 && chmod 600 /home/atala/.ssh/authorized_keys /home/atala/.bash_history

# Quiet, deterministic boot: a fixed non-identifying machine-id (no
# first-boot prompt), no logins, no timers that would add exec noise.
RUN printf 'a7a1a0000000000000000000000a7a1a\n' > /etc/machine-id \
 && echo atala-art-guest > /etc/hostname \
 && systemctl mask getty.target serial-getty@.service console-getty.service \
      systemd-firstboot.service apt-daily.timer apt-daily-upgrade.timer \
      dpkg-db-backup.timer e2scrub_all.timer fstrim.timer cron.service atd.service \
      systemd-tmpfiles-clean.timer \
 && systemctl set-default multi-user.target

# Marker checked by the guest runner: it refuses to run without it.
RUN printf 'Disposable Atala ART guest. Never copy this filesystem to a real machine.\n' \
      > /etc/atala-art-guest

COPY atala-art.service /etc/systemd/system/atala-art.service
RUN systemctl enable atala-art.service
