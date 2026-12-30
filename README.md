# bpf-lsm-progs
[![test](https://github.com/ricardobranco777/bpf-lsm-progs/actions/workflows/test.yml/badge.svg)](https://github.com/ricardobranco777/bpf-lsm-progs/actions/workflows/test.yml)

BPF LSM programs for Linux security policy enforcement

Complement with other hardening options here:
https://github.com/ricardobranco777/ansible-linux

### Programs

| Program | LSM hooks | Description |
|---------|---------|-----------------|
| `userns_restrict` | `userns_create` | Blocks unprivileged user namespace creation. Processes without `CAP_SYS_ADMIN` (or already inside a nested namespace) cannot call `unshare(CLONE_NEWUSER)` or `clone(CLONE_NEWUSER)`. |
| `setuid_restrict` | `path_chmod`, `inode_create`, `path_mknod`, `file_open` | Prevents processes without `CAP_FSETID` in the initial user namespace from creating or setting the setuid bit, or the setgid bit on non-directories, via `chmod(2)`, `open(2)` (including `O_TMPFILE`), or `mknod(2)`. Setgid on a directory (group-inherit for new entries) is exempt. |
| `socket_create_restrict` | `socket_create` | Denies `socket(2)` for legacy/niche address families (`AF_CAN`, `AF_TIPC`, `AF_ROSE`, etc.) with a history of local memory-safety CVEs and no legitimate use on general-purpose systems. Applies to root too. |
| `ip_options_restrict` | `inet_conn_request` | Drops incoming IPv4 TCP SYNs that carry IP options (LSRR, SSRR, RR, TS), like FreeBSD's `net.inet.ip.process_options=2`. Blocks the trigger for CVE-2026-98432. |
| `fs_mount_restrict` | `sb_mount` | Denies `mount(2)` for legacy/niche filesystem types (`cramfs`, `hfs`, `jffs2`, `reiserfs`, etc.) with a history of local memory-safety bugs, mirroring the modprobe blacklist major distros ship but enforced even for built-in drivers or explicit `modprobe`. |

### Requirements

- Linux kernel with `CONFIG_BPF_LSM=y` & `CONFIG_DEBUG_INFO_BTF=y` enabled.
- `bpf` in `lsm` parameter in kernel cmdline.

### Build requirements

- bpftool
- clang
- libbpf-devel (libbpf-dev on Alpine & Debian based systems, bpf in Arch)
- llvm
- make

### Test requirements

- bats
- busybox
- python3
- util-linux

### Build

```sh
make
```

### Cross-compiling

```sh
make BPFTARGET=bpfeb
```

`make` detects the build host's byte order and uses that by default, so
this is only needed to build for a big-endian target (s390x) from a
little-endian machine, or vice versa.

Tested on SLES 16.0 (s390x).

### Load

```sh
make load
```

The restriction persists until unloaded or the system reboots.

### Unload

```sh
make unload
```

### Boot-time loading

```sh
make install
```

Builds the programs, installs them under `/opt/bpf-lsm-progs` (override
with `TARGET=`), detects your initramfs generator (dracut, mkinitcpio, or
initramfs-tools), installs the matching hook, and regenerates the
initramfs so the programs load automatically on every boot, before the
real init system starts.

Runs the privileged steps through `sudo` by default; if you use `doas`
instead, pass `SUDO=doas`. Don't run `make` itself under `sudo`/`doas` --
that elevates the whole process and the privileged steps inside would try
to elevate a second time, which `doas` rejects by default.

Tested on CachyOS (Arch, mkinitcpio), Debian 13 (initramfs-tools), and
Fedora (dracut). Alpine's `mkinitfs` has no hook mechanism for this
([mkinitfs#18](https://gitlab.alpinelinux.org/alpine/mkinitfs/-/issues/18)
is still open), so it isn't supported.

Undo with:

```sh
make uninstall
```

Removes the deployed objects and the installed hook, then regenerates
the initramfs.

### Logging

Every denied attempt is logged via `bpf_printk` with the process's pid
and command name (plus context specific to the program, e.g. the uid).
This goes to the kernel's trace pipe, which nothing reads by default —
install the `bpf-tracepipe` service to forward it to your log. It's a
general-purpose forwarder, not specific to these programs, so it'll
also carry `bpf_printk` output from anything else on the system using
the trace pipe. To disable the logging entirely instead, build with
`make LOGGING=0`.

`userns=` is the inode number of the user namespace of the process, as in
`/proc/PID/ns/user` and `lsns -t user`. The initial user namespace is
always `4026531837`.

```sh
make -C init install
```

Detects your init system ([Dinit](https://github.com/davmac314/dinit),
[OpenRC](https://wiki.gentoo.org/wiki/OpenRC),
[Runit](https://smarden.org/runit/),
[Systemd](https://systemd.io),
[SysVinit](https://wiki.gentoo.org/wiki/Sysvinit))
and installs the matching service. On systemd, view logs with
`journalctl -t bpf -f`; the rest go to syslog via `logger -t bpf`.
Undo with `make -C init uninstall` (add `SUDO=doas` if that's what you use).

Alternative init systems tested on Artix Linux (Arch, btw).
[S6](https://skarnet.org/software/s6-linux-init/)
was excluded due to its complexity.

### Test

```sh
make test
```

Runs the test suite for the current program, checking both its loaded
and unloaded behavior.
