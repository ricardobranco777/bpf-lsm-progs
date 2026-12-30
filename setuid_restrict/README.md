# setuid\_restrict

Prevents processes that do not have `CAP_FSETID` in the initial user
namespace from setting the setuid (`S_ISUID`) or setgid (`S_ISGID`) bit.
This applies to new files and to existing files.

A non-root user can set these bits only on files that the user owns. Thus
this program does not stop setuid-root binaries. It stops a different
attack: a compromised service makes a binary that is setuid to its own UID
or setgid to its own group. Later, the attacker uses this binary to get
the identity of the service again, from a more restricted context. systemd
gives the same reason for
[`RestrictSUIDSGID=`](https://www.freedesktop.org/software/systemd/man/latest/systemd.exec.html#RestrictSUIDSGID=).

Setgid on a directory is allowed. It only causes new entries to get the
group of the directory. Setuid on a directory has no effect on Linux, but
the program denies it.

Note: the `nosuid` mount option prevents the execution of setuid binaries
from a filesystem. It works with or without this program.

### Hooks

| Hook | Covers |
|---|---|
| `lsm/path_chmod` | `chmod(2)`, `fchmod(2)`, `fchmodat(2)`, `fchmodat2(2)` |
| `lsm/inode_create` | `open(2)` and `creat(2)` with `O_CREAT` |
| `lsm/path_mknod` | `mknod(2)` |
| `lsm/file_open` | `open(2)` with `O_TMPFILE`. This path does not call `inode_create`, and `linkat(2)` can give the file a name later. |

### Exemptions

The program checks for `CAP_FSETID` in the effective capability set. The
kernel uses this capability for setuid and setgid handling. The caller must
also be in the initial user namespace. The program does not check the UID.

- Root with the default capabilities is exempt. This includes default
  rootful Docker and Podman containers.
- Root without `CAP_FSETID` is denied. For example, `CapabilityBoundingSet=`
  in systemd or `--cap-drop=FSETID` can remove it.
- File servers that keep real UID 0 when they act for a client user are
  denied. Examples are Samba (`smbd`) and ProFTPD. When the euid or fsuid
  changes from 0 to a different UID, the kernel removes `CAP_FSETID` from
  the effective set.
- Root in a nested user namespace is denied. Examples are rootless Podman
  and Docker with `userns-remap`. Thus, in rootless containers, you cannot
  install packages that contain setuid files, such as `sudo` or `passwd`.

### Limitations

- `mkdir(2)` with the setuid bit is not checked. There is no `path_mkdir`
  hook, and the bit has no effect on directories.
- The kernel NFS server changes modes with `notify_change()`. This function
  does not call `path_chmod`, so the program does not check these changes.

### Alternatives

| Mechanism | Notes |
|---|---|
| [`nosuid` mount option](https://man7.org/linux/man-pages/man8/mount.8.html) | Prevents the execution of setuid binaries from a filesystem. Does not prevent a process from setting the bits. |
| [systemd `RestrictSUIDSGID=`](https://www.freedesktop.org/software/systemd/man/latest/systemd.exec.html#RestrictSUIDSGID=) | Seccomp filter for each service. Applies to root, but only to units that enable it. |
| [SELinux `setattr` permission](https://github.com/SELinuxProject/selinux-notebook/blob/main/src/object_classes_permissions.md) | Can restrict `chmod` for each domain. Requires a policy. |

No upstream sysctl prevents non-root users from setting the setuid bit.
