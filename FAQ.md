### Why does rootless Podman still work after loading userns_restrict?

Rootless Podman uses `catatonit -P` as a pause process to hold the user
namespace open. If the BPF program is loaded after Podman is already running,
the existing user namespace is unaffected. `userns_create` only fires on
creation, not on existing namespaces.

Killing the catatonit process tears down the user namespace. When Podman tries
to recreate it, `CLONE_NEWUSER` is blocked by the LSM and it gets `EPERM`.

See https://github.com/podman-container-tools/podman/issues/26578#issuecomment-3044062352

---

### Does userns_restrict break browser sandboxing (Firefox, Chromium, Thunderbird)?

Mostly Firefox and maybe Thunderbird.  Both Chrome & Firefox use unprivileged user
namespaces if available, but only Chrome falls back to a setuid-root helper
(`chrome-sandbox`) that creates namespaces on the browser's behalf.  Stock
Chrome & Vivaldi ship it:

```
$ find /opt -name \*sandbox -perm /06000
/opt/google/chrome/chrome-sandbox
/opt/vivaldi/vivaldi-sandbox
```

Thunderbird shares Firefox's Gecko/toolkit sandbox code and has no
equivalent fallback, so it degrades the same way.

Qt WebEngine (Chromium-based, used by Qt apps such as KMail) also use
unprivileged user namespaces first.  It doesn't ship a setuid sandbox,
but you can point it at one from a Chrome or Chromium install with the
`CHROME_DEVEL_SANDBOX` environment variable:

```sh
export CHROME_DEVEL_SANDBOX=/opt/google/chrome/chrome-sandbox
```

See
https://doc-snapshots.qt.io/qtwebengine/qtwebengine-platform-notes.html#sandboxing-support

Check the application's own diagnostics after loading this program rather
than assuming graceful degradation. Firefox's `about:support` and
Thunderbird's *Help → Troubleshooting Information* show the active
sandbox level; Chromium's `chrome://sandbox` shows per-layer sandbox status.

![Firefox about:support showing "User Namespaces: false — This feature is not allowed by your system. This can restrict security features of Firefox."](images/firefox.png)

![Chromium chrome://sandbox showing Layer 1 Sandbox: SUID, reporting "You are adequately sandboxed."](images/chrome.png)

![Thunderbird's Troubleshooting Information Sandbox section showing "User Namespaces for privileged processes: true" but "User Namespaces: false", with Content Process Sandboxing still true.](images/thunderbird.png)

More information in:
- https://wiki.mozilla.org/Security/Sandbox
- https://chromium.googlesource.com/chromium/src.git/+/refs/heads/main/sandbox/linux
- https://gitlab.tails.boum.org/tails/tails/-/issues/21334 (Thunderbird sandbox degraded the same way)

---

### Does userns_restrict break Flatpak apps?

Anything using
[bubblewrap](https://github.com/containers/bubblewrap) may be broken unless installed setuid.

See https://github.com/flatpak/flatpak/wiki/User-namespace-requirements

---

### Does Secure Boot / kernel lockdown prevent loading these programs?

Only if `lockdown=confidentiality` is set.  These programs use
`BPF_CORE_READ()`, which compiles to `bpf_probe_read_kernel()`,
and that helper is gated by `LOCKDOWN_BPF_READ_KERNEL`.

Check which level is active:

```sh
cat /sys/kernel/security/lockdown
```
