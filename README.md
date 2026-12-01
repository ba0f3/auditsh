# auditsh

sshd `ForceCommand` that lets AI agents audit a Linux server over SSH **read-only**.
The `botaudit` account can run only the exact argv forms in `/etc/auditsh/allowlist.yaml`.

## How it works
1. auditsh is the login shell of `botaudit` as well as the ForceCommand, so sshd always runs
   `auditsh -c <string>`. The invocation is resolved as follows:
   - `-c /usr/local/sbin/auditsh` (the ForceCommand or `command=` path): the client command is `SSH_ORIGINAL_COMMAND`.
   - `-c X` with any other X (no ForceCommand applied, e.g. the Match block was lost): X is the client command.
     If `SSH_ORIGINAL_COMMAND` is also set, it has to equal X, otherwise the call is denied.
   - Any other argv (no args, meaning an interactive login; extra args; other flags) is denied and logged.
   An empty command prints the allowed forms and exits 126. There is never a shell.
2. Rejects anything over 1024 bytes, more than 16 args, any byte outside printable ASCII
   (NUL, newline, tabs, controls, all unicode), and any of ``;&|`$<>(){}*?[]!~\#``. Then splits with
   `google/shlex` (quotes only, no expansion). Rejects empty args and `--`.
3. Matches against rules: same name, same arity, each arg matched against `^(?:pattern)$`.
   Args that start with `-` only match a pattern that is a plain literal equal to the arg.
   Optional args are written as extra rules with the same name.
4. Runs the absolute binary with `exec.Command` (no PATH lookup, no `sh -c`), a clean env
   (`PATH=/usr/bin:/bin LANG=C LC_ALL=C PAGER=cat SYSTEMD_PAGER= SYSTEMD_LESS= LESSSECURE=1 SYSTEMD_COLORS=0`, no TERM),
   stdin `/dev/null`, its own process group, a 15 s timeout (SIGKILL to the group), and a 1 MiB
   cap on stdout+stderr combined. When the cap is hit the output is truncated, a note goes to stderr, and the command is killed.
   Before exec, the binary (and `/usr/bin/sudo` for sudo rules) and every parent directory have to be
   root-owned, not symlinks, and not group- or world-writable.
   `sudo: true` rules run `/usr/bin/sudo -n -- <abs path> <args>`.
5. `cat` is not executed. auditsh reads `/proc/meminfo`, `/proc/<pid>/status`, `/proc/<pid>/smaps_rollup`
   and `/proc/fs/nfsd/versions` itself, along with the fixed files listed below.
   The pid must be numeric, so `self` and `..` are rejected. The realpath has to equal the requested path,
   the file is opened with `O_NOFOLLOW`, and there is a hard denylist (shadow, gshadow, `*.key`, `.env`, `/root`, `/etc/ssh/*key*`).
6. A denial writes one `phase:"deny"` record. An allowed command writes a `phase:"start"` record
   **before** exec. If syslog rejects it, nothing runs (exit 125). After the command finishes, is
   killed, or times out, a `phase:"end"` record follows. SIGHUP/SIGPIPE are handled, not ignored,
   so a client disconnect doesn't kill auditsh before the end record. Each record is a JSON line to syslog (facility `local7`, tag `auditsh`). Fields: `ts, user, client_ip, ssh_conn, key_fp,
   raw` (Go-quoted, capped at 512 bytes), `argv, decision, rule|reason, exit, duration_ms, bytes, truncated, timed_out`.
   `key_fp` comes from sshd `ExposeAuthInfo`.
7. The config path is compiled in (`/etc/auditsh/allowlist.yaml`). The file and every parent directory have to be root-owned,
   not symlinks, and not group- or world-writable. If any of that fails, every command is denied.

## Default commands
`ps aux | ps -eo <fmt> [--sort=-rss|--sort=-%mem]` (fmt from pid,ppid,user,rss,vsz,%mem,%cpu,comm,etime,stat,nlwp),
`top -b -n1`, `free [-m|-h]`, `df [-h]`, `uptime`, `cat /proc/meminfo|/proc/<pid>/status|/proc/<pid>/smaps_rollup`,
`systemctl status <unit> [--no-pager]` (the `.service` suffix may be omitted; paging stays disabled),
`journalctl -u <unit> --since <today|yesterday|N h ago|YYYY-MM-DD[ HH:MM[:SS]]> --no-pager [-n N]`,
sudo: `ss -tlnp`, `ss -ulnp`, `dmesg -T [--level=err|err,warn|emerg,alert,crit,err,warn]`.
Network diagnostics include `ip [-s [-s]] link show [dev IFACE]`, `ip addr|address show [dev IFACE]`,
`ip [-4|-6] route show`, `ip neigh show`, and `ip rule show`.
Use `ethtool -S IFACE` for driver statistics.
Only `ethtool (-i|-g|-l|-c|-k|-S) IFACE` is allowed. These forms run as `botaudit`.
`ip -s -s link show IFACE` also works without `dev`; NIC names may contain up to 15 ASCII letters,
digits, underscores, dots or hyphens and must start with a letter, digit or underscore.
`cat /proc/net/softnet_stat` uses the internal proc reader. `nstat -az` reads absolute counters.
The fixed sudo forms `conntrack -S`, `conntrack -C` and `conntrack -L -o extended` expose
connection statistics and flow tuples. Mutation, event streaming and counter reset flags are denied.

`timeout 60 tcpdump -p -i IFACE -nn -c 5000` runs the root-owned `auditsh-tcpdump` helper.
The helper checks every argument again, rejects the pseudo-interface `any`, validates root-owned
binary paths, and runs tcpdump without a shell, promiscuous mode, output files or hooks.
The capture ends at 5,000 packets or 60 seconds, with a 2-second kill grace. auditsh and sudo give
only this helper 65 seconds, keeping the ordinary 15-second limit for every other command.
The shared 1 MiB output cap can end a capture before 5,000 packets. Capture output may expose
traffic metadata or decoded application data; it is returned to the client and is not written to a pcap.

`systemctl list-timers --all` also works without a pager flag. The shorthand log forms are
`journalctl -u cron --since TIME` and `journalctl -u haproxy --since TIME --until TIME`.
Use `today`, `yesterday`, `N hours ago`, or a quoted `YYYY-MM-DD HH:MM:SS` for `TIME`.
Paging stays disabled. Journal access remains limited to the `botaudit` user's permissions.
JVM (as the JVM's user, needs `--java-user`): `jcmd`/`jstat` forms, see [Java/JVM diagnostics](#javajvm-diagnostics-opt-in-per-java-user).
System audit: `who`, `last -n N` (N 1-9999), `wtmpdb last -n N` (deb; Debian 13+ replaced util-linux `last`), `uname -a`, `uname -r`, `dpkg-query -l` (deb) / `rpm -qa` (rpm),
`systemctl list-units --failed --no-pager`, `systemctl list-timers --no-pager`, `getent passwd|group`,
sudo: `sshd -T`, `crontab -l -u root`, `nft list ruleset`, `auditctl -l`, `iptables -S`, `iptables -L -n -v`, `iptables-save`,
`ip6tables -S`, `ip6tables -L -n -v`, `ip6tables-save` (exact argv; see [Symlinked binaries](#symlinked-binaries-iptables)).
OS identification (auditsh's own reader, no `cat` binary): `cat /etc/os-release|/etc/redhat-release|/etc/debian_version|/etc/lsb-release`,
and `lsb_release -a` (deb, if installed).
NFS: `cat /proc/fs/nfsd/versions`, `cat /etc/exports`, `systemctl status nfs-server`.
UFW, if installed: `ufw status`, `ufw status verbose`, `ufw status numbered` via sudo.
Only status queries are allowed. These exact sudoers grants use `EXEC` because UFW runs iptables children.

Additional host checks run as `botaudit` on Ubuntu and CentOS.

| Area | Commands |
| --- | --- |
| CPU, memory, I/O | `lscpu`, `vmstat 1 5`, `iostat -dx 1 3` (requires `sysstat`) |
| Inodes, block devices, mounts | `df -i`, `lsblk -o NAME,TYPE,SIZE,FSTYPE,RO,ROTA`, `findmnt --kernel -o TARGET,SOURCE,FSTYPE` |
| Running services and startup state | `systemctl list-units --type=service --state=running --no-pager`, `systemctl list-unit-files --type=service --no-pager` |
| Clock sync and socket summary | `timedatectl status --no-pager`, `ss -s` |
| AppArmor and SELinux | `aa-enabled` (Ubuntu/Debian, `apparmor`), `getenforce` (CentOS/RHEL, `libselinux-utils`) |
| Kernel hardening and IP forwarding | `sysctl KEY`, where `KEY` is one of `kernel.randomize_va_space`, `kernel.kptr_restrict`, `kernel.dmesg_restrict`, `net.ipv4.ip_forward`, `net.ipv6.conf.all.forwarding` |

Not available: less, more, vi, find, tar, awk, sed, sh, bash, env, xargs, tee, python, git, or anything else on GTFOBins.
**pmap was dropped.** It needs a PID under sudo, and fixed-argv sudoers can't express that (see design.md §4).
Use `cat /proc/<pid>/smaps_rollup` instead.
`crontab -l -u root` returns root's crontab verbatim: never put passwords or tokens in cron lines (use a root-only
file or credential store the job reads).

### Symlinked binaries (iptables)

auditsh normally refuses any binary path containing a symlink. `/usr/sbin/iptables` is always one
(`-> /etc/alternatives/iptables -> xtables-nft-multi` or `xtables-legacy-multi`, Debian and RHEL alike), so
those rules carry `resolve: true`. Before every run auditsh walks the chain (at most 8 links): every link
must be root-owned, every directory holding a link or the target (up to `/`) must be root-owned, not a
symlink and not group/other-writable, and the final file must be a root-owned, not group/other-writable
regular file, and it must be one of the fixed xtables binaries (`/usr/sbin/xtables-nft-multi`,
`/usr/sbin/xtables-legacy-multi`, `/usr/sbin/xtables-multi`, `/sbin/xtables-multi`; `resolveTargets` in resolve.go).
`resolve: true` is accepted only for `/usr/sbin/{iptables,ip6tables}[-save]`. No `-t TABLE` form: `iptables-save`
already prints every table. A dangling link, a loop or a missing iptables fails cleanly (exit 126). It then runs
`sudo -n -- /usr/sbin/iptables -S`, the original path: sudo matches the sudoers entry (it compares the
resolved file) and the multi-call binary dispatches on argv[0] = `iptables`. sudoers uses `""` for
`iptables-save`/`ip6tables-save` so no argument (e.g. `-f FILE`) is accepted. Only root can change the
chain, so re-resolution by sudo/exec after the check is not an escalation path. Legacy iptables may try to
`modprobe` table modules; NOEXEC blocks that, so on a host without the modules loaded the command fails
rather than loading them.

For OS identification, `internal:fileread` serves `/etc/os-release`, `/etc/redhat-release`, `/etc/debian_version` and
`/etc/lsb-release` (fixed list in the binary; config can only name those). The same root-owned chain rule
applies (`/etc/os-release -> ../usr/lib/os-release`, `/etc/redhat-release -> rocky-release`), the target must
be `/etc/*-release|version` or `/usr/lib/*-release`, a world-readable root-owned regular file, and at most
64 KiB is returned.
The same reader also serves `/etc/exports`, with the same ownership, permission and size checks,
and requires its resolved path to remain `/etc/exports`. A non-world-readable exports file is refused.
`/proc/fs/nfsd/versions` uses the proc reader and may be absent when the NFS server is not loaded.

## Java/JVM diagnostics (opt-in per Java user)
Forms (block `BEGIN Java/JVM diagnostics` in allowlist.yaml): `jcmd <pid> GC.heap_info|Thread.print|VM.flags|VM.uptime|VM.version`,
`jcmd <pid> VM.native_memory summary` (needs `-XX:NativeMemoryTracking=summary` on the JVM), `jstat -gcutil <pid> [<100..1000 ms> <1..10>]`.
Commands that force a full, stop-the-world GC (heap histograms, heap dumps) are not offered, and the helper refuses them even if added to the allowlist.
`Thread.print` output includes thread names and frames, which can carry user/tenant/job names; treat it as sensitive.
Never allowed, in the allowlist **and** in the helper's own table: `GC.heap_dump`, `JFR.*`, `VM.command_line` and
`VM.system_properties` (often contain secrets), `VM.set_flag`, `ManagementAgent.*`, `Compiler.*`, `JVMTI.agent_load`, `System.*`, `help`, `-J...`.

Enable: `auditsh-setup --local --java-user app [--java-user app2]` (or `install.sh ... --java-user app`). Each name must match
`^[a-z_][a-z0-9_-]{0,31}$`, exist, and not be root/uid 0/botaudit. This writes `/etc/sudoers.d/botaudit-jvm` (0440) and `/etc/auditsh/java-users`
(root 0644, one name per line), both generated, not package-owned, removed on uninstall/package removal:
```
botaudit ALL=(app,app2) NOPASSWD: /usr/local/sbin/auditsh-jvm
```
Both files are regenerated from the flags on **every** install / `--local` run: the list is exactly the `--java-user` flags of the
last run, and a run without `--java-user` removes both (revokes JVM access). `--account-only` (package postinst) leaves them alone.

**Privilege design.** HotSpot attach (jcmd) and hsperfdata (jstat) work only as the JVM's own uid, and the pid is a variable.
Rejected options:
- `jcmd [0-9]* GC.heap_info` in sudoers: sudoers `*` matches spaces, so `jcmd 1 GC.heap_dump /x GC.heap_info` passes.
- A root helper (`ALL=(root) auditsh-jvm *`): any helper bug becomes root.
- Granting jcmd itself as the Java user: jcmd takes any diagnostic command.

Chosen: sudo may only run one fixed program, `/usr/local/sbin/auditsh-jvm` (root:root 0755, ~60 lines of POSIX sh), and only **as a
configured, non-root Java user**, never as root. Sudoers cannot constrain its args without a wildcard, so the helper is the argv gate:
1. auditsh: the client argv matches a `jvm: true` rule (exactly one pid arg `[1-9][0-9]{0,9}`), then auditsh reads
   `/proc/<pid>/status`, requires `Name: java` and one non-root uid (real=effective=saved=fs), maps it to a user name, requires that name in
   `/etc/auditsh/java-users` (root-owned, checked like the config; otherwise `auditsh: denied: ...`, exit 126, sudo never runs) and
   runs `/usr/bin/sudo -n -u <user> -- /usr/local/sbin/auditsh-jvm <jcmd|jstat> <args>` (same timeout, 1 MiB cap, clean env, audit log).
2. sudo refuses users not listed by `--java-user`.
3. The helper, as that user: refuses root; fixed table of forms (anything else exits 126); pid digits only; `/proc/<pid>/status`
   uids all equal its own uid; `/proc/<pid>/exe` is `/…/bin/java` (a deleted/replaced binary is refused); that `java` and the
   sibling `jcmd`/`jstat`, plus every parent dir, are root-owned, not symlinks, not group/world-writable; then
   `exec env -i PATH=/usr/bin:/bin LC_ALL=C <jdk>/bin/<tool> <validated args>`. The tool comes from the target JVM's own JDK
   (version-matched, never from PATH or the caller). A JRE without `jcmd`/`jstat`, or a JDK owned by the app user, is refused.
   The helper reads the pid's starttime (`/proc/<pid>/stat` field 22) first and again just before exec and refuses if it changed.
   Residual race: the pid can still be recycled between that last read and the tool's attach; the new process would have to run as
   the same Java user to be attachable, so the worst case is a read-only diagnostic of another JVM of that same user.

Not `NOEXEC`: the helper has to exec jcmd. Worst case for a helper bug is code running as the Java user, not root.

Caveats: jcmd's attach creates `.attach_pid<pid>` in the JVM's cwd or /tmp and sends SIGQUIT (that's why the exe must be java;
a JVM started with `-XX:+DisableAttachMechanism` or `-Xrs` will not answer). jcmd/jstat also write their own
`/tmp/hsperfdata_<user>/<pid>` while running. Thread dumps may show stack frames with app data in thread names. Pid reuse
between the check and the attach is possible but the new process must also be a java process of the same user. With
`hidepid=2`, botaudit cannot read other users' `/proc/<pid>/status`, so JVM rules are denied ("pid not visible") unless botaudit is in
the hidepid `gid=` group. User lookup is `/etc/passwd` only (static binary), so LDAP/SSSD-only Java users are not supported. JVMs in
containers (other pid/mount namespace) are out of scope.

## Docker diagnostics (opt-in, manual)

`docker ps [-a]`, `images`, `info`, `version`, `stats --no-stream`, `network ls|inspect NAME`, `volume ls`,
`inspect NAME`, `logs --tail N [--since T] NAME` (N <= 1000, T within 7d), and
`events --since T1 --until T2` (window <= 24h, until <= now, since within the last 7 days).

These run through a root-owned helper, `/usr/local/sbin/auditsh-docker`, which re-validates argv,
pins `DOCKER_HOST` and redacts inspect output (Env/Cmd/Args and similar fields never appear).
botaudit is **not** put in group docker. A separate sudoers drop-in enables the helper. It is not
installed by the packages. See [deploy/docker/README.md](deploy/docker/README.md), which also covers
the socket-proxy alternative.

## Reproducible build
The toolchain is pinned to go1.27.3 (the `toolchain` line in go.mod). Run `make build` (`./build.sh [rev]`):
it clones the repo into a temp dir, checks out the commit, and builds with
`GOTOOLCHAIN=local CGO_ENABLED=0 go build -trimpath` (no `-s -w`, no strip) into `dist/auditsh`.
It then prints the `vcs.revision`/`vcs.modified` values from `go version -m` and the sha256.
Two builds of the same commit give identical hashes.

## Quick install (release binary, as root)
Releases are built by GoReleaser from `.goreleaser.yaml`, the single build and packaging definition
(linux/amd64 + linux/arm64; go1.27.3, `CGO_ENABLED=0 -trimpath -buildvcs=true`, no ldflags, timestamps = commit time). The binaries are
byte-identical to `build.sh` output for the same commit, and a rebuild of a tag reproduces its `SHA256SUMS` exactly. Each release has
`auditsh-linux-<arch>`, the deb/rpm packages, `auditsh-jvm`, `allowlist.yaml`, `50-botaudit.conf`, `sudoers.botaudit`, `install.sh` and `SHA256SUMS`.
On a `v*` tag push, `.github/workflows/release.yml` runs GoReleaser twice in a read-only `build` job (no publish) and compares the results
and the binaries with `build.sh`. A separate `attest` job adds GitHub build provenance, and a `publish` job (the only one with
`contents: write`) creates the release. See [Releasing](#releasing) for the local flow.
**Maintainers:** protect tags with a repository ruleset on `refs/tags/v*` (restrict creation to maintainers, block update and deletion).

`install.sh` never installs "latest". It requires `--version` plus at least one trust anchor that does not come from the release itself:
- `--sha256 <sha256 of SHA256SUMS>`, published out of band (for example a signed announcement, or your own reproducible `build.sh` run), and/or
- `--require-attestation`: an authenticated `gh` must verify the provenance. If gh is missing, the install fails.

Every asset is then checked against SHA256SUMS. Key lines are checked with `ssh-keygen -lf` and get
`restrict,command="/usr/local/sbin/auditsh"` (plus `,from=` with `--from`). Before writing anything it validates sudoers (`visudo -cf`) and the existing sshd
config (`sshd -t`). After writing it checks `sshd -t`/`sshd -T`. On any failure it rolls back every file it touched and removes a user it created.
botaudit gets a system uid/gid picked by `useradd --system` (`--uid N` pins one; it must be free). An existing botaudit keeps its ids. The installer is idempotent and supports `--dry-run`/`--uninstall`. Uninstall also
restores the `AcceptEnv` lines the installer commented out (marked `# auditsh-disabled:`).

Recommended (download, verify, read, then run):
```sh
V=vX.Y.Z; SUMS_SHA=<sha256 of SHA256SUMS, from a trusted channel>
curl --proto '=https' --tlsv1.2 -fsSLO https://github.com/ba0f3/auditsh/releases/download/$V/install.sh
curl --proto '=https' --tlsv1.2 -fsSLO https://github.com/ba0f3/auditsh/releases/download/$V/SHA256SUMS
echo "$SUMS_SHA  SHA256SUMS" | sha256sum -c - && sha256sum -c --ignore-missing SHA256SUMS
less install.sh
sudo sh install.sh --version "$V" --sha256 "$SUMS_SHA" --key 'ssh-ed25519 AAAA... agent@example' --from 192.0.2.10
```
One line (the script body is wrapped in `main`, so a truncated download runs nothing; still pin both values):
```sh
curl --proto '=https' --tlsv1.2 -fsSL https://github.com/ba0f3/auditsh/releases/download/vX.Y.Z/install.sh | sudo sh -s -- --version vX.Y.Z --sha256 <sha256 of SHA256SUMS> --key 'ssh-ed25519 AAAA... agent@example'
```
`tests/chroot-test.sh` exercises the installer in a throwaway Debian chroot against a fake local release (it replaces curl there). Never run it on a real host.

## Packages (deb/rpm, as root)

Releases also carry `auditsh_<ver>-1_{amd64,arm64}.deb` and `auditsh-<ver>-1.{x86_64,aarch64}.rpm`, listed in
`SHA256SUMS` and covered by the build attestation. Verify them the same way as the binary
(`sha256sum -c --ignore-missing SHA256SUMS` after checking the SHA256SUMS hash, or `gh attestation verify`).
Build them locally with `make snapshot` (see [Releasing](#releasing)). Packaging is defined in the `nfpms` section of
`.goreleaser.yaml`. `packaging/stage.sh` (a GoReleaser before-hook) writes the deb/rpm variants of the allowlist and the rpm sudoers to
`stage/` and checks them with `visudo -cf`. Every timestamp is the commit time, so a rebuild is byte-identical.

Installing the package does **not** open SSH access. It installs:

| path | notes |
|---|---|
| `/usr/local/sbin/auditsh` | 0755 root (same path as ForceCommand, login shell, key `command=`) |
| `/etc/auditsh/allowlist.yaml` | config, noreplace (local edits kept on upgrade) |
| `/etc/sudoers.d/botaudit` | 0440, package-owned (replaced on upgrade, removed on remove) |
| `/usr/share/auditsh/50-botaudit.conf` | sshd drop-in, shipped **disabled** |
| `/usr/sbin/auditsh-setup` | this repo's `install.sh` |
| `/usr/local/sbin/auditsh-jvm` | 0755 root, JVM helper (unused until `--java-user`) |

The postinst runs `auditsh-setup --account-only`: user/group `botaudit` (system-assigned uid/gid if new; an existing account keeps its ids), shell auditsh (added to
`/etc/shells`), locked password, root-owned home, cron/at deny. Then `visudo -c`; if that fails, the sudoers
file is removed and the postinst fails. This is fail-closed by design, on upgrades too: a failed
upgrade postinst also removes `/etc/sudoers.d/botaudit` (and `botaudit-jvm`), so audits stop until the
cause is fixed and `auditsh-setup --account-only` is rerun. It never deletes an account it did not create. To enable access:

```sh
apt install ./auditsh_X.Y.Z-1_amd64.deb        # or: dnf install ./auditsh-X.Y.Z-1.x86_64.rpm
auditsh-setup --local --key 'ssh-ed25519 AAAA... agent@x' [--from 192.0.2.10] [--dry-run]
```

`--local` uses the packaged files (no download). It installs the key and the drop-in, comments out
AcceptEnv, runs the `sshd -t`/`sshd -T` checks and reloads sshd. On any failure it rolls back.
`apt remove` / `dpkg -r` / `rpm -e` (not upgrade) runs `auditsh-setup --uninstall --package` first. That
removes the drop-in, the keys and the user, restores AcceptEnv and cleans `/etc/shells` and cron/at deny.
`dpkg --purge` also drops the allowlist. The package refuses to install (preinst/%pre, before
any file is placed) if an existing `botaudit` looks wrong: uid or gid 0, uid outside `SYS_UID_MIN..SYS_UID_MAX` from `/etc/login.defs` (fallback 100..999), primary group not `botaudit`, gid outside `SYS_GID_MIN..SYS_GID_MAX` (fallback 100..999), uid or gid shared with another account/group, or any supplementary group. `--uid N` must match an existing botaudit. After an upgrade, if you had
edited `/etc/auditsh/allowlist.yaml`, your copy is kept and the new default is written beside it as
`allowlist.yaml.dpkg-dist` (deb) or `allowlist.yaml.rpmnew` (rpm): diff and merge it by hand, then
delete it. Sudoers is always replaced by the packaged rules. On RHEL-family systems `ss` is `/usr/sbin/ss`, so the rpm ships
sudoers and allowlist with `/usr/sbin/ss`; the deb keeps Debian's `/usr/bin/ss`. Tested in chroots
(Debian 13, Rocky 9.8) with `tests/pkg-test.sh`.

## Install (manual, as root)
```sh
make build
install -o root -g root -m 0755 dist/auditsh /usr/local/sbin/auditsh
grep -qx /usr/local/sbin/auditsh /etc/shells || echo /usr/local/sbin/auditsh >> /etc/shells
install -d -o root -g root -m 0755 /etc/auditsh
install -o root -g root -m 0644 allowlist.yaml /etc/auditsh/allowlist.yaml
useradd --system --create-home --home-dir /home/botaudit --shell /usr/local/sbin/auditsh botaudit
usermod -L botaudit                      # = passwd -l: shadow "!" (locked), see "Account lock" below
chown root:root /home/botaudit && chmod 0755 /home/botaudit
install -d -o root -g root -m 0755 /etc/ssh/authorized_keys
install -o root -g root -m 0644 deploy/authorized_keys/botaudit /etc/ssh/authorized_keys/botaudit   # put the real key in
install -o root -g root -m 0440 deploy/sudoers.botaudit /etc/sudoers.d/botaudit && visudo -cf /etc/sudoers.d/botaudit
echo botaudit >> /etc/cron.deny; echo botaudit >> /etc/at.deny
sed -i 's/^\s*AcceptEnv/# &/' /etc/ssh/sshd_config /etc/ssh/sshd_config.d/*.conf   # no AcceptEnv at all
install -o root -g root -m 0644 deploy/sshd_config.d/50-botaudit.conf /etc/ssh/sshd_config.d/50-botaudit.conf
sshd -t && sshd -T -C user=botaudit,host=x,addr=192.0.2.10 | grep -i forcecommand && systemctl reload ssh
mount -o remount,hidepid=2 /proc   # recommended, see below; persist in /etc/fstab
# optional: route local7 to a root-only file, e.g. rsyslog: local7.* /var/log/auditsh.log
```
If `PermitUserEnvironment` is set to anything other than `no`, set it back to `no` globally.
## Key lines
Every line in `/etc/ssh/authorized_keys/botaudit` **must** start with
`restrict,command="/usr/local/sbin/auditsh"` (optionally `,from="..."`). Without `command=`, losing the
Match block would let `Subsystem sftp internal-sftp` bypass auditsh. Alert on any key line that lacks it:
`grep -v '^#' /etc/ssh/authorized_keys/botaudit | grep -v '^restrict,command="/usr/local/sbin/auditsh"'` must print nothing.

## Account lock (verify on staging)
Tested target config: `UsePAM yes` (Debian default) with the account locked by `usermod -L` / `passwd -l`
(shadow `!`). Under `UsePAM yes`, sshd still allows publickey for a `!` account. With `UsePAM no`,
sshd treats `!` as locked and also refuses publickey. In that case, use `usermod -p '*' botaudit`
(`*` = no valid password, but not "locked"). Check: `ssh -i key botaudit@host uptime` works and password login fails.

## Uninstall
```sh
rm /etc/ssh/sshd_config.d/50-botaudit.conf /etc/ssh/authorized_keys/botaudit && sshd -t && systemctl reload ssh
pkill -u botaudit; userdel -r botaudit
rm /etc/sudoers.d/botaudit /usr/local/sbin/auditsh; rm -r /etc/auditsh
sed -i '\#^/usr/local/sbin/auditsh$#d' /etc/shells; sed -i '/^botaudit$/d' /etc/cron.deny /etc/at.deny
```

## Fuzzing

`fuzz_test.go` has five Go native fuzz targets; CI runs each for 30s, and the committed seed
corpus lives in `testdata/fuzz/<Target>/`.

| Target | Property |
|---|---|
| `FuzzParseCommand` | `SSH_ORIGINAL_COMMAND` split never panics; accepted input is <=1024 bytes of printable ASCII with no shell metacharacters and 1-17 args |
| `FuzzAllowlistExec` | every accepted command is re-checked against an independent parse of `allowlist.yaml`; exec argv is exactly `[path args...]` or `[sudo -n -- path args...]`, args never empty, `--`, control or metachars. Internal `cat /proc/...` rules are served in-process and never exec'd |
| `FuzzEnvSanitize` | with arbitrary caller env, a real child (`/usr/bin/env`) sees exactly the fixed clean env |
| `FuzzLogEncoder` | the audit record is one line of valid JSON with no C0/DEL/C1 controls or U+2028/2029, and round-trips |
| `FuzzProcRead` | non-allowlisted paths are never opened; output <= cap with exact byte count and truncated flag |

```sh
go test -run '^$' -fuzz '^FuzzLogEncoder$' -fuzztime 30m -timeout 0 .
```

On a paused VM the fuzzer may report "fuzzing process hung"; replay the reported input with
`go test -run 'FuzzX/<id>'` before treating it as a bug.

## Threat model
- Attacker: whoever holds the agent key, or a prompt-injected agent. The goal is that they can't write, exec arbitrary code, pivot, or keep access.
- Login shell = auditsh, listed in /etc/shells. sshd runs every command as `$SHELL -c ...`, so even
  with the Match block or `command=` lost, the user only ever reaches auditsh and never a real shell
  (`nologin` would break ForceCommand). `PermitUserRC no` and keys in root-owned `/etc/ssh/authorized_keys/`
  block `~/.ssh/rc`, `environment`, and key changes.
- The home directory and `~/.ssh` are root-owned and the account has no password, so it can't write dotfiles or keys. cron and at are denied.
- Binary: root 0755. Config: root 0644 in a root 0755 dir. Both are checked at runtime.
- sshd: no TTY, all forwarding off, publickey only, low `MaxSessions`, client-alive timeouts.
  In authorized_keys, `restrict,command=` is a second layer in case the Match block gets removed.
- sudo: fixed argv except the capture helper's independently validated arguments, no wildcards or regex,
  `NOEXEC` except the capture helper and the three UFW status forms above,
  `env_reset`, `!setenv`, `secure_path`, `!log_output`,
  `command_timeout=15s`, overridden to 65s only for `/usr/local/sbin/auditsh-tcpdump`.
  sudo I/O logging is off on purpose: it would keep copies of `crontab`, `sshd -T` and firewall
  output under /var/log/sudo-io. auditsh's own audit log (argv, exit, sizes) still records every call. sudo may still run the
  command in its own session, so `command_timeout` and auditsh's WaitDelay bound it, not only auditsh's group kill.
  No sudo 1.9.10 features are used, so older sudo works too.

## Residual risks and limits
- **Information disclosure is in scope by design.** `ps aux` shows full command lines, journald, dmesg and systemctl status show logs,
  and `ss -p` shows process names. Any of these can include secrets that leaked into argv or logs. Treat agent output as sensitive.
- `/proc/<pid>/status` can be read for **every** pid (name, uids, memory) unless /proc is mounted with
  `hidepid=2` (on newer kernels, `hidepid=invisible`). That mount is recommended, but it hides processes from
  `ps`/`top` for botaudit too, which weakens the audit. Exempt botaudit with `gid=<group>` if you want full visibility.
  hidepid can also break some services (polkit, systemd-logind on older systems), so test it first.
- `/proc/<pid>/smaps_rollup` for other users' processes needs ptrace rights, so as `botaudit` it only works on its own processes
  (status works for all). This is a deliberate choice: no sudo for pid args.
- Running `systemctl status` and `journalctl` as non-root only shows what the user can see. Add `botaudit` to `systemd-journal`
  if you want full journal access (more disclosure).
- The binary paths assume usrmerge. The RHEL-family RPM uses `/usr/sbin/ss` and `/usr/sbin/ip`. Adjust the allowlist and, for sudo rules, sudoers to match other layouts.
- Load and DoS: each session runs one command, capped at 15 s and 1 MiB, except the bounded capture
  with a 65 s outer limit. sshd `MaxStartups`/`MaxSessions` limit concurrency.
- The timeout kills the process group. A sudo child runs as root, and sudo relays the kill to it.
- Attribution: when `SSH_CONNECTION` is set but the key fingerprint can't be read (ExposeAuthInfo file
  missing, empty or unparseable), auditsh denies with reason `no key_fp`. sshd deletes that file at session
  teardown, so a client that disconnects at once (e.g. `ssh -tt` with the PTY refused) can lose the race.
  auditsh now reads the file first thing in main, and the deny holds regardless.
- setsid'd descendants can outlive the timeout (none of the allowlisted binaries do this). A future option is
  to run each command in a transient cgroup (`systemd-run --scope -p RuntimeMaxSec=20`); it isn't done
  now because it adds a systemd dependency and privileges. On revocation, `pkill -u botaudit`.
- Kernel or sshd bugs are out of scope.

## Releasing

`make help` lists the targets: `build`, `test` (vet + race), `lint` (gofmt, shellcheck, actionlint, action SHA pins, visudo,
`goreleaser check`), `fuzz` (all 5 targets, `FUZZTIME=30s` by default), `fuzz-long` (`FUZZLONGTIME=30m`), `vuln` (govulncheck v1.9.0),
`snapshot`/`pkg`, `release` and `clean`. GoReleaser is pinned (v2.19.0) and sha256-verified by `.github/scripts/goreleaser.sh`, which
caches the tarball in `.bin/` (re-verified on every run; re-downloaded once on mismatch). Bump the version only together with both tarball hashes from the release's `checksums.txt`.

**Preferred publisher:** the `release.yml` workflow (it adds build provenance, which `install.sh --require-attestation` checks).
While GitHub Actions is unavailable, a maintainer can publish locally with `make release`. A local release carries **no**
build-provenance attestation, and `make release` prints a warning saying so.

Local release (go1.27.3, `visudo`, `curl` and a `GITHUB_TOKEN` with `contents: write` on this repo):
```sh
make check fuzz                                 # test + lint + vuln, then a 30s fuzz smoke per target
make snapshot                                   # optional dry run: dist/ and release/ (flat assets + SHA256SUMS)
git tag -a vX.Y.Z -m vX.Y.Z && git push origin vX.Y.Z
GITHUB_TOKEN=... make release                   # builds, publishes, prints the hashes
```
`.github/scripts/release-gate.sh` checks these before anything is built:
- `GITHUB_TOKEN` is set, the tree is clean and the toolchain is go1.27.3;
- HEAD carries exactly one `v*` tag, and it is annotated (`git cat-file -t` is `tag`);
- the same tag object is already on origin (`git ls-remote`), and it points at HEAD.

`make release` ends with `AUDITSH_SHA256 (sha256 of SHA256SUMS): <hash>`. Publish that hash out of band (for example a signed
announcement): it is the trust anchor for `install.sh --sha256`. If the tag push also starts `release.yml`, use one path per tag.
Re-running `release.yml`, or starting it for a tag whose release was already created by hand, is safe: the workflow keeps the
existing release and replaces its assets (`gh release upload --clobber`) instead of failing to create it again.

### Reproducing a release
`make snapshot` does **not** reproduce a release's `SHA256SUMS`. It builds version `0.0.0~git<sha>`, so the package names and
contents differ. To check a published release, rebuild it from a clean checkout of its tag:
```sh
git checkout vX.Y.Z            # clean tree, go1.27.3
make verify-release            # = .github/scripts/goreleaser.sh release --clean --skip=publish,announce
                               #   then compares release/SHA256SUMS with the published one
```
