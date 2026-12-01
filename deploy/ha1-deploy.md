# HA1 diagnostics deployment

This bundle is built locally. It has not been installed or tested on HA1 and is not the published v0.2.6 release.
It contains Linux amd64 and arm64 auditsh binaries, the capture helper, the proposed policy and sudoers,
and the v0.2.6 policy files as merge bases.

On a machine with administrative access to HA1, copy and extract the bundle into a private staging directory.
Run `sha256sum -c SHA256SUMS` there. Install missing tools through HA1's package manager:
`ethtool`, `iproute2`, `conntrack` and `tcpdump`. RHEL-family systems call the iproute2 package `iproute`.

Retrieve HA1's current `/etc/auditsh/allowlist.yaml` and `/etc/sudoers.d/botaudit` into that directory
as `allowlist.ha1.yaml` and `sudoers.ha1.botaudit`. Merge them against the included bases before installing:

```sh
git merge-file -p allowlist.ha1.yaml allowlist.base.yaml allowlist.yaml > allowlist.merged.yaml
git merge-file -p sudoers.ha1.botaudit sudoers.base.botaudit sudoers.botaudit > sudoers.merged.botaudit
```

Run the commands separately and stop on a nonzero exit. Resolve conflicts before continuing.
Review the merged files, preserving host-local rules while retaining the six allowed ethtool flags.
Check the executable paths on HA1. The proposed policy uses `/usr/bin/ip`, `/usr/bin/nstat`,
`/usr/sbin/ethtool` and `/usr/sbin/conntrack`; adjust them to HA1's root-owned regular binaries if needed.
The capture helper accepts `/usr/bin/tcpdump`, falling back to `/usr/sbin/tcpdump` when absent.
It requires those paths and their parents to be root-owned, non-writable by others and not symlinks.

As root on HA1, from the reviewed staging directory, run the following as one block.
The child shell stops on any error while leaving your administrative SSH session open.
It selects the binary for HA1's architecture and prints the rollback directory before changing files.

```sh
sh -eu <<'SH'
case $(uname -m) in
  x86_64) binary=auditsh-linux-amd64 ;;
  aarch64) binary=auditsh-linux-arm64 ;;
  *) echo 'unsupported architecture' >&2; exit 1 ;;
esac
sha256sum -c SHA256SUMS
visudo -cf sudoers.merged.botaudit
visudo -c
backup=$(mktemp -d /var/backups/auditsh-ha1.XXXXXX)
cp -p /usr/local/sbin/auditsh "$backup/auditsh"
cp -p /etc/auditsh/allowlist.yaml "$backup/allowlist.yaml"
cp -p /etc/sudoers.d/botaudit "$backup/sudoers.botaudit"
if [ -e /usr/local/sbin/auditsh-tcpdump ]; then
  cp -p /usr/local/sbin/auditsh-tcpdump "$backup/auditsh-tcpdump"
fi
printf 'Rollback directory: %s\n' "$backup"
install -o root -g root -m 0755 auditsh-tcpdump /usr/local/sbin/auditsh-tcpdump.new
mv /usr/local/sbin/auditsh-tcpdump.new /usr/local/sbin/auditsh-tcpdump
install -o root -g root -m 0755 "$binary" /usr/local/sbin/auditsh.new
mv /usr/local/sbin/auditsh.new /usr/local/sbin/auditsh
install -o root -g root -m 0644 allowlist.merged.yaml /etc/auditsh/allowlist.yaml.new
mv /etc/auditsh/allowlist.yaml.new /etc/auditsh/allowlist.yaml
install -o root -g root -m 0440 sudoers.merged.botaudit /etc/sudoers.d/botaudit.new
mv /etc/sudoers.d/botaudit.new /etc/sudoers.d/botaudit
visudo -c
SH
```

The helper and binary are installed before configuration and sudoers. Staging and renaming beside
each destination prevents partially copied files from reaching new logins. No sshd reload or key changes are needed.
Verify through the actual botaudit SSH connection, starting with:

```sh
cat /proc/net/softnet_stat
ethtool -g ens2f1
ethtool -S ens2f1
conntrack -L -o extended
timeout 60 tcpdump -p -i vlan.1010 -nn -c 5000
```

Replace the NICs with the current names. ethtool runs as botaudit, so kernel or driver permissions
can still refuse a query. Journal output likewise depends on botaudit's existing journal access.
Capture and conntrack output retain the 1 MiB limit and may be truncated. Treat flow and decoded
traffic output as sensitive. Only the capture helper has a 65-second outer limit; its inner capture
ends at 60 seconds or 5,000 packets. Other commands retain the 15-second timeout.

If validation fails, restore the backup files as root, staging and renaming them as above. Restore
the saved capture helper too, or remove `/usr/local/sbin/auditsh-tcpdump` if none existed before.
Run `visudo -c` after restoring sudoers. Keep the administrative SSH session open until verification succeeds.
