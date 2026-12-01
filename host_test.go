package main

import "testing"

func TestNFSAndFirewallAllowed(t *testing.T) {
	c := defaultCfg(t)
	for _, cmd := range []string{
		"cat /proc/fs/nfsd/versions", "cat /etc/exports", "uname -r",
		"systemctl status nfs-server", "systemctl status nfs-server.service",
		"systemctl status nfs-server --no-pager", "systemctl status nfs-server.service --no-pager",
		"ufw status", "ufw status verbose", "ufw status numbered",
	} {
		t.Run(cmd, func(t *testing.T) {
			if err := check(c, cmd); err != nil {
				t.Fatalf("denied: %v", err)
			}
		})
	}
}

func TestNFSAndFirewallDenied(t *testing.T) {
	c := defaultCfg(t)
	for _, cmd := range []string{
		"cat /proc/fs/nfsd/threads", "cat /proc/fs/nfsd/../versions",
		"cat /proc/fs/nfsd/versions /etc/shadow", "cat /etc/exports.d/private.exports",
		"cat /etc/exports /etc/shadow", "cat /etc/exports/", "uname -r -a",
		"systemctl status -H host", "systemctl status nfs-server -H host",
		"systemctl status ../nfs-server", "systemctl status --root=/tmp/root",
		"systemctl status .", "systemctl status ..", "systemctl status -nfs-server",
		"systemctl stop nfs-server", "systemctl restart nfs-server",
		"ufw", "ufw enable", "ufw disable", "ufw reload", "ufw reset",
		"ufw allow 2049", "ufw deny 22", "ufw delete 1", "ufw default allow",
		"ufw --force reset", "ufw --dry-run enable", "ufw status verbose numbered",
		"ufw status --root=/tmp/root", "ufw status; ufw disable",
	} {
		t.Run(cmd, func(t *testing.T) {
			if err := check(c, cmd); err == nil {
				t.Fatal("allowed, want deny")
			}
		})
	}
}

func TestNFSReaderPaths(t *testing.T) {
	if !procPathRE.MatchString("/proc/fs/nfsd/versions") {
		t.Error("NFS versions rejected by proc reader")
	}
	for _, path := range []string{"/proc/fs/nfsd/threads", "/proc/fs/nfsd/../versions", "/proc/fs/nfsd/versions/"} {
		if procPathRE.MatchString(path) {
			t.Errorf("proc reader accepts %q", path)
		}
	}
}
