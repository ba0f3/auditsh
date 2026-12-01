package main

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestSoftnetRead(t *testing.T) {
	var out bytes.Buffer
	if err := procRead("/proc/net/softnet_stat", &out); err != nil || out.Len() == 0 {
		t.Fatalf("softnet read failed: %v, bytes=%d", err, out.Len())
	}
}

func TestNetworkDiagnosticsAllowed(t *testing.T) {
	c := defaultCfg(t)
	for _, cmd := range []string{
		"ethtool -i ens2f1", "ethtool -g ens2f1", "ethtool -l ens2f1",
		"ethtool -c ens2f1", "ethtool -k ens2f1", "ethtool -S ens2f1",
		"ethtool -g enp129s0f1np1", "ethtool -S bond0.100",
		"ip -s -s link show ens2f1", "ip -s -s link show ens2f0", "ip -s -s link show vlan.1010",
		"cat /proc/net/softnet_stat", "nstat -az", "conntrack -S", "conntrack -C", "conntrack -L -o extended",
		"timeout 60 tcpdump -p -i vlan.1010 -nn -c 5000", "timeout 60 tcpdump -p -i ens2f1 -nn -c 5000",
		"timeout 60 tcpdump -p -i bond0.100 -nn -c 5000", "systemctl list-timers --all",
		"journalctl -u cron --since '2026-12-01 20:00:00'",
		"journalctl -u haproxy --since '2026-12-01 20:00:00' --until '2026-12-01 21:00:00'",
	} {
		t.Run(cmd, func(t *testing.T) {
			if err := check(c, cmd); err != nil {
				t.Fatalf("denied: %v", err)
			}
		})
	}
}

func TestCaptureDeadline(t *testing.T) {
	c, err := parseConfig([]byte("commands:\n  - {name: timeout, path: /usr/local/sbin/auditsh-tcpdump, sudo: true, args: ['60', tcpdump, '-p', '-i', eth0, '-nn', '-c', '5000']}\n"))
	if err != nil {
		t.Fatal(err)
	}
	sudo := filepath.Join(t.TempDir(), "sudo")
	if err := os.WriteFile(sudo, []byte("#!/bin/sh\nsleep 0.1\nprintf '%s|' \"$@\"\n"), 0755); err != nil {
		t.Fatal(err)
	}
	code, out, _, le := run(t, c, "timeout 60 tcpdump -p -i eth0 -nn -c 5000", runOpts{sudo: sudo, timeout: 25 * time.Millisecond})
	if code != 0 || out != "-n|--|/usr/local/sbin/auditsh-tcpdump|60|tcpdump|-p|-i|eth0|-nn|-c|5000|" || le.TimedOut {
		t.Fatalf("capture cut at ordinary deadline: code=%d out=%q log=%+v", code, out, le)
	}
}

func TestCaptureRuleConfig(t *testing.T) {
	for _, rule := range []string{
		"{name: timeout, path: /usr/local/sbin/auditsh-tcpdump, args: []}",
		"{name: timeout, path: /usr/local/sbin/auditsh-tcpdump, sudo: true, args: []}",
		"{name: sh, path: /usr/local/sbin/auditsh-tcpdump, sudo: true, args: ['60', tcpdump, '-p', '-i', eth0, '-nn', '-c', '5000']}",
		"{name: timeout, path: /usr/local/sbin/auditsh-tcpdump, sudo: true, resolve: true, args: ['60', tcpdump, '-p', '-i', eth0, '-nn', '-c', '5000']}",
	} {
		if _, err := parseConfig([]byte("commands:\n  - " + rule + "\n")); err == nil {
			t.Errorf("invalid capture rule accepted: %s", rule)
		}
	}
}

func TestCaptureHelperArgv(t *testing.T) {
	script, err := os.ReadFile("deploy/auditsh-tcpdump")
	if err != nil {
		t.Fatal(err)
	}
	dir, err := os.MkdirTemp("", "auditsh-capture-test-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	if err := os.Chmod(dir, 0755); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(dir, "helper")
	if err := os.WriteFile(p, script, 0755); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		args []string
		want string
	}{
		{[]string{"60", "tcpdump", "-p", "-i", "vlan.1010", "-nn", "-c", "5000"}, "must run as root"},
		{[]string{"60", "tcpdump", "-p", "-i", "ens2f1", "-nn", "-c", "5000"}, "must run as root"},
		{[]string{"60", "tcpdump", "-p", "-i", "any", "-nn", "-c", "5000"}, "interface not allowed"},
		{[]string{"60", "tcpdump", "-p", "-i", "-w", "-nn", "-c", "5000"}, "interface not allowed"},
		{[]string{"60", "tcpdump", "-p", "-i", "../eth0", "-nn", "-c", "5000"}, "interface not allowed"},
		{[]string{"60", "tcpdump", "-p", "-i", "interface-name16", "-nn", "-c", "5000"}, "interface not allowed"},
		{[]string{"60", "sh", "-c", "id"}, "form not allowed"},
		{[]string{"600", "tcpdump", "-p", "-i", "eth0", "-nn", "-c", "5000"}, "form not allowed"},
		{[]string{"60", "tcpdump", "-p", "-i", "eth0", "-nn", "-c", "5000", "-w", "/tmp/x"}, "form not allowed"},
		{[]string{"60", "tcpdump", "-p", "-i", "eth0", "-nn", "-c", "5000", "-z", "sh"}, "form not allowed"},
		{[]string{"60", "tcpdump", "-p", "-i", "eth0", "-nn", "-c", "5000", "-Z", "root"}, "form not allowed"},
	} {
		cmd := exec.Command("/bin/sh", append([]string{p}, tc.args...)...)
		if os.Geteuid() == 0 {
			cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: 65534, Gid: 65534}}
		}
		out, err := cmd.CombinedOutput()
		if err == nil || !strings.Contains(string(out), tc.want) {
			t.Errorf("%q: err=%v output=%q, want %q", tc.args, err, out, tc.want)
		}
	}
}

func TestNetworkDiagnosticsDenied(t *testing.T) {
	c := defaultCfg(t)
	for _, cmd := range []string{
		"ethtool -G ens2f1 rx 4096", "ethtool -L ens2f1 combined 4", "ethtool -C ens2f1 rx-usecs 0",
		"ethtool -K ens2f1 gro off", "ethtool -a ens2f1", "ethtool --statistics ens2f1",
		"ethtool -S --config=/tmp/x", "ethtool -g interface-name16",
		"ip -s -s link show -eth0", "ip -s -s link show ../eth0", "ip -s -s link set ens2f1 down",
		"cat /proc/net/../meminfo", "cat /proc/net/softnet_stat /etc/shadow",
		"cat /proc/self/net/softnet_stat", "cat /proc/1/net/softnet_stat", "cat /proc/net/snmp",
		"nstat -r", "nstat -az -r", "conntrack -F", "conntrack -D", "conntrack -U", "conntrack -E",
		"conntrack -L -o extended -z", "conntrack -L -o extended -D",
		"tcpdump -p -i ens2f1 -nn -c 5000", "timeout 60 sh -c id", "timeout 60 tcpdump -i ens2f1",
		"timeout 600 tcpdump -p -i ens2f1 -nn -c 5000", "timeout 60 tcpdump -p -i any -nn -c 5000",
		"timeout 60 tcpdump -p -i -w -nn -c 5000", "timeout 60 tcpdump -p -i ../eth0 -nn -c 5000",
		"timeout 60 tcpdump -p -i ens2f1 -nn -c 5001", "timeout 60 tcpdump -p -i ens2f1 -nn -c 5000 -w /tmp/x",
		"timeout 60 tcpdump -p -i ens2f1 -nn -c 5000 -z sh", "timeout 60 tcpdump -p -i ens2f1 -nn -c 5000 -Z root",
		"journalctl -u cron --since today --file=/etc/shadow", "journalctl -u haproxy --since today --until today -f",
		"systemctl list-timers --all --pager", "journalctl -u haproxy --since today --until today --vacuum-size=1",
	} {
		t.Run(cmd, func(t *testing.T) {
			if err := check(c, cmd); err == nil {
				t.Fatal("allowed, want deny")
			}
		})
	}
}
