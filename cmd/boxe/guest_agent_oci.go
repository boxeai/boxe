package main

import (
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"

	"github.com/boxeai/boxe/internal/runner/guestproto"
)

var defaultRootCaps = []string{
	"CAP_AUDIT_WRITE",
	"CAP_CHOWN",
	"CAP_DAC_OVERRIDE",
	"CAP_FOWNER",
	"CAP_FSETID",
	"CAP_KILL",
	"CAP_MKNOD",
	"CAP_NET_BIND_SERVICE",
	"CAP_NET_RAW",
	"CAP_SETFCAP",
	"CAP_SETGID",
	"CAP_SETPCAP",
	"CAP_SETUID",
	"CAP_SYS_CHROOT",
}

var allPrivilegedCaps = []string{
	"CAP_AUDIT_CONTROL", "CAP_AUDIT_READ", "CAP_AUDIT_WRITE", "CAP_BLOCK_SUSPEND",
	"CAP_BPF", "CAP_CHECKPOINT_RESTORE", "CAP_CHOWN", "CAP_DAC_OVERRIDE",
	"CAP_DAC_READ_SEARCH", "CAP_FOWNER", "CAP_FSETID", "CAP_IPC_LOCK",
	"CAP_IPC_OWNER", "CAP_KILL", "CAP_LEASE", "CAP_LINUX_IMMUTABLE",
	"CAP_MAC_ADMIN", "CAP_MAC_OVERRIDE", "CAP_MKNOD", "CAP_NET_ADMIN",
	"CAP_NET_BIND_SERVICE", "CAP_NET_BROADCAST", "CAP_NET_RAW", "CAP_PERFMON",
	"CAP_SETFCAP", "CAP_SETGID", "CAP_SETPCAP", "CAP_SETUID",
	"CAP_SYS_ADMIN", "CAP_SYS_BOOT", "CAP_SYS_CHROOT", "CAP_SYS_MODULE",
	"CAP_SYS_NICE", "CAP_SYS_PACCT", "CAP_SYS_PTRACE", "CAP_SYS_RAWIO",
	"CAP_SYS_RESOURCE", "CAP_SYS_TIME", "CAP_SYS_TTY_CONFIG", "CAP_SYSLOG",
	"CAP_WAKE_ALARM",
}

// buildOCISpec produces a runc OCI runtime config.json for req.
func buildOCISpec(req guestproto.StartRequest, rootfsPath string) ([]byte, error) {
	if len(req.Command) == 0 {
		return nil, fmt.Errorf("StartRequest.Command must not be empty")
	}
	cwd := req.WorkingDir
	if cwd == "" {
		cwd = "/"
	}
	hostname := req.Hostname
	if hostname == "" {
		hostname = "boxe-sandbox"
	}

	env := make([]string, 0, len(req.Env)+2)
	hasPath := false
	for _, e := range req.Env {
		if strings.HasPrefix(e, "PATH=") {
			hasPath = true
		}
		env = append(env, e)
	}
	if !hasPath {
		env = append(env, "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin")
	}

	var uid, gid int64
	var caps []string
	var noNewPrivs bool
	privileged := false

	switch req.SecurityLevel {
	case "", "NonRoot":
		uid = req.RunAsUser
		if uid <= 0 {
			uid = 1000
		}
		gid = req.RunAsGroup
		if gid <= 0 {
			gid = 1000
		}
		caps = []string{}
		noNewPrivs = true
	case "Root":
		uid, gid = 0, 0
		seen := map[string]bool{}
		for _, c := range defaultRootCaps {
			seen[c] = true
			caps = append(caps, c)
		}
		for _, c := range req.AddCapabilities {
			name := c
			if !strings.HasPrefix(name, "CAP_") {
				name = "CAP_" + name
			}
			if !seen[name] {
				seen[name] = true
				caps = append(caps, name)
			}
		}
		noNewPrivs = false
	case "Privileged":
		uid, gid = 0, 0
		caps = allPrivilegedCaps
		noNewPrivs = false
		privileged = true
	default:
		return nil, fmt.Errorf("unknown security level %q", req.SecurityLevel)
	}

	mounts := []map[string]any{
		{"destination": "/proc", "type": "proc", "source": "proc"},
		{"destination": "/dev", "type": "tmpfs", "source": "tmpfs", "options": []string{"nosuid", "strictatime", "mode=755", "size=65536k"}},
		{"destination": "/dev/pts", "type": "devpts", "source": "devpts", "options": []string{"nosuid", "noexec", "newinstance", "ptmxmode=0666", "mode=0620"}},
		{"destination": "/dev/shm", "type": "tmpfs", "source": "shm", "options": []string{"nosuid", "noexec", "nodev", "mode=1777", "size=262144k"}},
		{"destination": "/dev/mqueue", "type": "mqueue", "source": "mqueue", "options": []string{"nosuid", "noexec", "nodev"}},
		{"destination": "/etc/resolv.conf", "type": "bind", "source": "/etc/resolv.conf", "options": []string{"rbind", "ro"}},
		{"destination": "/etc/machine-id", "type": "bind", "source": "/run/boxe/machine-id", "options": []string{"rbind", "ro"}},
	}
	if privileged {
		mounts = append(mounts,
			map[string]any{"destination": "/sys", "type": "sysfs", "source": "sysfs", "options": []string{"nosuid", "noexec", "nodev", "rw"}},
			map[string]any{"destination": "/sys/fs/cgroup", "type": "cgroup", "source": "cgroup", "options": []string{"nosuid", "noexec", "nodev", "rw"}},
		)
	} else {
		mounts = append(mounts,
			map[string]any{"destination": "/sys", "type": "sysfs", "source": "sysfs", "options": []string{"nosuid", "noexec", "nodev", "ro"}},
		)
	}

	namespaces := []map[string]any{
		{"type": "pid"},
		{"type": "ipc"},
		{"type": "uts"},
		{"type": "mount"},
	}
	if privileged {
		namespaces = append(namespaces, map[string]any{"type": "cgroup"})
	}

	linux := map[string]any{
		"namespaces": namespaces,
	}
	if privileged {
		linux["resources"] = map[string]any{
			"devices": []map[string]any{{"allow": true, "access": "rwm"}},
		}
	} else {
		linux["maskedPaths"] = []string{
			"/proc/acpi", "/proc/kcore", "/proc/keys", "/proc/latency_stats",
			"/proc/timer_list", "/proc/timer_stats", "/proc/sched_debug",
			"/proc/scsi", "/sys/firmware",
		}
		linux["readonlyPaths"] = []string{
			"/proc/asound", "/proc/bus", "/proc/fs", "/proc/irq",
			"/proc/sys", "/proc/sysrq-trigger",
		}
	}

	spec := map[string]any{
		"ociVersion": "1.1.0",
		"hostname":   hostname,
		"root": map[string]any{
			"path":     filepath.Clean(rootfsPath),
			"readonly": false,
		},
		"process": map[string]any{
			"terminal":        false,
			"user":            map[string]any{"uid": uid, "gid": gid},
			"args":            req.Command,
			"env":             env,
			"cwd":             cwd,
			"noNewPrivileges": noNewPrivs,
			"capabilities": map[string]any{
				"bounding":    caps,
				"effective":   caps,
				"inheritable": []string{},
				"permitted":   caps,
				"ambient":     []string{},
			},
			"rlimits": []map[string]any{
				{"type": "RLIMIT_NOFILE", "hard": 65536, "soft": 65536},
			},
		},
		"mounts": mounts,
		"linux":  linux,
	}
	return json.MarshalIndent(spec, "", "  ")
}
