package enforce

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

// mplsSysctl is where the kernel shows the MPLS settings of the reading
// process's network namespace. It exists only while module mpls_router is
// loaded.
var mplsSysctl = "/proc/sys/net/mpls"

// mplsBypass says why iface lets MPLS through, or "" when it does not. A
// veth with MPLS input enabled hands the pod's MPLS frames to the kernel's
// MPLS forwarding, which no netfilter hook sees. Without mpls_router (root
// missing) no interface accepts MPLS. A value that cannot be read is a
// bypass too, unless the interface is gone (exists reports false).
func mplsBypass(root, iface string, exists func() bool) string {
	if _, err := os.Stat(root); errors.Is(err, fs.ErrNotExist) {
		return ""
	} else if err != nil {
		return "MPLS settings unreadable: " + err.Error()
	}
	b, err := os.ReadFile(filepath.Join(root, "conf", iface, "input"))
	switch {
	case errors.Is(err, fs.ErrNotExist) && !exists():
		return ""
	case err != nil:
		return "MPLS input unreadable: " + err.Error()
	}
	if v := strings.TrimSpace(string(b)); v != "0" {
		return "MPLS input enabled (net.mpls.conf." + iface + ".input = " + v + ")"
	}
	return ""
}
