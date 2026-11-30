// Package runtimecheck tells boxe-node whether a privileged container under
// a RuntimeClass sees only its Guest's devices (P8.4, D123, open point 4).
//
// A SandboxClass at level Privileged renders privileged: true. Under Kata
// that is root over the Guest only while the CRI runtime's handler sets
// privileged_without_host_devices = true (kata-deploy does,
// docs/findings/P0.2.md); without it the runtime hands the node's devices
// to the VM. The setting is containerd's, per runtime handler, and
// containerd reports its effective CRI configuration, drop-in files merged,
// in the verbose CRI Status: info["config"] is JSON whose
// containerd.runtimes.<handler>.privileged_without_host_devices is the
// value in force. The RuntimeClass names the handler.
//
// Fail closed: a runtime that does not report that key (CRI-O, an older
// containerd), an unknown handler, a CRI or API error, or false, all answer
// not safe. Answers are cached for TTL, so a config change reaches
// boxe-node within that time.
package runtimecheck

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
	runtimeapi "k8s.io/cri-api/pkg/apis/runtime/v1"
)

// Checker answers for one node.
type Checker struct {
	CRI  runtimeapi.RuntimeServiceClient
	Kube kubernetes.Interface
	TTL  time.Duration
	Now  func() time.Time

	mu    sync.Mutex
	cache map[string]entry
}

type entry struct {
	ok  bool
	err error
	at  time.Time
}

// Safe reports whether a privileged container under runtimeClass sees only
// the Guest's devices.
func (c *Checker) Safe(ctx context.Context, runtimeClass string) (bool, error) {
	now := time.Now
	if c.Now != nil {
		now = c.Now
	}
	c.mu.Lock()
	if e, ok := c.cache[runtimeClass]; ok && now().Sub(e.at) < c.TTL {
		c.mu.Unlock()
		return e.ok, e.err
	}
	c.mu.Unlock()
	ok, err := c.check(ctx, runtimeClass)
	c.mu.Lock()
	if c.cache == nil {
		c.cache = map[string]entry{}
	}
	c.cache[runtimeClass] = entry{ok, err, now()}
	c.mu.Unlock()
	return ok, err
}

func (c *Checker) check(ctx context.Context, runtimeClass string) (bool, error) {
	if runtimeClass == "" {
		return false, errors.New("no RuntimeClass: the node's default runtime")
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	rc, err := c.Kube.NodeV1().RuntimeClasses().Get(ctx, runtimeClass, metav1.GetOptions{})
	if err != nil {
		return false, fmt.Errorf("reading RuntimeClass %s: %w", runtimeClass, err)
	}
	st, err := c.CRI.Status(ctx, &runtimeapi.StatusRequest{Verbose: true})
	if err != nil {
		return false, fmt.Errorf("CRI Status: %w", err)
	}
	return Parse(st.GetInfo(), rc.Handler)
}

// Parse reads privileged_without_host_devices for handler from a verbose
// CRI Status's info.
func Parse(info map[string]string, handler string) (bool, error) {
	raw, ok := info["config"]
	if !ok {
		return false, errors.New("the CRI runtime reports no config (not containerd?): privileged_without_host_devices cannot be checked")
	}
	var cfg struct {
		Containerd struct {
			Runtimes map[string]struct {
				PrivilegedWithoutHostDevices *bool `json:"privileged_without_host_devices"`
			} `json:"runtimes"`
		} `json:"containerd"`
	}
	if err := json.Unmarshal([]byte(raw), &cfg); err != nil {
		return false, fmt.Errorf("the CRI runtime's config: %w", err)
	}
	r, ok := cfg.Containerd.Runtimes[handler]
	switch {
	case !ok:
		return false, fmt.Errorf("the CRI runtime has no handler %q", handler)
	case r.PrivilegedWithoutHostDevices == nil:
		return false, fmt.Errorf("handler %q reports no privileged_without_host_devices", handler)
	case !*r.PrivilegedWithoutHostDevices:
		return false, fmt.Errorf("handler %q has privileged_without_host_devices = false: a privileged container would see the node's devices", handler)
	}
	return true, nil
}
