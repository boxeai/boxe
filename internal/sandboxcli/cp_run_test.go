package sandboxcli

import (
	"archive/tar"
	"bytes"
	"context"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	clienttesting "k8s.io/client-go/testing"
	utilexec "k8s.io/client-go/util/exec"
)

func TestExtractTarSafe_HostileGuestPayloads(t *testing.T) {
	makeTar := func(t *testing.T, hdrs ...struct {
		hdr  tar.Header
		body string
	}) []byte {
		t.Helper()
		var buf bytes.Buffer
		tw := tar.NewWriter(&buf)
		for _, item := range hdrs {
			h := item.hdr
			if h.Typeflag == tar.TypeReg {
				h.Size = int64(len(item.body))
			}
			if err := tw.WriteHeader(&h); err != nil {
				t.Fatal(err)
			}
			if len(item.body) > 0 {
				if _, err := tw.Write([]byte(item.body)); err != nil {
					t.Fatal(err)
				}
			}
		}
		if err := tw.Close(); err != nil {
			t.Fatal(err)
		}
		return buf.Bytes()
	}

	cases := []struct {
		name string
		hdr  tar.Header
		body string
		want string
	}{
		{
			name: "dot-dot traversal",
			hdr:  tar.Header{Name: "../evil.txt", Typeflag: tar.TypeReg, Mode: 0o644},
			body: "pwned",
			want: "path traversal",
		},
		{
			name: "absolute path",
			hdr:  tar.Header{Name: "/etc/cron.d/evil", Typeflag: tar.TypeReg, Mode: 0o644},
			body: "pwned",
			want: "absolute path",
		},
		{
			name: "symlink escape",
			hdr:  tar.Header{Name: "dir/escape", Typeflag: tar.TypeSymlink, Linkname: "../../etc/passwd"},
			want: "escapes destination",
		},
		{
			name: "absolute symlink",
			hdr:  tar.Header{Name: "dir/escape", Typeflag: tar.TypeSymlink, Linkname: "/etc/passwd"},
			want: "absolute symlink",
		},
		{
			name: "device node",
			hdr:  tar.Header{Name: "dir/dev", Typeflag: tar.TypeChar, Mode: 0o666},
			want: "unsupported entry type",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dst := filepath.Join(t.TempDir(), "out")
			raw := makeTar(t, struct {
				hdr  tar.Header
				body string
			}{tc.hdr, tc.body})
			err := extractTarSafe(bytes.NewReader(raw), dst, "dir")
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("got err=%v, want substring %q", err, tc.want)
			}
		})
	}

	// Setuid/setgid bits are stripped on valid regular files.
	t.Run("strips setuid bits", func(t *testing.T) {
		dst := filepath.Join(t.TempDir(), "out.bin")
		raw := makeTar(t, struct {
			hdr  tar.Header
			body string
		}{tar.Header{Name: "out.bin", Typeflag: tar.TypeReg, Mode: 0o4755}, "hello"})
		if err := extractTarSafe(bytes.NewReader(raw), dst, "out.bin"); err != nil {
			t.Fatal(err)
		}
		info, err := os.Stat(dst)
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode()&(os.ModeSetuid|os.ModeSetgid|os.ModeSticky) != 0 {
			t.Fatalf("special mode bits survived: %v", info.Mode())
		}
	})
}

func TestSandboxCpUploadAndDownload(t *testing.T) {
	opts := standard(t)
	opts.dyn = append(opts.dyn, boxeObj(t, readyStatus(t)))
	w := newWorld(t, opts)

	// Upload a local file to sandbox:/tmp/hello.txt
	srcFile := filepath.Join(t.TempDir(), "local.txt")
	if err := os.WriteFile(srcFile, []byte("hello from host"), 0o644); err != nil {
		t.Fatal(err)
	}
	var uploaded bytes.Buffer
	w.exec.fn = func(_ context.Context, _ string, _ string, _ string, cmd []string, s Streams) error {
		if len(cmd) < 10 || cmd[1] != "guest-exec" || cmd[5] != "/bin/sh" || cmd[9] != "/tmp" {
			t.Errorf("unexpected upload cmd: %v", cmd)
		}
		_, err := io.Copy(&uploaded, s.Stdin)
		return err
	}
	code, _, stderr := w.run("", "cp", srcFile, "alice-coding:/tmp/hello.txt")
	if code != ExitOK {
		t.Fatalf("upload failed (%d): %s", code, stderr)
	}
	tr := tar.NewReader(&uploaded)
	hdr, err := tr.Next()
	if err != nil {
		t.Fatal(err)
	}
	if hdr.Name != "hello.txt" {
		t.Fatalf("tar entry name = %q, want hello.txt", hdr.Name)
	}
	gotBody, _ := io.ReadAll(tr)
	if string(gotBody) != "hello from host" {
		t.Fatalf("tar body = %q, want %q", gotBody, "hello from host")
	}

	// Download sandbox:/workspace/result.txt to local file
	dstFile := filepath.Join(t.TempDir(), "result.txt")
	w.exec.fn = func(_ context.Context, _ string, _ string, _ string, cmd []string, s Streams) error {
		if !strings.HasSuffix(strings.Join(cmd, " "), "-- tar cf - -C /workspace result.txt") {
			t.Errorf("unexpected download cmd: %v", cmd)
		}
		tw := tar.NewWriter(s.Stdout)
		body := []byte("hello from guest")
		_ = tw.WriteHeader(&tar.Header{Name: "result.txt", Typeflag: tar.TypeReg, Mode: 0o644, Size: int64(len(body))})
		_, _ = tw.Write(body)
		return tw.Close()
	}
	code, _, stderr = w.run("", "cp", "alice-coding:/workspace/result.txt", dstFile)
	if code != ExitOK {
		t.Fatalf("download failed (%d): %s", code, stderr)
	}
	b, err := os.ReadFile(dstFile)
	if err != nil {
		t.Fatal(err)
	}
	if string(b) != "hello from guest" {
		t.Fatalf("downloaded body = %q, want %q", b, "hello from guest")
	}
}

func TestSandboxRunEphemeralAndKeep(t *testing.T) {
	for _, keep := range []bool{false, true} {
		name := "ephemeral"
		if keep {
			name = "keep"
		}
		t.Run(name, func(t *testing.T) {
			w := newWorld(t, standard(t))
			// When a new Sandbox is created, stamp it Ready and bind a same-named Anchor Pod owned by it.
			w.dyn.PrependReactor("create", "sandboxes", func(a clienttesting.Action) (bool, runtime.Object, error) {
				u := a.(clienttesting.CreateAction).GetObject().(*unstructured.Unstructured).DeepCopy()
				u.SetUID("oneshot-uid")
				u.Object["status"] = map[string]any{
					"observedGeneration": int64(0),
					"phase":              "Ready",
					"binding":            "Bound",
					"pod":                u.GetName(),
					"podUID":             "oneshot-pod-uid",
					"conditions": []any{
						map[string]any{"type": "PodCreated", "status": "True", "reason": "PodCreated"},
						map[string]any{"type": "Ready", "status": "True", "reason": "Ready"},
					},
				}
				p := boundPodObj().DeepCopy()
				p.Name = u.GetName()
				p.UID = "oneshot-pod-uid"
				p.OwnerReferences[0].Name = u.GetName()
				p.OwnerReferences[0].UID = u.GetUID()
				_, _ = w.kube.CoreV1().Pods(testNS).Create(context.Background(), p, metav1.CreateOptions{})
				err := w.dyn.Tracker().Create(BoxeSandboxGVR, u, testNS)
				return true, u, err
			})
			w.exec.fn = func(_ context.Context, _ string, _ string, _ string, cmd []string, s Streams) error {
				// cmd is wrapped with guest-exec ... -- echo hi
				idx := 0
				for i, arg := range cmd {
					if arg == "--" {
						idx = i + 1
						break
					}
				}
				_, _ = io.WriteString(s.Stdout, "ran:"+strings.Join(cmd[idx:], " "))
				return utilexec.CodeExitError{Err: io.EOF, Code: 7}
			}

			args := []string{"run", "oneshot", "--class", "coding", "--timeout", "5s"}
			if keep {
				args = append(args, "--keep")
			}
			args = append(args, "--", "echo", "hi")
			code, stdout, stderr := w.run("", args...)
			if code != 7 {
				t.Fatalf("exit code = %d, want 7 (stderr=%s)", code, stderr)
			}
			if stdout != "ran:echo hi" {
				t.Fatalf("stdout = %q, want %q", stdout, "ran:echo hi")
			}
			_, err := w.dyn.Resource(BoxeSandboxGVR).Namespace(testNS).Get(context.Background(), "oneshot", metav1.GetOptions{})
			if keep && err != nil {
				t.Fatalf("expected --keep Sandbox to remain, got err=%v", err)
			}
			if !keep && !apierrors.IsNotFound(err) {
				t.Fatalf("expected ephemeral Sandbox to be deleted, got err=%v", err)
			}
		})
	}
}
