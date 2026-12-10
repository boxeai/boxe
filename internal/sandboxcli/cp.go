package sandboxcli

import (
	"archive/tar"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strings"

	"k8s.io/apimachinery/pkg/util/validation"
)

func runCp(args []string, env Env) error {
	f := newFlags(env, "cp", "[-n <namespace>] [-c <container>] <src> <dst>")
	container := f.fs.String("c", "", "`container` (default: the pod's default container, else its first).")
	pos, after, err := f.parse(args)
	if err != nil {
		return err
	}
	if len(after) > 0 {
		return errUsage{"cp takes no command after --"}
	}
	if len(pos) != 2 {
		return errUsage{fmt.Sprintf("want <src> <dst>, got %d arguments", len(pos))}
	}
	srcName, srcRemote, srcIsRemote, err := parseCopyEndpoint(pos[0])
	if err != nil {
		return err
	}
	dstName, dstRemote, dstIsRemote, err := parseCopyEndpoint(pos[1])
	if err != nil {
		return err
	}
	if srcIsRemote == dstIsRemote {
		return errUsage{"exactly one of <src> or <dst> must be <sandbox>:<path>"}
	}

	c, ns, err := f.connect(env)
	if err != nil {
		return err
	}
	if c.Exec == nil {
		return errors.New("no exec client configured")
	}
	ctx, cancel := env.ctx()
	defer cancel()

	sandboxName := srcName
	if dstIsRemote {
		sandboxName = dstName
	}
	pod, err := boundPod(ctx, c, ns, sandboxName)
	if err != nil {
		return err
	}
	ctr := *container
	if ctr == "" {
		ctr = defaultContainer(pod)
	}
	if dstIsRemote {
		return copyToSandbox(ctx, c, ns, pod.Name, ctr, pos[0], dstRemote, env.Stderr)
	}
	return copyFromSandbox(ctx, c, ns, pod.Name, ctr, srcRemote, pos[1], env.Stderr)
}

// parseCopyEndpoint splits <sandbox>:<path> or identifies a local path.
func parseCopyEndpoint(arg string) (sandboxName, remotePath string, isRemote bool, err error) {
	if arg == "" {
		return "", "", false, errUsage{"empty path"}
	}
	name, rpath, ok := strings.Cut(arg, ":")
	if !ok || name == "" || name == "." || name == ".." || strings.ContainsAny(name, `/\`) {
		return "", "", false, nil
	}
	if errs := validation.IsDNS1123Label(name); len(errs) > 0 {
		return "", "", false, errUsage{fmt.Sprintf("Sandbox name %q: %s", name, strings.Join(errs, "; "))}
	}
	if rpath == "" {
		return "", "", false, errUsage{fmt.Sprintf("%q: remote path after ':' is required", arg)}
	}
	return name, rpath, true, nil
}

func copyToSandbox(ctx context.Context, c *Clients, ns, podName, container, localSrc, remoteDst string, stderr io.Writer) error {
	info, err := os.Stat(localSrc)
	if err != nil {
		return fmt.Errorf("reading %s: %w", localSrc, err)
	}

	var remoteDir, entryName string
	if info.IsDir() {
		remoteDir = path.Clean(remoteDst)
	} else if strings.HasSuffix(remoteDst, "/") {
		remoteDir = path.Clean(remoteDst)
		entryName = filepath.Base(localSrc)
	} else {
		clean := path.Clean(remoteDst)
		remoteDir = path.Dir(clean)
		entryName = path.Base(clean)
	}
	if remoteDir == "" {
		remoteDir = "."
	}

	pr, pw := io.Pipe()
	tarErrCh := make(chan error, 1)
	go func() {
		err := writeTar(pw, localSrc, info, entryName)
		_ = pw.CloseWithError(err)
		tarErrCh <- err
	}()

	cmd := guestExecCmd([]string{"/bin/sh", "-c", `mkdir -p "$1" && tar xf - -C "$1"`, "--", remoteDir}, false)
	execErr := c.Exec.Exec(ctx, ns, podName, container, cmd, Streams{
		Stdin:  pr,
		Stdout: io.Discard,
		Stderr: stderr,
	})
	_ = pr.Close()
	tarErr := <-tarErrCh
	if tarErr != nil {
		return fmt.Errorf("archiving %s: %w", localSrc, tarErr)
	}
	if execErr != nil {
		return fmt.Errorf("copying to %s/%s:%s: %w", ns, podName, remoteDst, shortErr(execErr))
	}
	return nil
}

func writeTar(w io.Writer, localSrc string, info fs.FileInfo, singleEntryName string) error {
	tw := tar.NewWriter(w)
	if !info.IsDir() {
		if err := addFileToTar(tw, localSrc, singleEntryName, info); err != nil {
			return err
		}
		return tw.Close()
	}
	err := filepath.WalkDir(localSrc, func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		rel, err := filepath.Rel(localSrc, p)
		if err != nil {
			return err
		}
		if rel == "." {
			return nil
		}
		fi, err := d.Info()
		if err != nil {
			return err
		}
		name := filepath.ToSlash(rel)
		if d.Type()&os.ModeSymlink != 0 {
			link, err := os.Readlink(p)
			if err != nil {
				return err
			}
			hdr, err := tar.FileInfoHeader(fi, link)
			if err != nil {
				return err
			}
			hdr.Name = name
			return tw.WriteHeader(hdr)
		}
		if d.IsDir() {
			hdr, err := tar.FileInfoHeader(fi, "")
			if err != nil {
				return err
			}
			hdr.Name = name + "/"
			return tw.WriteHeader(hdr)
		}
		if !fi.Mode().IsRegular() {
			return nil
		}
		return addFileToTar(tw, p, name, fi)
	})
	if err != nil {
		return err
	}
	return tw.Close()
}

func addFileToTar(tw *tar.Writer, srcPath, name string, info fs.FileInfo) error {
	hdr, err := tar.FileInfoHeader(info, "")
	if err != nil {
		return err
	}
	hdr.Name = name
	if err := tw.WriteHeader(hdr); err != nil {
		return err
	}
	f, err := os.Open(srcPath)
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	_, err = io.Copy(tw, f)
	return err
}

func copyFromSandbox(ctx context.Context, c *Clients, ns, podName, container, remoteSrc, localDst string, stderr io.Writer) error {
	cleanRemote := path.Clean(remoteSrc)
	if cleanRemote == "" || cleanRemote == "." || cleanRemote == "/" {
		return errUsage{fmt.Sprintf("remote path %q cannot be root or empty", remoteSrc)}
	}
	remoteDir := path.Dir(cleanRemote)
	remoteBase := path.Base(cleanRemote)

	pr, pw := io.Pipe()
	extractErrCh := make(chan error, 1)
	go func() {
		err := extractTarSafe(pr, localDst, remoteBase)
		_, _ = io.Copy(io.Discard, pr)
		_ = pr.Close()
		extractErrCh <- err
	}()

	cmd := guestExecCmd([]string{"tar", "cf", "-", "-C", remoteDir, remoteBase}, false)
	execErr := c.Exec.Exec(ctx, ns, podName, container, cmd, Streams{
		Stdout: pw,
		Stderr: stderr,
	})
	_ = pw.CloseWithError(execErr)
	extractErr := <-extractErrCh
	if execErr != nil {
		return fmt.Errorf("copying from %s/%s:%s: %w", ns, podName, remoteSrc, shortErr(execErr))
	}
	if extractErr != nil {
		return fmt.Errorf("extracting to %s: %w", localDst, extractErr)
	}
	return nil
}

// extractTarSafe unpacks a tar stream sent by a potentially hostile Guest.
// It rejects absolute paths, ".." traversal, symlink/hardlink escapes outside
// the destination root, device/FIFO nodes, and strips setuid/setgid/sticky bits.
func extractTarSafe(r io.Reader, localDst, expectedRoot string) error {
	absDst, err := filepath.Abs(localDst)
	if err != nil {
		return err
	}
	dstInfo, statErr := os.Stat(absDst)
	dstIsDir := statErr == nil && dstInfo.IsDir()
	dstTrailingSep := strings.HasSuffix(localDst, string(os.PathSeparator)) || strings.HasSuffix(localDst, "/")

	tr := tar.NewReader(r)
	count := 0
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			if count == 0 {
				return errors.New("empty archive from Sandbox")
			}
			return nil
		}
		if err != nil {
			return err
		}
		count++

		cleanName, err := sanitizeTarPath(hdr.Name)
		if err != nil {
			return err
		}

		// Determine destination path on host.
		var target string
		var rootBoundary string
		if !dstIsDir && !dstTrailingSep && hdr.Typeflag == tar.TypeReg && cleanName == expectedRoot {
			// Single file copied to an explicit local file path.
			target = absDst
			rootBoundary = filepath.Dir(absDst)
		} else {
			relPath := cleanName
			if !dstIsDir && !dstTrailingSep {
				// Copying a directory into a new local directory name: strip expectedRoot prefix.
				if relPath == expectedRoot {
					relPath = "."
				} else if after, ok := strings.CutPrefix(relPath, expectedRoot+"/"); ok {
					relPath = after
				}
			}
			target = filepath.Join(absDst, filepath.FromSlash(relPath))
			rootBoundary = absDst
		}

		if !isWithin(rootBoundary, target) {
			return fmt.Errorf("refused tar entry %q: escapes destination %s", hdr.Name, localDst)
		}

		mode := os.FileMode(hdr.Mode) & 0o777
		switch hdr.Typeflag {
		case tar.TypeDir:
			if mode == 0 {
				mode = 0o755
			}
			if err := os.MkdirAll(target, mode|0o700); err != nil {
				return err
			}
		case tar.TypeReg:
			if mode == 0 {
				mode = 0o644
			}
			if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
				return err
			}
			// Do not follow a pre-existing symlink at target.
			if fi, lerr := os.Lstat(target); lerr == nil && fi.Mode()&os.ModeSymlink != 0 {
				_ = os.Remove(target)
			}
			out, err := os.OpenFile(target, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, mode)
			if err != nil {
				return err
			}
			if _, err := io.Copy(out, tr); err != nil {
				_ = out.Close()
				return err
			}
			if err := out.Close(); err != nil {
				return err
			}
		case tar.TypeSymlink:
			if filepath.IsAbs(hdr.Linkname) || strings.HasPrefix(hdr.Linkname, "/") {
				return fmt.Errorf("refused symlink %q -> %q: absolute symlink target", hdr.Name, hdr.Linkname)
			}
			resolved := filepath.Clean(filepath.Join(filepath.Dir(target), filepath.FromSlash(hdr.Linkname)))
			if !isWithin(rootBoundary, resolved) {
				return fmt.Errorf("refused symlink %q -> %q: escapes destination", hdr.Name, hdr.Linkname)
			}
			if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
				return err
			}
			_ = os.Remove(target)
			if err := os.Symlink(filepath.FromSlash(hdr.Linkname), target); err != nil {
				return err
			}
		case tar.TypeLink:
			linkClean, err := sanitizeTarPath(hdr.Linkname)
			if err != nil {
				return fmt.Errorf("refused hardlink %q -> %q: %w", hdr.Name, hdr.Linkname, err)
			}
			linkTarget := filepath.Join(rootBoundary, filepath.FromSlash(linkClean))
			if !isWithin(rootBoundary, linkTarget) {
				return fmt.Errorf("refused hardlink %q -> %q: escapes destination", hdr.Name, hdr.Linkname)
			}
			if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
				return err
			}
			_ = os.Remove(target)
			if err := os.Link(linkTarget, target); err != nil {
				return err
			}
		case tar.TypeXHeader, tar.TypeXGlobalHeader, tar.TypeGNULongName, tar.TypeGNULongLink:
			// Metadata headers already applied by archive/tar.
		default:
			return fmt.Errorf("refused tar entry %q: unsupported entry type %q", hdr.Name, hdr.Typeflag)
		}
	}
}

func sanitizeTarPath(raw string) (string, error) {
	if raw == "" {
		return "", errors.New("refused tar entry with empty name")
	}
	if strings.HasPrefix(raw, "/") || strings.HasPrefix(raw, `\`) {
		return "", fmt.Errorf("refused tar entry %q: absolute path", raw)
	}
	trimmed := strings.TrimPrefix(raw, "./")
	trimmed = strings.TrimSuffix(trimmed, "/")
	if trimmed == "" || trimmed == "." {
		return ".", nil
	}
	for _, seg := range strings.Split(trimmed, "/") {
		if seg == ".." || strings.Contains(seg, `\`) {
			return "", fmt.Errorf("refused tar entry %q: path traversal", raw)
		}
	}
	clean := path.Clean(trimmed)
	if clean == ".." || strings.HasPrefix(clean, "../") || strings.HasPrefix(clean, "/") {
		return "", fmt.Errorf("refused tar entry %q: path traversal", raw)
	}
	return clean, nil
}

func isWithin(base, target string) bool {
	rel, err := filepath.Rel(base, target)
	if err != nil {
		return false
	}
	return rel == "." || (rel != ".." && !strings.HasPrefix(rel, ".."+string(os.PathSeparator)))
}
