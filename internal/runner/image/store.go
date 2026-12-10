package image

import (
	"archive/tar"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"sync"

	"github.com/google/go-containerregistry/pkg/crane"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/empty"
	"github.com/google/go-containerregistry/pkg/v1/layout"
	"github.com/google/go-containerregistry/pkg/v1/mutate"
	"github.com/google/go-containerregistry/pkg/v1/types"
)

// Config configures the node-local XFS OCI-to-ext4 image store.
type Config struct {
	DataDir        string
	FirecrackerVer string
	KernelPath     string
	BuilderRootfs  string
	JailerUID      uint32
	JailerGID      uint32
	BuilderMemMiB  int
	BuilderVCPUs   int
}

// Store pulls OCI images, verifies digests on the host, and converts untrusted
// layers to ext4 disks inside a throwaway network-less jailed builder microVM.
type Store struct {
	cfg     Config
	mu      sync.Mutex
	inFlght map[string]*sync.Mutex
}

// NewStore constructs an image Store backed by cfg.DataDir/images.
func NewStore(cfg Config) *Store {
	if cfg.BuilderMemMiB <= 0 {
		cfg.BuilderMemMiB = 1024
	}
	if cfg.BuilderVCPUs <= 0 {
		cfg.BuilderVCPUs = 2
	}
	if cfg.JailerUID == 0 {
		cfg.JailerUID = 10001
	}
	if cfg.JailerGID == 0 {
		cfg.JailerGID = 10001
	}
	return &Store{
		cfg:     cfg,
		inFlght: make(map[string]*sync.Mutex),
	}
}

func (s *Store) digestLock(hex string) *sync.Mutex {
	s.mu.Lock()
	defer s.mu.Unlock()
	m, ok := s.inFlght[hex]
	if !ok {
		m = &sync.Mutex{}
		s.inFlght[hex] = m
	}
	return m
}

func (s *Store) imagesDir() string {
	return filepath.Join(s.cfg.DataDir, "images")
}

// EnsureImage pulls a Linux OCI image matching this host's architecture
// (amd64 or arm64) and returns its cached ext4 Entry, converting it inside a
// confined builder microVM on cache miss.
func (s *Store) EnsureImage(ctx context.Context, ref string) (Entry, error) {
	img, err := crane.Pull(ref,
		crane.WithContext(ctx),
		crane.WithPlatform(&v1.Platform{OS: "linux", Architecture: runtime.GOARCH}),
	)
	if err != nil {
		return Entry{}, fmt.Errorf("pull oci image %q: %w", ref, err)
	}
	return s.EnsureV1Image(ctx, img)
}

// EnsureV1Image converts and caches any verified v1.Image (registry or local).
func (s *Store) EnsureV1Image(ctx context.Context, img v1.Image) (Entry, error) {
	d, err := img.Digest()
	if err != nil {
		return Entry{}, fmt.Errorf("read image digest: %w", err)
	}
	hex, err := DigestHex(d.String())
	if err != nil {
		return Entry{}, err
	}

	lk := s.digestLock(hex)
	lk.Lock()
	defer lk.Unlock()

	ext4Path := filepath.Join(s.imagesDir(), hex+".ext4")
	metaPath := filepath.Join(s.imagesDir(), hex+".meta.json")
	if entry, ok := loadCached(ext4Path, metaPath); ok {
		return entry, nil
	}

	cf, err := img.ConfigFile()
	if err != nil {
		return Entry{}, fmt.Errorf("read image config: %w", err)
	}
	meta := Meta{
		Digest:     d.String(),
		Entrypoint: cf.Config.Entrypoint,
		Cmd:        cf.Config.Cmd,
		Env:        cf.Config.Env,
		User:       cf.Config.User,
		WorkingDir: cf.Config.WorkingDir,
	}

	if err := os.MkdirAll(s.imagesDir(), 0o755); err != nil {
		return Entry{}, fmt.Errorf("mkdir images dir: %w", err)
	}

	// Write verified OCI layout (blobs only, zero tarball extraction on host)
	// and pack it into a flat tar stream for the builder microVM's /dev/vdb.
	tmpDir, err := os.MkdirTemp(s.imagesDir(), ".layout-"+hex[:12]+"-")
	if err != nil {
		return Entry{}, fmt.Errorf("mktemp layout dir: %w", err)
	}
	defer func() { _ = os.RemoveAll(tmpDir) }()

	lp, err := layout.Write(tmpDir, empty.Index)
	if err != nil {
		return Entry{}, fmt.Errorf("init oci layout: %w", err)
	}
	// Normalize Docker Schema 2 manifest, config, and layer media types to OCI
	// so umoci accepts every registry image (cache key stays the original digest).
	ociImg, err := normalizeImageToOCI(img)
	if err != nil {
		return Entry{}, fmt.Errorf("normalize image to OCI: %w", err)
	}
	if err := lp.AppendImage(ociImg, layout.WithAnnotations(map[string]string{
		"org.opencontainers.image.ref.name": "target",
	})); err != nil {
		return Entry{}, fmt.Errorf("write oci layout blobs: %w", err)
	}

	inFile, err := os.CreateTemp(s.imagesDir(), ".in-"+hex[:12]+"-*.tar")
	if err != nil {
		return Entry{}, fmt.Errorf("create temp input tar: %w", err)
	}
	inputTar := inFile.Name()
	_ = inFile.Close()
	defer func() { _ = os.Remove(inputTar) }()
	tarBytes, err := packDirToTar(tmpDir, inputTar)
	if err != nil {
		return Entry{}, fmt.Errorf("pack oci layout tar: %w", err)
	}

	if err := s.runBuilderVM(ctx, hex, inputTar, tarBytes, ext4Path); err != nil {
		return Entry{}, err
	}

	metaBytes, err := json.MarshalIndent(meta, "", "  ")
	if err != nil {
		return Entry{}, fmt.Errorf("marshal image meta: %w", err)
	}
	metaTmp := metaPath + ".tmp"
	if err := os.WriteFile(metaTmp, metaBytes, 0o644); err != nil {
		return Entry{}, fmt.Errorf("write image meta: %w", err)
	}
	if err := os.Rename(metaTmp, metaPath); err != nil {
		_ = os.Remove(metaTmp)
		return Entry{}, fmt.Errorf("commit image meta: %w", err)
	}
	return Entry{
		Digest:   meta.Digest,
		Ext4Path: ext4Path,
		MetaPath: metaPath,
		Meta:     meta,
	}, nil
}

func normalizeImageToOCI(img v1.Image) (v1.Image, error) {
	mt, err := img.MediaType()
	if err != nil {
		return nil, err
	}
	layers, err := img.Layers()
	if err != nil {
		return nil, err
	}
	needsNorm := mt != types.OCIManifestSchema1
	if !needsNorm {
		for _, l := range layers {
			lmt, lerr := l.MediaType()
			if lerr != nil {
				return nil, lerr
			}
			if !lmt.IsLayer() || lmt == types.DockerLayer || lmt == types.DockerUncompressedLayer {
				needsNorm = true
				break
			}
		}
	}
	if !needsNorm {
		return img, nil
	}

	base := mutate.MediaType(empty.Image, types.OCIManifestSchema1)
	base = mutate.ConfigMediaType(base, types.OCIConfigJSON)
	if cf, err := img.ConfigFile(); err == nil && cf != nil {
		cfCopy := cf.DeepCopy()
		cfCopy.RootFS.DiffIDs = nil
		if withCfg, cerr := mutate.ConfigFile(base, cfCopy); cerr == nil {
			base = withCfg
		}
	}
	adds := make([]mutate.Addendum, 0, len(layers))
	for _, l := range layers {
		lmt, err := l.MediaType()
		if err != nil {
			return nil, err
		}
		targetMT := types.OCILayer
		if lmt == types.DockerUncompressedLayer || lmt == types.OCIUncompressedLayer {
			targetMT = types.OCIUncompressedLayer
		}
		adds = append(adds, mutate.Addendum{
			Layer:     l,
			MediaType: targetMT,
		})
	}
	return mutate.Append(base, adds...)
}

func loadCached(ext4Path, metaPath string) (Entry, bool) {
	if _, err := os.Stat(ext4Path); err != nil {
		return Entry{}, false
	}
	b, err := os.ReadFile(metaPath)
	if err != nil {
		return Entry{}, false
	}
	var m Meta
	if err := json.Unmarshal(b, &m); err != nil || m.Digest == "" {
		return Entry{}, false
	}
	return Entry{
		Digest:   m.Digest,
		Ext4Path: ext4Path,
		MetaPath: metaPath,
		Meta:     m,
	}, true
}

// packDirToTar archives dir into outPath padded to a 4096-byte boundary so it
// can be attached directly as a read-only virtio-block device (/dev/vdb).
func packDirToTar(dir, outPath string) (int64, error) {
	f, err := os.OpenFile(outPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return 0, err
	}
	tw := tar.NewWriter(f)
	walkErr := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(dir, p)
		if err != nil || rel == "." {
			return err
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		hdr, err := tar.FileInfoHeader(info, "")
		if err != nil {
			return err
		}
		hdr.Name = filepath.ToSlash(rel)
		if err := tw.WriteHeader(hdr); err != nil {
			return err
		}
		if d.IsDir() {
			return nil
		}
		src, err := os.Open(p)
		if err != nil {
			return err
		}
		_, copyErr := io.Copy(tw, src)
		_ = src.Close()
		return copyErr
	})
	closeTarErr := tw.Close()
	if walkErr != nil {
		_ = f.Close()
		return 0, walkErr
	}
	if closeTarErr != nil {
		_ = f.Close()
		return 0, closeTarErr
	}
	st, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return 0, err
	}
	// Pad to 4 KiB sector boundary for virtio-blk.
	size := st.Size()
	if rem := size % 4096; rem != 0 {
		size += 4096 - rem
		if err := f.Truncate(size); err != nil {
			_ = f.Close()
			return 0, err
		}
	}
	if err := f.Close(); err != nil {
		return 0, err
	}
	return size, nil
}
