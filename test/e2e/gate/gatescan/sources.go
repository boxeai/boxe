package gatescan

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
)

const chunkSize = 16 << 20

type job struct {
	data  []byte
	limit int
	area  string
	where func(int) string
}

// Pool runs Engine.Chunk on several goroutines.
type Pool struct {
	e    *Engine
	jobs chan job
	wg   sync.WaitGroup
}

// NewPool starts one worker per CPU.
func NewPool(e *Engine) *Pool {
	p := &Pool{e: e, jobs: make(chan job, 2)}
	for i := 0; i < runtime.NumCPU(); i++ {
		p.wg.Add(1)
		go func() {
			defer p.wg.Done()
			for j := range p.jobs {
				p.e.Chunk(j.data, j.limit, j.area, j.where)
			}
		}()
	}
	return p
}

// Close waits for all queued chunks.
func (p *Pool) Close() {
	close(p.jobs)
	p.wg.Wait()
}

// stream scans [start, end) of r in overlapping chunks. It returns the bytes
// read. A read error ends the stream (and is returned) after what was read.
func (p *Pool) stream(r io.ReaderAt, start, end int64, area string, where func(off int64) string) (int64, error) {
	var total int64
	for off := start; off < end; off += chunkSize {
		n := min(int64(chunkSize+Overlap), end-off)
		buf := make([]byte, n)
		got, err := r.ReadAt(buf, off)
		if got > 0 {
			total += min(int64(got), chunkSize)
			limit := got
			if got == int(n) && off+chunkSize < end {
				limit = chunkSize
			}
			base := off
			p.jobs <- job{data: buf[:got], limit: limit, area: area, where: func(i int) string { return where(base + int64(i)) }}
		}
		if err != nil && !errors.Is(err, io.EOF) {
			return total, err
		}
		if got < int(n) {
			return total, nil
		}
	}
	return total, nil
}

// Bytes scans an in-memory buffer (environments, command lines).
func (p *Pool) Bytes(b []byte, area string, where func(off int64) string) {
	p.jobs <- job{data: b, limit: len(b), area: area, where: func(i int) string { return where(int64(i)) }}
}

const (
	seekData = 3 // SEEK_DATA on Linux
	seekHole = 4 // SEEK_HOLE on Linux
)

// Files scans every regular file under root once (by device and inode),
// skipping the excluded paths and everything below them. Sparse files are
// read by their data extents only.
func (p *Pool) Files(root string, exclude []string) {
	seen := map[[2]uint64]bool{}
	skip := map[string]bool{}
	for _, x := range exclude {
		skip[filepath.Clean(x)] = true
	}
	_ = filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			p.e.Error(fmt.Errorf("walk %s: %w", path, err))
			return nil
		}
		if skip[path] {
			if d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if !d.Type().IsRegular() {
			return nil
		}
		info, err := d.Info()
		if err != nil {
			return nil //nolint:nilerr // file vanished during live filesystem scan; skip it
		}
		if st, ok := info.Sys().(*syscall.Stat_t); ok {
			k := [2]uint64{uint64(st.Dev), st.Ino} //nolint:unconvert // st.Dev is int32 on darwin, uint64 on linux
			if seen[k] {
				return nil
			}
			seen[k] = true
		}
		p.file(path, info.Size())
		return nil
	})
}

func (p *Pool) file(path string, size int64) {
	f, err := os.Open(path)
	if err != nil {
		p.e.Error(err)
		return
	}
	defer f.Close()
	p.e.mu.Lock()
	p.e.Stats.Files++
	p.e.mu.Unlock()
	where := func(off int64) string { return fmt.Sprintf("fs:%s@%d", path, off) }
	var read int64
	defer func() {
		p.e.mu.Lock()
		p.e.Stats.FileBytes += read
		p.e.mu.Unlock()
	}()
	for off := int64(0); off < size; {
		data, err := f.Seek(off, seekData)
		if err != nil {
			// No more data (ENXIO), or no SEEK_DATA: read the rest.
			if off == 0 && !errors.Is(err, syscall.ENXIO) {
				n, err := p.stream(f, 0, size, "fs", where)
				read += n
				if err != nil {
					p.e.Error(fmt.Errorf("%s: %w", path, err))
				}
			}
			return
		}
		hole, err := f.Seek(data, seekHole)
		if err != nil {
			hole = size
		}
		n, err := p.stream(f, data, hole, "fs", where)
		read += n
		if err != nil {
			p.e.Error(fmt.Errorf("%s: %w", path, err))
			return
		}
		off = hole
	}
}

// Procs scans every process in /proc except the excluded PIDs: its
// environment, command line and readable memory. With pids set, only those.
func (p *Pool) Procs(pids []int, exclude map[int]bool, withEnv bool) {
	if pids == nil {
		ents, _ := os.ReadDir("/proc")
		for _, e := range ents {
			if pid, err := strconv.Atoi(e.Name()); err == nil {
				pids = append(pids, pid)
			}
		}
	}
	for _, pid := range pids {
		if exclude[pid] {
			continue
		}
		comm, _ := os.ReadFile(fmt.Sprintf("/proc/%d/comm", pid))
		name := fmt.Sprintf("%d(%s)", pid, strings.TrimSpace(string(comm)))
		p.e.mu.Lock()
		p.e.Stats.Procs++
		p.e.mu.Unlock()
		if withEnv {
			for _, k := range []string{"environ", "cmdline"} {
				b, err := os.ReadFile(fmt.Sprintf("/proc/%d/%s", pid, k))
				if err != nil {
					p.e.Error(err)
					continue
				}
				area := "env"
				if k == "cmdline" {
					area = "cmdline"
				}
				p.e.mu.Lock()
				p.e.Stats.EnvBytes += int64(len(b))
				p.e.mu.Unlock()
				p.Bytes(b, area, func(off int64) string { return fmt.Sprintf("%s:%s@%d", area, name, off) })
			}
		}
		p.Mem(pid, name)
	}
}

// Region is one mapping of a process.
type Region struct {
	Start, End uint64
	Perms      string
	Path       string
}

// Maps reads /proc/<pid>/maps.
func Maps(pid int) ([]Region, error) {
	f, err := os.Open(fmt.Sprintf("/proc/%d/maps", pid))
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var out []Region
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		fl := strings.Fields(sc.Text())
		if len(fl) < 5 {
			continue
		}
		a, b, _ := strings.Cut(fl[0], "-")
		s, err1 := strconv.ParseUint(a, 16, 64)
		e, err2 := strconv.ParseUint(b, 16, 64)
		if err1 != nil || err2 != nil {
			continue
		}
		r := Region{Start: s, End: e, Perms: fl[1]}
		if len(fl) >= 6 {
			r.Path = strings.Join(fl[5:], " ")
		}
		out = append(out, r)
	}
	return out, sc.Err()
}

// Mem scans every readable mapping of pid through /proc/<pid>/mem.
func (p *Pool) Mem(pid int, name string) {
	regs, err := Maps(pid)
	if err != nil {
		p.e.Error(err)
		return
	}
	f, err := os.Open(fmt.Sprintf("/proc/%d/mem", pid))
	if err != nil {
		p.e.Error(err)
		return
	}
	defer f.Close()
	for _, r := range regs {
		if r.Perms[0] != 'r' || strings.HasPrefix(r.Path, "[vvar") || r.Path == "[vsyscall]" {
			continue
		}
		label := fmt.Sprintf("mem:%s %s %s", name, r.Perms, r.Path)
		n, err := p.stream(f, int64(r.Start), int64(r.End), "mem", func(off int64) string { return fmt.Sprintf("%s@%#x", label, off) })
		p.e.mu.Lock()
		p.e.Stats.MemBytes += n
		p.e.mu.Unlock()
		if err != nil {
			p.e.Error(fmt.Errorf("%s: %w", label, err))
		}
	}
}
