package agent

import (
	"errors"
	"io"
	"strings"
	"time"
	"unsafe"

	"github.com/jeubanks/navigator/pkg/collector/protocol"
)

const probeBlock = 1 << 20 // 1 MiB reads

// alignedBuffer returns a block-sized buffer aligned to 4096 bytes, which
// O_DIRECT needs.
func alignedBuffer() []byte {
	raw := make([]byte, probeBlock+4096)
	off := 0
	if r := int(uintptr(unsafe.Pointer(&raw[0])) & 4095); r != 0 {
		off = 4096 - r
	}
	return raw[off : off+probeBlock]
}

// readProbe times a read-only pass over each file, up to mb MiB, each on
// its own goroutine so a hung mount cannot hold up the answer.
func readProbe(paths []string, mb, timeoutMS int) protocol.ReadProbeResult {
	if mb <= 0 {
		mb = 64
	}
	mb = min(mb, 1024)
	if timeoutMS <= 0 {
		timeoutMS = 30000
	}
	out := protocol.ReadProbeResult{}
	type answer struct {
		path string
		r    protocol.ReadProbe
	}
	ch := make(chan answer, len(paths))
	n := 0
	for _, p := range paths {
		if !strings.HasPrefix(p, "/") {
			out[p] = protocol.ReadProbe{Error: "not an absolute path"}
			continue
		}
		n++
		go func() { ch <- answer{p, readOne(p, int64(mb)<<20)} }()
	}
	deadline := time.After(time.Duration(timeoutMS) * time.Millisecond)
	for range n {
		select {
		case a := <-ch:
			out[a.path] = a.r
		case <-deadline:
			for _, p := range paths {
				if _, ok := out[p]; !ok {
					out[p] = protocol.ReadProbe{Hung: true, MS: int64(timeoutMS), Error: "no answer within the timeout"}
				}
			}
			return out
		}
	}
	return out
}

func readOne(path string, limit int64) protocol.ReadProbe {
	var r protocol.ReadProbe
	f, direct, err := openDirect(path)
	if err != nil {
		r.Error = err.Error()
		return r
	}
	defer func() { _ = f.Close() }()
	if st, err := f.Stat(); err != nil || !st.Mode().IsRegular() {
		r.Error = "not a regular file"
		return r
	}
	r.Direct = direct
	buf := alignedBuffer()
	start := time.Now()
	for r.Bytes < limit {
		n, err := f.Read(buf)
		r.Bytes += int64(n)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			r.Error = err.Error()
			break
		}
	}
	r.MS = time.Since(start).Milliseconds()
	if secs := time.Since(start).Seconds(); secs > 0 {
		r.MiBps = float64(r.Bytes) / (1 << 20) / secs
	}
	r.OK = r.Error == "" && r.Bytes > 0
	if r.Bytes == 0 && r.Error == "" {
		r.Error = "the file is empty"
	}
	return r
}
