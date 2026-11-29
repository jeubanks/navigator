package mikrotik

import (
	"context"
	"testing"
	"time"
)

// loadSource answers /system/resource with one cpu-load per call.
type loadSource struct {
	loads []string
	calls int
}

func (l *loadSource) get(_ context.Context, path string) ([]record, error) {
	if path != pResource {
		return nil, errNotFound
	}
	v := l.loads[min(l.calls, len(l.loads)-1)]
	l.calls++
	return []record{{"cpu-load": v}}, nil
}

func (*loadSource) name() string { return "ssh" }

func TestRecheckCPU(t *testing.T) {
	defer func(d time.Duration) { cpuRecheckDelay = d }(cpuRecheckDelay)
	cpuRecheckDelay = time.Millisecond
	for _, tc := range []struct {
		name  string
		loads []string
		want  int
		calls int
	}{
		{"low is read once", []string{"6"}, 6, 1},
		{"a spike from nav's own reads", []string{"98", "6"}, 6, 2},
		{"really busy stays busy", []string{"97", "99"}, 97, 2},
	} {
		src := &loadSource{loads: tc.loads}
		first, _ := src.get(context.Background(), pResource)
		s := &snapshot{data: map[string][]record{pResource: first}}
		recheckCPU(context.Background(), src, s)
		if got := s.data[pResource][0].int("cpu-load"); got != tc.want || src.calls != tc.calls {
			t.Errorf("%s: cpu-load %d after %d reads, want %d after %d", tc.name, got, src.calls, tc.want, tc.calls)
		}
	}
}
