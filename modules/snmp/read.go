package snmp

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/jeubanks/navigator/pkg/transport/snmp"
)

// navNow is nav's clock; tests replace it.
var navNow = time.Now

// snapshot is everything read from one agent: the scalars, and each
// walked column as rows keyed by index (the OID suffix after the column).
type snapshot struct {
	via string
	// clockBefore and clockAfter are nav's clock around the GET of the
	// time scalars (hrSystemDate), to compare the agent's clock with nav's.
	clockBefore, clockAfter time.Time

	scalars     map[string]snmp.PDU
	cols        map[string][]row
	unavailable map[string]string
}

type row struct {
	index string // without a leading dot: "1", "0.25.1", "10.0.10.2"
	snmp.PDU
}

func (s *snapshot) scalar(oid string) (snmp.PDU, bool) {
	p, ok := s.scalars[oid]
	return p, ok && !p.Missing()
}

func (s *snapshot) str(oid string) string {
	p, _ := s.scalar(oid)
	return strings.TrimSpace(p.String())
}

func (s *snapshot) num(oid string) int64 {
	p, _ := s.scalar(oid)
	return p.Number()
}

// column returns a column's rows in walk order.
func (s *snapshot) column(col string) []row { return s.cols[col] }

// byIndex returns a column as a map from index to value.
func (s *snapshot) byIndex(col string) map[string]snmp.PDU {
	rs := s.cols[col]
	m := make(map[string]snmp.PDU, len(rs))
	for _, r := range rs {
		m[r.index] = r.PDU
	}
	return m
}

// has reports whether the agent returned any row of col.
func (s *snapshot) has(col string) bool { return len(s.cols[col]) > 0 }

// errTooMany stops a walk at the row limit.
var errTooMany = errors.New("too many rows")

// readLimits bound what one poll may read.
type readLimits struct {
	maxRows   int // per column
	maxRoutes int // route table rows, from the route count scalars
}

// read polls the agent one request at a time, so a production switch sees
// a light, steady load. The system group must answer; everything else is
// best effort, and tables the agent lacks are skipped after one request.
func read(ctx context.Context, c snmp.Client, via string, lim readLimits) (*snapshot, error) {
	s := &snapshot{via: via, scalars: map[string]snmp.PDU{}, cols: map[string][]row{}, unavailable: map[string]string{}}
	if err := s.get(ctx, c, scalars); err != nil {
		return nil, err
	}
	if _, ok := s.scalar(oSysObjectID); !ok {
		if _, ok := s.scalar(oSysName); !ok {
			return nil, errors.New("snmp: the agent returned no system group (sysName, sysObjectID)")
		}
	}
	// The clock and NTP state on their own, timed, so the round trip that
	// bounds the clock reading is one small request.
	before := navNow()
	err := s.get(ctx, c, timeScalars)
	s.clockBefore, s.clockAfter = before, navNow()
	if err != nil {
		s.unavailable["time scalars"] = err.Error()
	}
	ent := enterprise(s.str(oSysObjectID))
	if extra := vendorScalars[ent]; len(extra) > 0 {
		if err := s.get(ctx, c, extra); err != nil {
			s.unavailable["vendor scalars"] = err.Error()
		}
	}
	routes := max(s.num(oInetCidrRouteNumber), s.num(oIPCidrRouteNumber))
	for _, t := range tables {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if t.vendor != 0 && t.vendor != ent {
			continue
		}
		if t.routes {
			if routes > int64(lim.maxRoutes) {
				s.unavailable[t.name] = fmt.Sprintf("left out: %d routes is over vars.max_routes %d", routes, lim.maxRoutes)
				continue
			}
			if t.name == "ipCidrRouteTable" && s.has(cInetCidrRouteIfIndex) {
				continue // the newer table already has every route
			}
		}
		for i, col := range t.cols {
			n, err := s.walk(ctx, c, col, lim.maxRows)
			if err != nil {
				if ctx.Err() != nil {
					return nil, ctx.Err()
				}
				s.unavailable[t.name] = err.Error()
				break
			}
			if i == 0 && n == 0 {
				break // the agent does not have this table
			}
		}
	}
	return s, nil
}

func (s *snapshot) get(ctx context.Context, c snmp.Client, oids []string) error {
	ps, err := c.Get(ctx, oids...)
	if err != nil {
		return err
	}
	for _, p := range ps {
		s.scalars[p.OID] = p
	}
	return nil
}

func (s *snapshot) walk(ctx context.Context, c snmp.Client, col string, maxRows int) (int, error) {
	n := 0
	err := c.Walk(ctx, col, func(p snmp.PDU) error {
		if !strings.HasPrefix(p.OID, col+".") {
			return nil
		}
		if n >= maxRows {
			return errTooMany
		}
		n++
		s.cols[col] = append(s.cols[col], row{index: p.OID[len(col)+1:], PDU: p})
		return nil
	})
	if errors.Is(err, errTooMany) {
		s.unavailable[col] = fmt.Sprintf("stopped at vars.snmp_max_rows %d rows", maxRows)
		return n, nil
	}
	return n, err
}

// enterprise returns the private enterprise number in a sysObjectID
// (.1.3.6.1.4.1.<n>...), or 0.
func enterprise(oid string) int {
	const prefix = ".1.3.6.1.4.1."
	if !strings.HasPrefix(oid, prefix) {
		return 0
	}
	arc, _, _ := strings.Cut(oid[len(prefix):], ".")
	n, _ := strconv.Atoi(arc)
	return n
}

// arcs splits an index into its sub-identifiers. Non-numeric arcs (never
// sent by a sane agent) end the list.
func arcs(index string) []int {
	if index == "" {
		return nil
	}
	parts := strings.Split(index, ".")
	out := make([]int, 0, len(parts))
	for _, p := range parts {
		n, err := strconv.Atoi(p)
		if err != nil {
			break
		}
		out = append(out, n)
	}
	return out
}
