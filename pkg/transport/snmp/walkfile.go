package snmp

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"
)

// Walk files hold recorded SNMP answers, one variable per line:
//
//	.1.3.6.1.2.1.1.5.0 octets "Switch1"
//	.1.3.6.1.2.1.2.2.1.8.1 integer 1
//	.1.3.6.1.2.1.1.3.0 timeticks 123456
//
// Octet strings are Go-quoted, so binary values (MACs, bitmaps) survive.
// Blank lines and lines starting with # are ignored.

// FormatPDU writes p as one walk file line, without a newline.
func FormatPDU(p PDU) string {
	var v string
	switch p.Type {
	case OctetString, Opaque:
		v = strconv.Quote(string(p.Bytes))
	case OID, IPAddress:
		v = p.Text
	case Integer:
		v = strconv.FormatInt(p.Int, 10)
	case Counter32, Gauge32, TimeTicks, Counter64:
		v = strconv.FormatUint(p.Uint, 10)
	default:
		return p.OID + " " + string(p.Type)
	}
	return p.OID + " " + string(p.Type) + " " + v
}

// ParseWalk reads a walk file.
func ParseWalk(r io.Reader) ([]PDU, error) {
	var out []PDU
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64<<10), 1<<20)
	for n := 1; sc.Scan(); n++ {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		p, err := parseLine(line)
		if err != nil {
			return nil, fmt.Errorf("walk line %d: %w", n, err)
		}
		out = append(out, p)
	}
	return out, sc.Err()
}

func parseLine(line string) (PDU, error) {
	oid, rest, _ := strings.Cut(line, " ")
	typ, val, _ := strings.Cut(rest, " ")
	p := PDU{OID: oid, Type: Type(typ)}
	if !strings.HasPrefix(oid, ".") {
		return p, fmt.Errorf("OID %q has no leading dot", oid)
	}
	var err error
	switch p.Type {
	case OctetString, Opaque:
		var s string
		s, err = strconv.Unquote(val)
		p.Bytes = []byte(s)
	case OID, IPAddress:
		p.Text = val
	case Integer:
		p.Int, err = strconv.ParseInt(val, 10, 64)
	case Counter32, Gauge32, TimeTicks, Counter64:
		p.Uint, err = strconv.ParseUint(val, 10, 64)
	case Null, NoSuchObject, NoSuchInstance, EndOfMibView:
	default:
		return p, fmt.Errorf("unknown type %q", typ)
	}
	if err != nil {
		return p, fmt.Errorf("%s value %q: %w", typ, val, err)
	}
	return p, nil
}

// Static is a Client that answers from recorded PDUs, for tests and
// offline runs. It counts the requests a real agent would have seen.
type Static struct {
	pdus []PDU // sorted by OID
	// Gets and Walks record the OIDs and roots asked for.
	Gets, Walks []string
}

// NewStatic returns a Static client over pdus.
func NewStatic(pdus []PDU) *Static {
	s := &Static{pdus: slices.Clone(pdus)}
	slices.SortFunc(s.pdus, func(a, b PDU) int { return CompareOIDs(a.OID, b.OID) })
	return s
}

// Get implements Client.
func (s *Static) Get(_ context.Context, oids ...string) ([]PDU, error) {
	out := make([]PDU, 0, len(oids))
	for _, o := range oids {
		s.Gets = append(s.Gets, o)
		i, ok := slices.BinarySearchFunc(s.pdus, o, func(p PDU, o string) int { return CompareOIDs(p.OID, o) })
		if ok {
			out = append(out, s.pdus[i])
		} else {
			out = append(out, PDU{OID: o, Type: NoSuchObject})
		}
	}
	return out, nil
}

// Walk implements Client.
func (s *Static) Walk(ctx context.Context, root string, fn func(PDU) error) error {
	s.Walks = append(s.Walks, root)
	i, _ := slices.BinarySearchFunc(s.pdus, root, func(p PDU, o string) int { return CompareOIDs(p.OID, o) })
	for ; i < len(s.pdus); i++ {
		if err := ctx.Err(); err != nil {
			return err
		}
		p := s.pdus[i]
		if !Under(p.OID, root) {
			break
		}
		if p.OID == root {
			continue
		}
		if err := fn(p); err != nil {
			return err
		}
	}
	return nil
}

// Close implements Client.
func (*Static) Close() error { return nil }

// Under reports whether oid is root or inside root's subtree.
func Under(oid, root string) bool {
	root = strings.TrimSuffix(root, ".")
	return oid == root || strings.HasPrefix(oid, root+".")
}

// CompareOIDs orders OIDs numerically, sub-identifier by sub-identifier.
func CompareOIDs(a, b string) int {
	a, b = strings.TrimPrefix(a, "."), strings.TrimPrefix(b, ".")
	for {
		switch {
		case a == "" && b == "":
			return 0
		case a == "":
			return -1
		case b == "":
			return 1
		}
		var x, y string
		x, a, _ = strings.Cut(a, ".")
		y, b, _ = strings.Cut(b, ".")
		nx, _ := strconv.ParseUint(x, 10, 64)
		ny, _ := strconv.ParseUint(y, 10, 64)
		if nx != ny {
			if nx < ny {
				return -1
			}
			return 1
		}
	}
}
