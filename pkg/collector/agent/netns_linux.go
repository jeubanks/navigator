package agent

import (
	"encoding/binary"
	"fmt"
	"net/netip"
	"os"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"unsafe"

	"github.com/jeubanks/navigator/pkg/collector/protocol"
)

// nsHandle is a process's network namespace and root directory, opened
// before the sandbox (see Prepared).
type nsHandle struct {
	net, root int // file descriptors, -1 when not open
	inode     uint64
	err       string // why net is not open
}

// openNS opens pid's network namespace and root directory.
func openNS(fs FS, pid int) *nsHandle {
	h := &nsHandle{net: -1, root: -1}
	base := fs.path("/proc/" + strconv.Itoa(pid))
	fd, err := syscall.Open(base+"/ns/net", syscall.O_RDONLY|syscall.O_CLOEXEC, 0)
	if err != nil {
		h.err = "open namespace: " + err.Error()
	} else {
		h.net = fd
		var st syscall.Stat_t
		if syscall.Fstat(fd, &st) == nil {
			h.inode = st.Ino
		}
	}
	if r, err := openRoot(base + "/root"); err == nil {
		h.root = r
	}
	return h
}

func (h *nsHandle) close() {
	for _, fd := range []int{h.net, h.root} {
		if fd >= 0 {
			_ = syscall.Close(fd)
		}
	}
	h.net, h.root = -1, -1
}

// enterAndRead runs on a locked OS thread: it joins pid's network
// namespace (pid 0: stay in our own) and dumps it over netlink. h holds
// the handles Prepare opened; nil opens them now.
func enterAndRead(fs FS, pid int, h *nsHandle) protocol.Netns {
	var ns protocol.Netns
	if pid != 0 {
		if h == nil {
			h = openNS(fs, pid)
			defer h.close()
		}
		ns.Inode = h.inode
		if h.net < 0 {
			ns.Error = h.err
			return ns
		}
		_, _, errno := syscall.RawSyscall(sysSetns, uintptr(h.net), syscall.CLONE_NEWNET, 0)
		if errno != 0 {
			ns.Error = "setns: " + errno.Error()
			if errno == syscall.EPERM {
				ns.Error += " (needs root)"
			}
			return ns
		}
	} else if st, err := os.Stat(fs.path("/proc/self/ns/net")); err == nil {
		if s, ok := st.Sys().(*syscall.Stat_t); ok {
			ns.Inode = s.Ino
		}
	}
	links, err := dumpLinks()
	if err != nil {
		ns.Error = err.Error()
		return ns
	}
	names := map[int]string{}
	for _, l := range links {
		names[l.Index] = l.Name
	}
	addrs, err := dumpAddrs()
	if err == nil {
		for i := range links {
			links[i].Addrs = addrs[links[i].Index]
		}
	}
	ns.Interfaces = links
	if routes, err := dumpRoutes(names); err == nil {
		ns.Routes = routes
	}
	if pid == 0 {
		ns.DNS = readResolv(fs.path("/"), "etc/resolv.conf")
	} else if h.root >= 0 {
		ns.DNS = readResolvAt(h.root, "etc/resolv.conf")
	}
	return ns
}

func dump(typ, family int) ([]syscall.NetlinkMessage, error) {
	b, err := syscall.NetlinkRIB(typ, family)
	if err != nil {
		return nil, fmt.Errorf("netlink: %w", err)
	}
	return syscall.ParseNetlinkMessage(b)
}

const (
	iflaInfoKind = 1 // IFLA_INFO_KIND inside IFLA_LINKINFO
)

func dumpLinks() ([]protocol.Interface, error) {
	msgs, err := dump(syscall.RTM_GETLINK, syscall.AF_UNSPEC)
	if err != nil {
		return nil, err
	}
	var out []protocol.Interface
	for _, m := range msgs {
		if m.Header.Type != syscall.RTM_NEWLINK || len(m.Data) < syscall.SizeofIfInfomsg {
			continue
		}
		info := (*syscall.IfInfomsg)(unsafe.Pointer(&m.Data[0]))
		ifc := protocol.Interface{Index: int(info.Index), Up: info.Flags&syscall.IFF_UP != 0}
		attrs, err := syscall.ParseNetlinkRouteAttr(&m)
		if err != nil {
			continue
		}
		for _, a := range attrs {
			switch a.Attr.Type {
			case syscall.IFLA_IFNAME:
				ifc.Name = strings.TrimRight(string(a.Value), "\x00")
			case syscall.IFLA_MTU:
				if len(a.Value) >= 4 {
					ifc.MTU = int(binary.NativeEndian.Uint32(a.Value))
				}
			case syscall.IFLA_LINK:
				if len(a.Value) >= 4 {
					ifc.Link = int(binary.NativeEndian.Uint32(a.Value))
				}
			case syscall.IFLA_MASTER:
				if len(a.Value) >= 4 {
					ifc.Master = int(binary.NativeEndian.Uint32(a.Value))
				}
			case syscall.IFLA_LINKINFO:
				ifc.Kind = linkKind(a.Value)
			}
		}
		if ifc.Link == ifc.Index {
			ifc.Link = 0
		}
		out = append(out, ifc)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Index < out[j].Index })
	return out, nil
}

// linkKind finds IFLA_INFO_KIND in a nested IFLA_LINKINFO attribute.
func linkKind(b []byte) string {
	for len(b) >= 4 {
		l := int(binary.NativeEndian.Uint16(b[0:2]))
		t := binary.NativeEndian.Uint16(b[2:4]) &^ (1 << 15) // NLA_F_NESTED
		if l < 4 || l > len(b) {
			return ""
		}
		if t == iflaInfoKind {
			return strings.TrimRight(string(b[4:l]), "\x00")
		}
		next := (l + 3) &^ 3
		if next > len(b) {
			return ""
		}
		b = b[next:]
	}
	return ""
}

func dumpAddrs() (map[int][]string, error) {
	msgs, err := dump(syscall.RTM_GETADDR, syscall.AF_UNSPEC)
	if err != nil {
		return nil, err
	}
	out := map[int][]string{}
	for _, m := range msgs {
		if m.Header.Type != syscall.RTM_NEWADDR || len(m.Data) < syscall.SizeofIfAddrmsg {
			continue
		}
		am := (*syscall.IfAddrmsg)(unsafe.Pointer(&m.Data[0]))
		attrs, err := syscall.ParseNetlinkRouteAttr(&m)
		if err != nil {
			continue
		}
		var addr []byte
		for _, a := range attrs {
			// IFA_LOCAL is the interface's own address on point-to-point
			// links; IFA_ADDRESS otherwise.
			if a.Attr.Type == syscall.IFA_LOCAL || a.Attr.Type == syscall.IFA_ADDRESS && addr == nil {
				addr = a.Value
			}
		}
		ip, ok := netip.AddrFromSlice(addr)
		if !ok {
			continue
		}
		p := netip.PrefixFrom(ip.Unmap(), int(am.Prefixlen))
		out[int(am.Index)] = append(out[int(am.Index)], p.String())
	}
	return out, nil
}

func dumpRoutes(names map[int]string) ([]protocol.Route, error) {
	msgs, err := dump(syscall.RTM_GETROUTE, syscall.AF_INET)
	if err != nil {
		return nil, err
	}
	var out []protocol.Route
	for _, m := range msgs {
		if m.Header.Type != syscall.RTM_NEWROUTE || len(m.Data) < syscall.SizeofRtMsg {
			continue
		}
		rm := (*syscall.RtMsg)(unsafe.Pointer(&m.Data[0]))
		attrs, err := syscall.ParseNetlinkRouteAttr(&m)
		if err != nil {
			continue
		}
		table := uint32(rm.Table)
		r := protocol.Route{Dst: "default"}
		var dst []byte
		for _, a := range attrs {
			switch a.Attr.Type {
			case syscall.RTA_TABLE:
				if len(a.Value) >= 4 {
					table = binary.NativeEndian.Uint32(a.Value)
				}
			case syscall.RTA_DST:
				dst = a.Value
			case syscall.RTA_GATEWAY:
				if ip, ok := netip.AddrFromSlice(a.Value); ok {
					r.Gateway = ip.String()
				}
			case syscall.RTA_OIF:
				if len(a.Value) >= 4 {
					r.Dev = names[int(binary.NativeEndian.Uint32(a.Value))]
				}
			}
		}
		if table != syscall.RT_TABLE_MAIN || rm.Type != syscall.RTN_UNICAST {
			continue
		}
		if ip, ok := netip.AddrFromSlice(dst); ok {
			r.Dst = netip.PrefixFrom(ip, int(rm.Dst_len)).String()
		}
		out = append(out, r)
	}
	return out, nil
}
