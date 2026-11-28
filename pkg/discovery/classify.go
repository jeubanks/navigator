package discovery

import (
	"slices"
	"strings"

	"github.com/jeubanks/navigator/pkg/inventory"
	"github.com/jeubanks/navigator/pkg/topology"
)

// net-snmp's enterprise number: the agent of most Linux hosts.
const netSNMPEnterprise = "1.3.6.1.4.1.8072."

// MikroTik's enterprise number.
const mikrotikEnterprise = "1.3.6.1.4.1.14988."

// Classify guesses a host's platform from what it answered, strongest
// sign first, and names the platform only when nav has a module for it:
//
//   - RouterOS: an MNDP announcement, an SSH greeting of ROSSSH, a
//     sysDescr naming RouterOS or MikroTik's sysObjectID, or Winbox
//     (8291) open;
//   - Linux: a net-snmp agent with a Linux sysDescr, or an OpenSSH
//     greeting with no sign of Windows;
//   - generic SNMP switch or router: an agent that answered with
//     sysServices saying it bridges or routes;
//   - anything else is unknown and stays on the map only.
func Classify(h *Host) {
	ssh := h.SSHBanner
	descr := ""
	oid := ""
	if h.SNMP != nil {
		descr, oid = h.SNMP.Descr, h.SNMP.ObjectID
		h.Name = first(h.Name, h.SNMP.Name)
	}
	if h.MNDP != nil {
		h.Name = first(h.MNDP.Identity, h.Name)
		h.Model = first(h.Model, h.MNDP.Board)
		if f := strings.Fields(h.MNDP.Version); len(f) > 0 {
			h.Version = first(h.Version, f[0])
		}
	}
	if h.Name == "" && h.DNSName != "" {
		h.Name = shortName(h.DNSName)
	}
	ldescr := strings.ToLower(descr)
	open := func(p int) bool { return slices.Contains(h.OpenPorts, p) }
	switch {
	case h.MNDP != nil, strings.Contains(ssh, "ROSSSH"), strings.Contains(ldescr, "routeros"),
		strings.HasPrefix(oid, mikrotikEnterprise), open(8291):
		h.Platform, h.Kind, h.Vendor, h.OS = "routeros", inventory.KindSwitch, "MikroTik", "RouterOS"
		h.Role = topology.RoleSwitch
		h.Guess = routerosWhy(h, ssh, ldescr, oid)
		if h.Model == "" && descr != "" {
			// RouterOS sysDescr is "RouterOS CRS328-24P-4S+".
			if f := strings.Fields(descr); len(f) == 2 && strings.EqualFold(f[0], "RouterOS") {
				h.Model = f[1]
			}
		}
	case strings.HasPrefix(oid, netSNMPEnterprise) && strings.Contains(ldescr, "linux"):
		h.Platform, h.Kind, h.OS, h.Role = "linux", inventory.KindHost, "Linux", topology.RoleHost
		h.Guess = "net-snmp agent: " + trimTo(descr, 60)
		if h.SSHPort == 0 {
			h.Guess += " (no SSH answered)"
		}
	case h.SNMP != nil && h.SNMP.Services&(2|4) != 0:
		h.Platform, h.Kind = "snmp", inventory.KindSwitch
		h.Role = topology.RoleSwitch
		if h.SNMP.Services&2 == 0 {
			h.Role = topology.RoleRouter
		}
		h.Vendor = first(h.Vendor, vendorOf(descr))
		h.Guess = "SNMP agent that " + map[bool]string{true: "bridges", false: "routes"}[h.SNMP.Services&2 != 0] + ": " + trimTo(descr, 60)
	case strings.Contains(ssh, "OpenSSH") && !windowsLike(h) && !strings.Contains(ssh, "FreeBSD"):
		h.Platform, h.Kind, h.Role = "linux", inventory.KindHost, topology.RoleHost
		h.OS = osFromBanner(ssh)
		h.Guess = "OpenSSH greeting (likely Linux): " + ssh
	default:
		h.Role = topology.RoleUnknown
		switch {
		case h.SNMP != nil:
			h.Guess = "SNMP agent: " + trimTo(descr, 60)
			h.Vendor = first(h.Vendor, vendorOf(descr))
		case windowsLike(h):
			h.OS, h.Guess = "Windows", "likely Windows: open TCP "+joinInts(h.OpenPorts)
		case ssh != "":
			h.Guess = "SSH greeting: " + ssh
		case h.HTTP != "":
			h.Guess = "web server: " + h.HTTP
		case len(h.OpenPorts) > 0:
			h.Guess = "open TCP " + joinInts(h.OpenPorts)
		default:
			h.Guess = "answered " + strings.Join(h.Methods, ", ")
		}
	}
	if h.Gateway && h.Role != topology.RoleHost {
		h.Role = topology.RoleRouter
	}
	if h.Self {
		h.Guess = "this machine"
	}
}

func routerosWhy(h *Host, ssh, ldescr, oid string) string {
	var why []string
	if h.MNDP != nil {
		why = append(why, "MNDP")
	}
	if strings.Contains(ssh, "ROSSSH") {
		why = append(why, "ROSSSH greeting")
	}
	if strings.Contains(ldescr, "routeros") || strings.HasPrefix(oid, mikrotikEnterprise) {
		why = append(why, "SNMP sysDescr")
	}
	if slices.Contains(h.OpenPorts, 8291) {
		why = append(why, "Winbox port open")
	}
	return "RouterOS: " + strings.Join(why, ", ")
}

// windowsLike: RDP open, or SMB open with no SSH port (a NAS or a Linux
// host with Samba keeps SSH open).
func windowsLike(h *Host) bool {
	if strings.Contains(h.SSHBanner, "Windows") {
		return true
	}
	return slices.Contains(h.OpenPorts, 3389) || slices.Contains(h.OpenPorts, 445) && !slices.Contains(h.OpenPorts, 22)
}

// osFromBanner names a distribution that puts itself in the OpenSSH
// greeting ("SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13").
func osFromBanner(b string) string {
	for _, d := range []string{"Ubuntu", "Debian", "Raspbian", "FreeBSD"} {
		if strings.Contains(b, d) {
			return d
		}
	}
	return "Linux"
}

func vendorOf(descr string) string {
	f := strings.Fields(descr)
	if len(f) == 0 {
		return ""
	}
	return strings.Trim(f[0], ",;:")
}

func shortName(dns string) string {
	name, _, _ := strings.Cut(dns, ".")
	return name
}

func trimTo(s string, n int) string {
	if len(s) > n {
		return s[:n] + "…"
	}
	return s
}
