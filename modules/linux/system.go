package linux

import (
	"bytes"
	"encoding/json"
	"fmt"
	"slices"
	"sort"
	"strconv"
	"strings"
)

// System commands. All are read-only and run as the login user.
const (
	CmdOSRelease      = "cat /etc/os-release"
	CmdLscpu          = "LC_ALL=C lscpu"
	CmdVirt           = "systemd-detect-virt"
	CmdSELinux        = "getenforce"
	CmdTime           = "timedatectl show"
	CmdSystemState    = "systemctl is-system-running"
	CmdServices       = "systemctl list-units --type=service --all --no-legend --no-pager --plain"
	CmdServicesOnBoot = "systemctl list-unit-files --type=service --state=enabled --no-legend --no-pager"
	CmdBlockDevices   = "lsblk -J -b -o NAME,KNAME,PKNAME,TYPE,SIZE,ROTA,RO,MODEL,SERIAL,TRAN,FSTYPE,MOUNTPOINT"
	// -l: local file systems only. df calls statfs on every file system
	// it lists, and on an NFS or SMB mount whose server is gone that call
	// blocks in uninterruptible sleep: df hangs, cannot be killed, and stays
	// on the host. Network file systems are read without touching them
	// (see docs/network-storage.md).
	CmdDf          = "df -PT -B1 -l"
	CmdDfInodes    = "df -Pi -l"
	CmdMounts      = "cat /proc/mounts"
	CmdPasswd      = "getent passwd"
	CmdLoginDefs   = "grep -E '^(UID_MIN|UID_MAX)' /etc/login.defs"
	CmdAdminGroups = "getent group wheel sudo admin"
	CmdWho         = "who"

	// Package counts, chosen by OS family.
	// --nodigest --nosignature skips verifying every header, which takes
	// seconds on a large rpmdb and changes nothing about the count.
	CmdPackagesRPM    = "rpm -qa --nodigest --nosignature | wc -l"
	CmdPackagesDpkg   = "dpkg-query -W -f='${db:Status-Abbrev}\\n' | grep -c '^ii'"
	CmdPackagesPacman = "pacman -Qq | wc -l"
	CmdPackagesApk    = "apk info | wc -l"
)

// --- OS release ---

func parseOSRelease(s string) map[string]string {
	out := map[string]string{}
	for _, l := range lines(s) {
		k, v, ok := strings.Cut(strings.TrimSpace(l), "=")
		if !ok || strings.HasPrefix(k, "#") {
			continue
		}
		if len(v) >= 2 && v[0] == '"' && v[len(v)-1] == '"' {
			if u, err := strconv.Unquote(v); err == nil {
				v = u
			} else {
				v = v[1 : len(v)-1]
			}
		} else if len(v) >= 2 && v[0] == '\'' && v[len(v)-1] == '\'' {
			v = v[1 : len(v)-1]
		}
		out[k] = v
	}
	return out
}

// osFamily maps ID and ID_LIKE to a family: rhel, debian, suse, arch,
// alpine, or the ID itself.
func osFamily(rel map[string]string) string {
	ids := append([]string{rel["ID"]}, strings.Fields(rel["ID_LIKE"])...)
	for _, id := range ids {
		switch id {
		case "rhel", "centos", "fedora", "rocky", "almalinux", "ol", "amzn":
			return "rhel"
		case "debian", "ubuntu", "raspbian", "linuxmint", "pop":
			return "debian"
		case "suse", "opensuse", "sles", "opensuse-leap", "opensuse-tumbleweed":
			return "suse"
		case "arch", "manjaro":
			return "arch"
		case "alpine":
			return "alpine"
		}
	}
	return rel["ID"]
}

func osFacts(rel map[string]string) map[string]any {
	out := map[string]any{"family": osFamily(rel)}
	for k, key := range map[string]string{
		"ID": "id", "ID_LIKE": "id_like", "NAME": "name", "VERSION_ID": "version_id",
		"PRETTY_NAME": "pretty_name", "VERSION_CODENAME": "codename",
	} {
		if v := rel[k]; v != "" {
			out[key] = v
		}
	}
	return out
}

func packageCommand(family string) string {
	switch family {
	case "rhel", "suse":
		return CmdPackagesRPM
	case "debian":
		return CmdPackagesDpkg
	case "arch":
		return CmdPackagesPacman
	case "alpine":
		return CmdPackagesApk
	}
	return ""
}

func packageManager(cmd string) string {
	return strings.Fields(cmd)[0]
}

// parseCount reads the count printed by a "... | wc -l" or "grep -c"
// pipeline. A pipeline hides the first command's exit code, so a zero
// count with errors on stderr means the package tool is missing or failed.
func parseCount(o output, cmd string) (int, error) {
	if o.err != nil {
		return 0, fmt.Errorf("%s: %w", cmd, o.err)
	}
	n, err := strconv.Atoi(strings.TrimSpace(o.stdout))
	if err != nil {
		return 0, fmt.Errorf("%s: unexpected output %q", cmd, firstLine(o.stdout))
	}
	if n == 0 && strings.TrimSpace(o.stderr) != "" {
		return 0, fmt.Errorf("%s: %s", cmd, firstLine(o.stderr))
	}
	return n, nil
}

// --- CPU, virtualization, time ---

func parseLscpu(s string) map[string]any {
	kv := map[string]string{}
	for _, l := range lines(s) {
		k, v, ok := strings.Cut(l, ":")
		if !ok {
			continue
		}
		k = strings.TrimSpace(k)
		if _, seen := kv[k]; !seen {
			kv[k] = strings.TrimSpace(v)
		}
	}
	out := map[string]any{}
	for k, key := range map[string]string{
		"Model name": "model", "Architecture": "architecture", "Vendor ID": "vendor",
		"Hypervisor vendor": "hypervisor", "Virtualization": "virtualization_extensions",
	} {
		if v := kv[k]; v != "" {
			out[key] = v
		}
	}
	for k, key := range map[string]string{
		"Socket(s)": "sockets", "Core(s) per socket": "cores_per_socket",
		"Thread(s) per core": "threads_per_core", "NUMA node(s)": "numa_nodes",
	} {
		if n, err := strconv.Atoi(kv[k]); err == nil {
			out[key] = n
		}
	}
	return out
}

// parseKeyValues reads KEY=VALUE lines, as printed by timedatectl show.
func parseKeyValues(s string) map[string]string {
	out := map[string]string{}
	for _, l := range lines(s) {
		if k, v, ok := strings.Cut(l, "="); ok {
			out[strings.TrimSpace(k)] = strings.TrimSpace(v)
		}
	}
	return out
}

func timeFacts(kv map[string]string) map[string]any {
	out := map[string]any{}
	if v := kv["Timezone"]; v != "" {
		out["timezone"] = v
	}
	if v, ok := kv["NTP"]; ok {
		out["ntp_enabled"] = v == "yes"
	}
	if v, ok := kv["NTPSynchronized"]; ok {
		out["ntp_synchronized"] = v == "yes"
	}
	return out
}

// --- Services ---

func parseServices(units, enabled string) map[string]any {
	var total, active, running int
	failed := []string{}
	runningNames := []string{}
	for _, l := range lines(units) {
		f := strings.Fields(l)
		// Some systemd versions mark failed or missing units with a bullet.
		if len(f) > 0 && (f[0] == "●" || f[0] == "*") {
			f = f[1:]
		}
		if len(f) < 4 {
			continue
		}
		name, load, act, sub := f[0], f[1], f[2], f[3]
		if load != "loaded" {
			continue
		}
		total++
		if act == "active" {
			active++
		}
		if sub == "running" {
			running++
			runningNames = append(runningNames, strings.TrimSuffix(name, ".service"))
		}
		if act == "failed" {
			failed = append(failed, strings.TrimSuffix(name, ".service"))
		}
	}
	onBoot := 0
	for _, l := range lines(enabled) {
		if f := strings.Fields(l); len(f) >= 2 && f[1] == "enabled" {
			onBoot++
		}
	}
	return map[string]any{
		"loaded":        total,
		"active":        active,
		"running":       running,
		"enabled":       onBoot,
		"failed":        failed,
		"running_units": runningNames,
	}
}

// --- Block devices ---

func parseBlockDevices(s string) ([]map[string]any, error) {
	var doc struct {
		BlockDevices []map[string]any `json:"blockdevices"`
	}
	dec := json.NewDecoder(bytes.NewReader([]byte(s)))
	dec.UseNumber()
	if err := dec.Decode(&doc); err != nil {
		return nil, fmt.Errorf("parse lsblk: %w", err)
	}
	out := []map[string]any{}
	var walk func(devs []map[string]any, parent string)
	walk = func(devs []map[string]any, parent string) {
		for _, d := range devs {
			dev := map[string]any{
				"name":       str(d["name"]),
				"type":       str(d["type"]),
				"size_bytes": num(d["size"]),
				"rotational": boolish(d["rota"]),
				"readonly":   boolish(d["ro"]),
			}
			if p := str(d["pkname"]); p != "" {
				parent = p
			}
			if parent != "" {
				dev["parent"] = parent
			}
			if k := str(d["kname"]); k != "" && k != dev["name"] {
				dev["kname"] = k
			}
			for src, key := range map[string]string{
				"model": "model", "serial": "serial", "tran": "transport",
				"fstype": "fstype", "mountpoint": "mountpoint",
			} {
				if v := strings.TrimSpace(str(d[src])); v != "" {
					dev[key] = v
				}
			}
			out = append(out, dev)
			if kids, ok := d["children"].([]any); ok {
				var cs []map[string]any
				for _, k := range kids {
					if m, ok := k.(map[string]any); ok {
						cs = append(cs, m)
					}
				}
				walk(cs, str(d["name"]))
			}
		}
	}
	walk(doc.BlockDevices, "")
	return out, nil
}

// str, num and boolish read lsblk values, which older util-linux prints
// as strings ("1", "0", "256060514304") and newer prints as typed JSON.
func str(v any) string {
	switch x := v.(type) {
	case string:
		return x
	case json.Number:
		return x.String()
	case nil:
		return ""
	default:
		return fmt.Sprint(x)
	}
}

func num(v any) int64 {
	switch x := v.(type) {
	case json.Number:
		n, _ := x.Int64()
		return n
	case string:
		n, _ := strconv.ParseInt(strings.TrimSpace(x), 10, 64)
		return n
	case float64:
		return int64(x)
	}
	return 0
}

func boolish(v any) bool {
	switch x := v.(type) {
	case bool:
		return x
	case string:
		return x == "1" || x == "true"
	case json.Number:
		return x.String() == "1"
	}
	return false
}

// --- Filesystems ---

// skipFS lists pseudo filesystems that say nothing about storage health.
var skipFS = map[string]bool{
	"devtmpfs": true, "squashfs": true, "efivarfs": true, "overlay": true,
	"nsfs": true, "tracefs": true, "proc": true, "sysfs": true,
}

// keepTmpfs are the tmpfs mounts worth watching: filling them breaks things.
var keepTmpfs = map[string]bool{"/dev/shm": true, "/run": true, "/tmp": true}

func parseFilesystems(df, inodes, mounts string) []map[string]any {
	type inode struct {
		total, used int64
		pct         float64
		ok          bool
	}
	in := map[string]inode{}
	for i, l := range lines(inodes) {
		f := strings.Fields(l)
		if i == 0 || len(f) < 6 {
			continue
		}
		mp := strings.Join(f[5:], " ")
		t, err1 := strconv.ParseInt(f[1], 10, 64)
		u, err2 := strconv.ParseInt(f[2], 10, 64)
		if err1 != nil || err2 != nil || t == 0 {
			continue
		}
		in[mp] = inode{total: t, used: u, pct: pct(u, t), ok: true}
	}
	opts := map[string]string{}
	for _, l := range lines(mounts) {
		f := strings.Fields(l)
		if len(f) >= 4 {
			opts[unescapeMount(f[1])] = f[3]
		}
	}
	out := []map[string]any{}
	for i, l := range lines(df) {
		f := strings.Fields(l)
		if i == 0 || len(f) < 7 {
			continue
		}
		dev, typ, mp := f[0], f[1], strings.Join(f[6:], " ")
		if skipFS[typ] || (typ == "tmpfs" && !keepTmpfs[mp]) {
			continue
		}
		size, _ := strconv.ParseInt(f[2], 10, 64)
		used, _ := strconv.ParseInt(f[3], 10, 64)
		avail, _ := strconv.ParseInt(f[4], 10, 64)
		fs := map[string]any{
			"device":      dev,
			"type":        typ,
			"mountpoint":  mp,
			"size_bytes":  size,
			"used_bytes":  used,
			"avail_bytes": avail,
			// Like df's Use%, relative to space usable by non-root users.
			"used_pct": pct(used, used+avail),
		}
		if n, ok := in[mp]; ok && n.ok {
			fs["inodes"] = n.total
			fs["inodes_used_pct"] = n.pct
		}
		if o, ok := opts[mp]; ok {
			fs["options"] = o
			fs["readonly"] = slices.Contains(strings.Split(o, ","), "ro")
		}
		out = append(out, fs)
	}
	return out
}

func pct(part, whole int64) float64 {
	if whole <= 0 {
		return 0
	}
	return float64(int(float64(part)/float64(whole)*1000+0.5)) / 10
}

// unescapeMount undoes the octal escapes /proc/mounts uses for spaces,
// tabs and backslashes.
func unescapeMount(s string) string {
	if !strings.Contains(s, `\`) {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+3 < len(s) {
			if n, err := strconv.ParseUint(s[i+1:i+4], 8, 8); err == nil {
				b.WriteByte(byte(n))
				i += 3
				continue
			}
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

// --- Users ---

func parseUIDRange(s string) (lo, hi int) {
	lo, hi = 1000, 60000
	for _, l := range lines(s) {
		f := strings.Fields(l)
		if len(f) < 2 {
			continue
		}
		n, err := strconv.Atoi(f[1])
		if err != nil {
			continue
		}
		switch f[0] {
		case "UID_MIN":
			lo = n
		case "UID_MAX":
			hi = n
		}
	}
	return lo, hi
}

func canLogin(shell string) bool {
	return shell != "" && !strings.HasSuffix(shell, "/nologin") && !strings.HasSuffix(shell, "/false") &&
		!strings.HasSuffix(shell, "/sync") && !strings.HasSuffix(shell, "/shutdown") && !strings.HasSuffix(shell, "/halt")
}

func parseUsers(passwd, loginDefs, groups, who string) map[string]any {
	lo, hi := parseUIDRange(loginDefs)
	accounts := []map[string]any{}
	system := 0
	for _, l := range lines(passwd) {
		f := strings.Split(l, ":")
		if len(f) < 7 {
			continue
		}
		uid, err := strconv.Atoi(f[2])
		if err != nil {
			continue
		}
		if uid != 0 && (uid < lo || uid > hi) {
			system++
			continue
		}
		gid, _ := strconv.Atoi(f[3])
		accounts = append(accounts, map[string]any{
			"name":  f[0],
			"uid":   uid,
			"gid":   gid,
			"home":  f[5],
			"shell": f[6],
			"login": canLogin(f[6]),
		})
	}
	adminSet := map[string]bool{}
	adminGroups := []string{}
	for _, l := range lines(groups) {
		f := strings.Split(l, ":")
		if len(f) < 4 {
			continue
		}
		adminGroups = append(adminGroups, f[0])
		for _, m := range strings.Split(f[3], ",") {
			if m = strings.TrimSpace(m); m != "" {
				adminSet[m] = true
			}
		}
	}
	admins := make([]string, 0, len(adminSet))
	for m := range adminSet {
		admins = append(admins, m)
	}
	sort.Strings(admins)
	return map[string]any{
		"accounts":        accounts,
		"system_accounts": system,
		"admins":          admins,
		"admin_groups":    adminGroups,
		"sessions":        parseWho(who),
	}
}

func parseWho(s string) []map[string]any {
	out := []map[string]any{}
	for _, l := range lines(s) {
		f := strings.Fields(l)
		if len(f) < 3 {
			continue
		}
		sess := map[string]any{"user": f[0], "tty": f[1]}
		rest := f[2:]
		if last := rest[len(rest)-1]; strings.HasPrefix(last, "(") && strings.HasSuffix(last, ")") {
			sess["from"] = strings.Trim(last, "()")
			rest = rest[:len(rest)-1]
		}
		sess["since"] = strings.Join(rest, " ")
		out = append(out, sess)
	}
	return out
}
