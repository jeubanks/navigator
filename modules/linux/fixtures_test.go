package linux

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/jeubanks/navigator/pkg/inventory"
	"github.com/jeubanks/navigator/pkg/transport"
	"github.com/jeubanks/navigator/pkg/transport/sshtest"
)

// fixtureFiles names the testdata file for each command. A host directory
// such as testdata/rocky10 holds <name>.txt (stdout) and, when the command
// wrote them, <name>.stderr and <name>.exit. A command with no .txt file is
// answered like a missing tool: exit 127.
var fixtureFiles = map[string]string{
	CmdHostname:        "hostname",
	CmdUname:           "uname",
	CmdNproc:           "nproc",
	CmdLoadavg:         "loadavg",
	CmdMeminfo:         "meminfo",
	CmdUptime:          "uptime",
	CmdOSRelease:       "os-release",
	CmdLscpu:           "lscpu",
	CmdVirt:            "detect-virt",
	CmdSELinux:         "getenforce",
	CmdTime:            "timedatectl",
	CmdSystemState:     "is-system-running",
	CmdServices:        "services",
	CmdServicesOnBoot:  "services-enabled",
	CmdBlockDevices:    "lsblk",
	CmdDf:              "df",
	CmdDfInodes:        "df-inodes",
	CmdMounts:          "mounts",
	CmdPasswd:          "passwd",
	CmdLoginDefs:       "login-defs",
	CmdAdminGroups:     "admin-groups",
	CmdWho:             "who",
	CmdPackagesRPM:     "packages-rpm",
	CmdPackagesDpkg:    "packages-dpkg",
	CmdUnits:           "units",
	CmdAddrs:           "ip-addr",
	CmdLinkSpeeds:      "link-speeds",
	CmdRoutes4:         "routes4",
	CmdRoutes6:         "routes6",
	CmdResolvConf:      "resolv.conf",
	CmdResolvectl:      "resolvectl-dns",
	CmdListening:       "ss",
	CmdFirewalld:       "firewalld",
	CmdUFW:             "ufw",
	CmdNft:             "nft",
	CmdBonding:         "bonding",
	CmdVRFs:            "vrfs",
	CmdFRRBGP:          "frr-bgp",
	CmdFRROSPF:         "frr-ospf",
	CmdFRROSPFIfaces:   "frr-ospf-interfaces",
	CmdFRROSPFNbrs:     "frr-ospf-neighbors",
	CmdFRRRouteSummary: "frr-route-summary",
	CmdBirdProtocols:   "bird-protocols",
	CmdBirdOSPFNbrs:    "bird-ospf-neighbors",
	CmdNeigh:           "neigh",
	CmdBridgeFDB:       "bridge-fdb",
	CmdLLDP:            "lldp",
	CmdNetSysctl:       "net-sysctl",
	CmdRules4:          "ip-rules4",
	CmdFQDN:            "fqdn",
	CmdNMDevices:       "nm-devices",
	CmdTimeUnits:       "time-units",
	CmdChronyTracking:  "chrony-tracking",
	CmdChronySources:   "chrony-sources",
	CmdChronyConf:      "chrony-conf",
	CmdTimesync:        "timesync-status",
	CmdTimesyncCf:      "timesync-show",
	CmdNtpqPeers:       "ntpq-peers",
	CmdNtpqVars:        "ntpq-rv",
	CmdNTPConf:         "ntp-conf",
	CmdClock:           "clock",

	netCounterSample(defaultCounterSampleS): "net-counters",
}

// fixturePrefixes answer the commands nav builds from what it read
// (gateway and resolver addresses), by prefix.
var fixturePrefixes = map[string]string{
	"for g in ":                 "gateway-probe",
	"bash -c 'q(){":             "dns-probe",
	"timeout 5 getent ahosts '": "dns-name",
}

// fixtureSudoPassword is the sudo password fixture hosts accept.
const fixtureSudoPassword = "root-pw"

// hostHandler answers commands from a testdata host directory. Commands
// prefixed with "sudo -n " read <name>.sudo.txt instead, when present.
func hostHandler(t testing.TB, dir string) sshtest.Handler {
	t.Helper()
	if _, err := os.Stat(dir); err != nil {
		t.Fatal(err)
	}
	return func(ctx context.Context, cmd string, stdout, stderr io.Writer) int {
		suffix := ""
		if c, ok := strings.CutPrefix(cmd, "sudo -n "); ok {
			cmd, suffix = c, ".sudo"
		}
		// sudo -S -p '<prompt>' (-v | -- sh -c '<script>'): a sudo that
		// wants fixtureSudoPassword on stdin.
		if rest, ok := strings.CutPrefix(cmd, "sudo -S -p '"); ok {
			prompt, rest, _ := strings.Cut(rest, "' ")
			_, _ = io.WriteString(stderr, prompt)
			line, _ := bufio.NewReader(sshtest.Stdin(ctx)).ReadString('\n')
			if strings.TrimSuffix(line, "\n") != fixtureSudoPassword {
				_, _ = fmt.Fprintf(stderr, "\nSorry, try again.\n%s\nsudo: 1 incorrect password attempt\n", prompt)
				return 1
			}
			if rest == "-v" {
				return 0
			}
			arg := strings.TrimPrefix(rest, "-- sh -c ")
			script := strings.ReplaceAll(arg[1:len(arg)-1], `'\''`, "'")
			cmd, suffix = strings.TrimPrefix(script, "exec </dev/null; "), ".sudo"
		}
		name, ok := fixtureFiles[cmd]
		for p, n := range fixturePrefixes {
			if !ok && strings.HasPrefix(cmd, p) {
				name, ok = n, true
			}
		}
		if !ok {
			t.Errorf("command without a fixture entry: %q", cmd)
			return 127
		}
		base := filepath.Join(dir, name+suffix)
		out, err := os.ReadFile(base + ".txt")
		if err != nil {
			_, _ = fmt.Fprintf(stderr, "sh: %s: command not found\n", strings.Fields(cmd)[0])
			return 127
		}
		_, _ = stdout.Write(out)
		if e, err := os.ReadFile(base + ".stderr"); err == nil {
			_, _ = stderr.Write(e)
		}
		if b, err := os.ReadFile(base + ".exit"); err == nil {
			n, err := strconv.Atoi(strings.TrimSpace(string(b)))
			if err != nil {
				t.Errorf("%s.exit: %v", base, err)
			}
			return n
		}
		return 0
	}
}

// TestRecordFixtures records every command's output from a real host into
// a testdata directory. It is skipped unless NAV_RECORD_TARGET (user@host)
// and NAV_RECORD_DIR are set, and uses the SSH agent and known_hosts:
//
//	NAV_RECORD_TARGET=john@10.0.10.87 NAV_RECORD_DIR=testdata/rocky10 go test -run TestRecordFixtures ./modules/linux
func TestRecordFixtures(t *testing.T) {
	target, dir := os.Getenv("NAV_RECORD_TARGET"), os.Getenv("NAV_RECORD_DIR")
	if target == "" || dir == "" {
		t.Skip("set NAV_RECORD_TARGET and NAV_RECORD_DIR to record fixtures")
	}
	user, host, _ := strings.Cut(target, "@")
	pool := transport.NewSSH(transport.SSHOptions{})
	defer func() { _ = pool.Close() }()
	tr, err := pool.Dial(context.Background(), inventory.Target{Name: host, Transport: "ssh", Address: host, User: user, Credentials: os.Getenv("NAV_RECORD_CREDENTIALS")})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	for cmd, name := range fixtureFiles {
		res, err := tr.Run(context.Background(), cmd)
		if err != nil {
			t.Fatalf("%s: %v", cmd, err)
		}
		base := filepath.Join(dir, name)
		for _, f := range []string{".txt", ".stderr", ".exit"} {
			_ = os.Remove(base + f)
		}
		if res.ExitCode == 127 {
			continue // tool not installed: leave it missing
		}
		write := func(ext, s string) {
			if err := os.WriteFile(base+ext, []byte(s), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		write(".txt", res.Stdout)
		if res.Stderr != "" {
			write(".stderr", res.Stderr)
		}
		if res.ExitCode != 0 {
			write(".exit", strconv.Itoa(res.ExitCode)+"\n")
		}
	}
}
