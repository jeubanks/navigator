package collector

import "strings"

// SandboxVerdict reads a response's sandbox text for a check: warn is
// true when the collector ran with no Landlock at all (or an old one that
// did not say), and msg explains, gaps included.
func SandboxVerdict(sandbox string) (warn bool, msg string) {
	switch {
	case sandbox == "":
		return true, "the collector did not report a sandbox; treat it as unconfined"
	case strings.HasPrefix(sandbox, "none"):
		return true, "the collector ran with no kernel sandbox (" + sandbox + "); set collector_sandbox: files to refuse such runs"
	}
	return false, "the collector ran sandboxed: " + sandbox
}
