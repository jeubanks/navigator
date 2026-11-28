package transport

import (
	"context"
	"errors"
	"runtime"
	"strings"
	"testing"

	"github.com/jeubanks/navigator/pkg/inventory"
)

func TestLocalRun(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("needs sh")
	}
	res, err := Local{}.Run(context.Background(), "echo hello; echo oops >&2; exit 3")
	if err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(res.Stdout) != "hello" || strings.TrimSpace(res.Stderr) != "oops" || res.ExitCode != 3 {
		t.Errorf("unexpected result %+v", res)
	}
}

func TestDial(t *testing.T) {
	ctx := context.Background()
	if _, err := Dial(ctx, inventory.Target{Name: "l", Transport: "local"}); err != nil {
		t.Errorf("local: %v", err)
	}
	if _, err := Dial(ctx, inventory.Target{Name: "s", Transport: "ssh"}); !errors.Is(err, ErrUnsupported) {
		t.Errorf("ssh: want ErrUnsupported, got %v", err)
	}
	if _, err := Dial(ctx, inventory.Target{Name: "r", Address: "10.0.0.1"}); err == nil {
		t.Error("remote address without transport should fail")
	}
}
