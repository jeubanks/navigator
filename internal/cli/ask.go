package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"

	"github.com/charmbracelet/huh"
	"golang.org/x/term"

	"github.com/jeubanks/navigator/pkg/module"
)

// errAborted ends nav init when the user quits a prompt.
var errAborted = errors.New("nav init stopped; nothing more was written")

type promptKind int

const (
	pInput promptKind = iota
	pPassword
	pConfirm
	pSelect
	pMulti
)

// prompt is one question of the wizard. id names it for answers in
// tests; the rest is what the user sees.
type prompt struct {
	id       string
	kind     promptKind
	title    string
	help     string
	value    string   // default; "true"/"false" for confirm
	values   []string // pMulti defaults
	options  []module.Choice
	validate func(string) error
	// min is the fewest options pMulti accepts.
	min int
}

// asker asks the wizard's questions. The terminal one draws them with
// huh; tests script the answers.
type asker interface {
	ask(p prompt) (string, error)
	askMulti(p prompt) ([]string, error)
}

func askConfirm(a asker, id, title, help string, def bool) (bool, error) {
	v, err := a.ask(prompt{id: id, kind: pConfirm, title: title, help: help, value: fmt.Sprint(def)})
	return v == "true", err
}

// huhAsker asks on the terminal.
type huhAsker struct {
	ctx        context.Context
	accessible bool
	out        io.Writer
}

// stdinIsTerminal is a variable so tests can pretend.
var stdinIsTerminal = func() bool {
	return term.IsTerminal(int(os.Stdin.Fd())) //nolint:gosec // file descriptors fit in int
}

func (h *huhAsker) run(f huh.Field) error {
	form := huh.NewForm(huh.NewGroup(f)).WithAccessible(h.accessible).WithShowHelp(true).WithOutput(h.out)
	err := form.RunWithContext(h.ctx)
	if errors.Is(err, huh.ErrUserAborted) || errors.Is(err, context.Canceled) {
		return errAborted
	}
	return err
}

func (h *huhAsker) ask(p prompt) (string, error) {
	v := p.value
	var f huh.Field
	switch p.kind {
	case pInput, pPassword:
		title, validate := p.title, p.validate
		// Accessible prompts read a bare line: enter alone keeps the
		// default, which the title shows.
		if h.accessible && p.kind == pInput && p.value != "" {
			title += " [" + p.value + "]"
			if validate != nil {
				validate = func(s string) error {
					if strings.TrimSpace(s) == "" {
						s = p.value
					}
					return p.validate(s)
				}
			}
		}
		in := huh.NewInput().Title(title).Description(p.help).Value(&v)
		if validate != nil {
			in = in.Validate(validate)
		}
		if p.kind == pPassword {
			in = in.EchoMode(huh.EchoModePassword)
		}
		f = in
	case pConfirm:
		b := v == "true"
		if err := h.run(huh.NewConfirm().Title(p.title).Description(p.help).Value(&b)); err != nil {
			return "", err
		}
		return fmt.Sprint(b), nil
	case pSelect:
		opts := make([]huh.Option[string], len(p.options))
		for i, o := range p.options {
			opts[i] = huh.NewOption(o.Label, o.Value)
		}
		f = huh.NewSelect[string]().Title(p.title).Description(p.help).Options(opts...).Value(&v)
	default:
		return "", fmt.Errorf("prompt %s: not a single answer", p.id)
	}
	if err := h.run(f); err != nil {
		return "", err
	}
	v = answerText(p.kind, v)
	if v == "" && p.kind == pInput && h.accessible {
		v = p.value
	}
	return v, nil
}

// answerText tidies a typed answer. A secret keeps its spaces (they can
// be part of a password or community); only the line ending goes.
func answerText(k promptKind, v string) string {
	if k == pPassword {
		return strings.TrimRight(v, "\r\n")
	}
	return strings.TrimSpace(v)
}

func (h *huhAsker) askMulti(p prompt) ([]string, error) {
	vals := slices.Clone(p.values)
	opts := make([]huh.Option[string], len(p.options))
	for i, o := range p.options {
		opts[i] = huh.NewOption(o.Label, o.Value).Selected(slices.Contains(vals, o.Value))
	}
	ms := huh.NewMultiSelect[string]().Title(p.title).Description(p.help).Options(opts...).Value(&vals).Height(min(len(opts)+2, 18))
	if p.min > 0 {
		ms = ms.Validate(func(v []string) error {
			if len(v) < p.min {
				return fmt.Errorf("pick at least %d (space toggles, enter accepts)", p.min)
			}
			return nil
		})
	}
	if err := h.run(ms); err != nil {
		return nil, err
	}
	return vals, nil
}

// scriptAsker answers from a script, for tests and for replaying: a
// prompt without a scripted answer takes its default.
type scriptAsker struct {
	answers map[string]string
	// queue answers a prompt asked more than once, in turn, before
	// answers.
	queue map[string][]string
	multi map[string][]string
	asked []string
}

func (s *scriptAsker) ask(p prompt) (string, error) {
	s.asked = append(s.asked, p.id)
	v, ok := s.answers[p.id]
	if q := s.queue[p.id]; len(q) > 0 {
		v, ok = q[0], true
		s.queue[p.id] = q[1:]
	}
	if !ok {
		v = p.value
	}
	if p.validate != nil {
		if err := p.validate(v); err != nil {
			return "", fmt.Errorf("prompt %s: %q: %w", p.id, v, err)
		}
	}
	return v, nil
}

func (s *scriptAsker) askMulti(p prompt) ([]string, error) {
	s.asked = append(s.asked, p.id)
	v, ok := s.multi[p.id]
	if !ok {
		v = p.values
	}
	if len(v) < p.min {
		return nil, fmt.Errorf("prompt %s: pick at least %d", p.id, p.min)
	}
	return v, nil
}
