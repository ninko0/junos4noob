// names.go — Junos-safe name quoting and validation.
//
// junos4noob is a fully standalone tool (own module, own binary, zero
// third-party dependency — stdlib only) that happens to consume the JSON
// export produced by srxtool-go's "inventory" tool (see README.md). It does
// not import srxtool-go's code, so the small amount of name-safety logic
// that any Junos command generator needs is re-implemented here, on
// purpose kept tiny: quote a name for safe use inside a generated `set`
// command, and validate a brand-new name typed by the operator.
package main

import (
	"errors"
	"fmt"
	"regexp"
	"strings"
)

// ErrUnsafeName: a name that could break out of the generated command
// (newline, semicolon, brace) must abort generation entirely — never
// silently strip or truncate it.
var ErrUnsafeName = errors.New("name rejected")

// UnsafeNameError carries the detail. Every message that reaches
// GenerateRule's caller through this type is already written for the
// operator (no network jargon) — see humanize() in builder.go.
type UnsafeNameError struct {
	Name   string
	Reason string
}

func (e *UnsafeNameError) Error() string { return fmt.Sprintf("%s: %s", ErrUnsafeName, e.Reason) }
func (e *UnsafeNameError) Unwrap() error { return ErrUnsafeName }

// safeNameRE: what a well-formed Junos identifier looks like — letters,
// digits, and a small set of punctuation Junos itself accepts unquoted,
// 1 to 63 characters, starting with a letter or digit.
var safeNameRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.:/@+-]{0,62}$`)

// nameInjectionRE: characters that could inject a second instruction into
// a generated `set`/`delete` line.
var nameInjectionRE = regexp.MustCompile(`[\r\n;{}]`)

// quote defensively quotes a name coming from user input (or echoed back
// from the uploaded inventory) before it's inserted into a generated
// command line.
func quote(name string) (string, error) {
	if name == "" {
		return `""`, nil
	}
	if nameInjectionRE.MatchString(name) {
		return "", &UnsafeNameError{Name: name, Reason: "contains a newline, ';', or a brace, " +
			"which would inject an instruction into the generated command"}
	}
	if safeNameRE.MatchString(name) {
		return name, nil
	}
	escaped := strings.ReplaceAll(name, `\`, `\\`)
	escaped = strings.ReplaceAll(escaped, `"`, `\"`)
	return `"` + escaped + `"`, nil
}

// validateNewName rejects anything that isn't a plain Junos identifier —
// used for every name the operator types by hand (a rule name, a new
// address object, a new application): this name is meant to be loaded onto
// a real firewall, so accept only what Junos itself would accept unquoted.
// context is appended to the error message (e.g. " (rule name)").
func validateNewName(name, context string) (string, error) {
	if !safeNameRE.MatchString(name) {
		return "", &UnsafeNameError{Name: name, Reason: fmt.Sprintf(
			"invalid name%s: %q. Expected: 1 to 63 characters among "+
				"[A-Za-z0-9_.:/@+-], starting with a letter or a digit.", context, name)}
	}
	return name, nil
}
