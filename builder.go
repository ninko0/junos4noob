// builder.go — turns the operator's picks (zones, source/destination
// objects, protocol, action) into a Junos `set` command block, plus its
// exact rollback. Pure function, no I/O, no dependency on any other
// project — see README.md for how this fits with srxtool-go's inventory
// export.
package main

import (
	"fmt"
	"net/netip"
	"regexp"
	"strings"
)

// portRE: a single port or a range "low-high". Junos itself rejects an
// out-of-range number at commit time — this only catches obviously wrong
// input (letters, empty, malformed range).
var portRE = regexp.MustCompile(`^\d{1,5}(-\d{1,5})?$`)

// Action: the only two terminal actions this wizard exposes. Junos also
// has "reject" (permit/deny/reject), deliberately not offered here: reject
// actively answers the caller (TCP RST / ICMP unreachable) versus deny's
// silent drop — a real security/operational trade-off that belongs to
// whoever owns the firewall, not to a tool whose entire point is to hide
// Junos syntax from someone who wouldn't know how to weigh it.
type Action string

const (
	ActionPermit Action = "permit"
	ActionDeny   Action = "deny"
)

// AddressKind: how one source/destination entry should be resolved.
type AddressKind string

const (
	AddrExisting AddressKind = "existing" // reuse an address-book object already in the inventory
	AddrNew      AddressKind = "new"      // create a new one in the relevant zone's local book
	AddrAny      AddressKind = "any"      // Junos "any"
)

// Address: one entry of the source or destination list.
type Address struct {
	Kind   AddressKind `json:"kind"`
	Name   string      `json:"name"`             // required for existing/new
	Prefix string      `json:"prefix,omitempty"` // required for new: host or CIDR
}

// ApplicationKind: how the destination protocol/port should be resolved.
type ApplicationKind string

const (
	AppExisting ApplicationKind = "existing" // reuse an application (or application-set) already in the inventory
	AppNew      ApplicationKind = "new"      // create a new custom application
	AppAny      ApplicationKind = "any"      // Junos "any"
)

// Term: one protocol/port pair of a new application. Junos distinguishes a
// single-service application (`protocol`/`destination-port` at the top
// level) from a multi-service one (`term T { protocol ...; destination-port
// ...; }`) — resolveApplication picks the right form based on how many
// terms are supplied.
type Term struct {
	Protocol string `json:"protocol"`       // e.g. "tcp", "udp", "icmp"
	Port     string `json:"port,omitempty"` // e.g. "8443", "8000-8010" — empty for protocols with no port (icmp)
}

// Application: one entry of the policy's "match application" clause — the
// clause itself is a list (Request.Applications), since Junos accepts
// several applications in a single policy.
type Application struct {
	Kind  ApplicationKind `json:"kind"`
	Name  string          `json:"name"`            // required for existing/new
	Terms []Term          `json:"terms,omitempty"` // required for new
}

// Request: the whole payload sent by the wizard for one rule.
//
// Applications is a list, not a single value: Junos accepts several
// applications in one policy's "match application" clause (e.g. a rule
// that should match both HTTP and HTTPS), so the wizard lets the operator
// add as many existing/new applications as the rule needs — mirroring how
// Source/Destination already accept several objects. A single entry with
// Kind "any" makes the whole match "any", same convention as Address's
// AddrAny.
type Request struct {
	RuleName        string        `json:"rule_name"`
	FromZone        string        `json:"from_zone"`
	ToZone          string        `json:"to_zone"`
	Action          Action        `json:"action"`
	Source          []Address     `json:"source"`
	Destination     []Address     `json:"destination"`
	Applications    []Application `json:"applications"`
	LogSessionClose bool          `json:"log_session_close"`
	LogSessionInit  bool          `json:"log_session_init"`
}

// Result: the generated commands, grouped by phase (so the UI can show
// "new objects" separately from "the policy itself") plus a single
// flattened block ready to paste as-is.
type Result struct {
	AddressCommands     []string `json:"address_commands"`
	ApplicationCommands []string `json:"application_commands"`
	PolicyCommands      []string `json:"policy_commands"`
	AllCommands         []string `json:"all_commands"`
	Rollback            []string `json:"rollback"`
}

// GenerateRule validates the wizard's picks and turns them into a
// ready-to-review `set` command block (plus its exact rollback). Every
// error returned is meant to be shown to the operator as-is — the messages
// here are already written for a non-network audience.
func GenerateRule(req Request) (*Result, error) {
	ruleName, err := validateNewName(req.RuleName, " (rule name)")
	if err != nil {
		return nil, humanize(err, "the rule name")
	}
	fromZone, err := requireZoneName(req.FromZone, "source zone")
	if err != nil {
		return nil, err
	}
	toZone, err := requireZoneName(req.ToZone, "destination zone")
	if err != nil {
		return nil, err
	}
	if req.Action != ActionPermit && req.Action != ActionDeny {
		return nil, fmt.Errorf("choose an action: permit or deny")
	}
	if len(req.Source) == 0 {
		return nil, fmt.Errorf("pick at least one source (an existing object, a new one, or \"any\")")
	}
	if len(req.Destination) == 0 {
		return nil, fmt.Errorf("pick at least one destination (an existing object, a new one, or \"any\")")
	}
	if len(req.Applications) == 0 {
		return nil, fmt.Errorf("pick at least one protocol/application (an existing one, a new one, or \"any\")")
	}

	res := &Result{}

	// --- 1. new address objects (created in the zone they're used from) ---
	srcNames, addrCmds, addrRollback, err := resolveAddresses(req.Source, fromZone, "source")
	if err != nil {
		return nil, err
	}
	res.AddressCommands = append(res.AddressCommands, addrCmds...)
	res.Rollback = append(res.Rollback, addrRollback...)

	dstNames, addrCmds2, addrRollback2, err := resolveAddresses(req.Destination, toZone, "destination")
	if err != nil {
		return nil, err
	}
	res.AddressCommands = append(res.AddressCommands, addrCmds2...)
	res.Rollback = append(res.Rollback, addrRollback2...)

	// --- 2. the application(s) (existing / new / any, one or several) ---
	appNames, appCmds, appRollback, err := resolveApplications(req.Applications)
	if err != nil {
		return nil, err
	}
	res.ApplicationCommands = appCmds
	res.Rollback = append(res.Rollback, appRollback...)

	// --- 3. the policy itself ---
	fzq, err := quote(fromZone)
	if err != nil {
		return nil, err
	}
	tzq, err := quote(toZone)
	if err != nil {
		return nil, err
	}
	nameq, err := quote(ruleName)
	if err != nil {
		return nil, err
	}
	base := fmt.Sprintf("security policies from-zone %s to-zone %s policy %s", fzq, tzq, nameq)

	res.PolicyCommands = append(res.PolicyCommands,
		fmt.Sprintf("# %s -> %s : %s (%s)", fromZone, toZone, ruleName, req.Action))
	for _, n := range srcNames {
		q, err := quote(n)
		if err != nil {
			return nil, err
		}
		res.PolicyCommands = append(res.PolicyCommands, fmt.Sprintf("set %s match source-address %s", base, q))
	}
	for _, n := range dstNames {
		q, err := quote(n)
		if err != nil {
			return nil, err
		}
		res.PolicyCommands = append(res.PolicyCommands, fmt.Sprintf("set %s match destination-address %s", base, q))
	}
	for _, n := range appNames {
		q, err := quote(n)
		if err != nil {
			return nil, err
		}
		res.PolicyCommands = append(res.PolicyCommands, fmt.Sprintf("set %s match application %s", base, q))
	}
	res.PolicyCommands = append(res.PolicyCommands, fmt.Sprintf("set %s then %s", base, req.Action))
	if req.LogSessionInit {
		res.PolicyCommands = append(res.PolicyCommands, fmt.Sprintf("set %s then log session-init", base))
	}
	if req.LogSessionClose {
		res.PolicyCommands = append(res.PolicyCommands, fmt.Sprintf("set %s then log session-close", base))
	}

	// A single `delete ... policy NAME` removes the whole policy (all its
	// match/then lines at once) — no need to mirror every set line.
	res.Rollback = append([]string{"delete " + base}, res.Rollback...)
	res.Rollback = append([]string{"# rollback — undoes the policy first, then the objects it used"}, res.Rollback...)

	res.AllCommands = append(res.AllCommands, "# --- new address objects ---")
	if len(res.AddressCommands) == 0 {
		res.AllCommands = append(res.AllCommands, "# (none — every source/destination already existed)")
	} else {
		res.AllCommands = append(res.AllCommands, res.AddressCommands...)
	}
	res.AllCommands = append(res.AllCommands, "", "# --- new application ---")
	if len(res.ApplicationCommands) == 0 {
		res.AllCommands = append(res.AllCommands, "# (none — reused an existing application)")
	} else {
		res.AllCommands = append(res.AllCommands, res.ApplicationCommands...)
	}
	res.AllCommands = append(res.AllCommands, "", "# --- policy ---")
	res.AllCommands = append(res.AllCommands, res.PolicyCommands...)

	return res, nil
}

// resolveAddresses turns a wizard address list into (a) the object names to
// reference in the policy and (b) the `set`/`delete` lines for any object
// that needs to be created first. zone is the zone whose local
// address-book receives newly created objects (from-zone for the source
// list, to-zone for the destination list) — deliberately not
// user-choosable: one fewer decision for an operator with no Junos
// background.
func resolveAddresses(entries []Address, zone, role string) (names, setCmds, rollback []string, err error) {
	for i, e := range entries {
		switch e.Kind {
		case AddrAny:
			return []string{"any"}, nil, nil, nil
		case AddrExisting:
			if strings.TrimSpace(e.Name) == "" {
				return nil, nil, nil, fmt.Errorf("%s object #%d: missing name", role, i+1)
			}
			names = append(names, e.Name)
		case AddrNew:
			newName, verr := validateNewName(e.Name, fmt.Sprintf(" (%s object #%d)", role, i+1))
			if verr != nil {
				return nil, nil, nil, humanize(verr, fmt.Sprintf("the new %s object's name", role))
			}
			prefix, perr := normalizePrefix(e.Prefix)
			if perr != nil {
				return nil, nil, nil, fmt.Errorf("%s object %q: %w", role, e.Name, perr)
			}
			line, cerr := addrCreateLine(zone, newName, prefix)
			if cerr != nil {
				return nil, nil, nil, cerr
			}
			del, derr := addrDeleteLine(zone, newName)
			if derr != nil {
				return nil, nil, nil, derr
			}
			setCmds = append(setCmds, line)
			rollback = append(rollback, del)
			names = append(names, newName)
		default:
			return nil, nil, nil, fmt.Errorf("%s object #%d: unknown kind %q (expected existing, new, or any)", role, i+1, e.Kind)
		}
	}
	if len(names) == 0 {
		return nil, nil, nil, fmt.Errorf("pick at least one %s", role)
	}
	return names, setCmds, rollback, nil
}

// addrCreateLine / addrDeleteLine: always the zone-local address-book form
// (`security zones security-zone Z address-book address ...`) — this tool
// never asks the operator to choose between a zone-local book and a global
// one (see resolveAddresses's doc comment).
func addrCreateLine(zone, name, prefix string) (string, error) {
	zq, err := quote(zone)
	if err != nil {
		return "", err
	}
	nq, err := quote(name)
	if err != nil {
		return "", err
	}
	pq, err := quote(prefix)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("set security zones security-zone %s address-book address %s %s", zq, nq, pq), nil
}

func addrDeleteLine(zone, name string) (string, error) {
	zq, err := quote(zone)
	if err != nil {
		return "", err
	}
	nq, err := quote(name)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("delete security zones security-zone %s address-book address %s", zq, nq), nil
}

// resolveApplications turns the wizard's application picks into (a) the
// application names to reference in the policy's "match application"
// clause and (b) the `set`/`delete` lines for any application that needs
// to be created first. Mirrors resolveAddresses: a single entry with Kind
// "any" makes the whole match "any" regardless of what else was picked,
// otherwise every entry contributes one name (existing applications are
// reused as-is, new ones are created here).
func resolveApplications(entries []Application) (names, setCmds, rollback []string, err error) {
	for i, app := range entries {
		switch app.Kind {
		case AppAny, "":
			return []string{"any"}, nil, nil, nil
		case AppExisting:
			if strings.TrimSpace(app.Name) == "" {
				return nil, nil, nil, fmt.Errorf("application #%d: pick an existing application, or switch to \"new\"", i+1)
			}
			names = append(names, app.Name)
		case AppNew:
			newName, verr := validateNewName(app.Name, fmt.Sprintf(" (new application #%d)", i+1))
			if verr != nil {
				return nil, nil, nil, humanize(verr, "the new application's name")
			}
			if len(app.Terms) == 0 {
				return nil, nil, nil, fmt.Errorf("the new application %q needs at least one protocol/port", app.Name)
			}
			nameq, qerr := quote(newName)
			if qerr != nil {
				return nil, nil, nil, qerr
			}
			if len(app.Terms) == 1 {
				t := app.Terms[0]
				proto, port, terr := normalizeTerm(t)
				if terr != nil {
					return nil, nil, nil, fmt.Errorf("application %q: %w", app.Name, terr)
				}
				setCmds = append(setCmds, fmt.Sprintf("set applications application %s protocol %s", nameq, proto))
				if port != "" {
					setCmds = append(setCmds, fmt.Sprintf("set applications application %s destination-port %s", nameq, port))
				}
			} else {
				for j, t := range app.Terms {
					proto, port, terr := normalizeTerm(t)
					if terr != nil {
						return nil, nil, nil, fmt.Errorf("application %q, term %d: %w", app.Name, j+1, terr)
					}
					termq := fmt.Sprintf("t%d", j+1)
					setCmds = append(setCmds, fmt.Sprintf("set applications application %s term %s protocol %s", nameq, termq, proto))
					if port != "" {
						setCmds = append(setCmds, fmt.Sprintf("set applications application %s term %s destination-port %s", nameq, termq, port))
					}
				}
			}
			rollback = append(rollback, fmt.Sprintf("delete applications application %s", nameq))
			names = append(names, newName)
		default:
			return nil, nil, nil, fmt.Errorf("application #%d: unknown kind %q (expected existing, new, or any)", i+1, app.Kind)
		}
	}
	if len(names) == 0 {
		return nil, nil, nil, fmt.Errorf("pick at least one protocol/application")
	}
	return names, setCmds, rollback, nil
}

// allowedProtocols: deliberately restricted to the handful of L4 protocols
// an application object legitimately names in `protocol X` — keeps a typo
// ("tcpp") from silently becoming a "valid" Junos name (any string passes
// the safe-name check) and only surfacing as an obscure commit error on
// the device later.
var allowedProtocols = map[string]bool{
	"tcp": true, "udp": true, "icmp": true, "icmp6": true, "sctp": true,
	"esp": true, "ah": true, "gre": true, "ospf": true,
}

func normalizeTerm(t Term) (proto, port string, err error) {
	proto = strings.ToLower(strings.TrimSpace(t.Protocol))
	if !allowedProtocols[proto] {
		return "", "", fmt.Errorf("unsupported protocol %q (expected one of tcp, udp, icmp, icmp6, sctp, esp, ah, gre, ospf)", t.Protocol)
	}
	port = strings.TrimSpace(t.Port)
	if port == "" {
		if proto == "tcp" || proto == "udp" || proto == "sctp" {
			return "", "", fmt.Errorf("protocol %s needs a destination port (a single port or a range, e.g. 8000-8010)", proto)
		}
		return proto, "", nil
	}
	if !portRE.MatchString(port) {
		return "", "", fmt.Errorf("invalid port %q (expected a number 1-65535 or a range like 8000-8010)", t.Port)
	}
	return proto, port, nil
}

// normalizePrefix accepts either a bare host ("10.0.0.5") or an explicit
// CIDR ("10.0.0.0/24") — mirrors how Junos itself treats a host address in
// an address-book entry as an implicit /32 (or /128) — and rejects
// anything that isn't a valid IPv4/IPv6 address or network.
func normalizePrefix(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", fmt.Errorf("missing IP address / prefix")
	}
	if strings.Contains(raw, "/") {
		p, err := netip.ParsePrefix(raw)
		if err != nil {
			return "", fmt.Errorf("invalid prefix %q (expected e.g. 10.0.0.0/24)", raw)
		}
		return p.String(), nil
	}
	a, err := netip.ParseAddr(raw)
	if err != nil {
		return "", fmt.Errorf("invalid IP address %q", raw)
	}
	return a.String(), nil
}

func requireZoneName(z, label string) (string, error) {
	z = strings.TrimSpace(z)
	if z == "" {
		return "", fmt.Errorf("choose a %s", label)
	}
	return z, nil
}

// humanize rewrites an *UnsafeNameError into a message that makes sense to
// someone who has never heard of Junos naming rules.
func humanize(err error, what string) error {
	msg := ""
	if err != nil {
		msg = err.Error()
	}
	return fmt.Errorf("%s is invalid: %s. Use only letters, digits, and _ . : / @ + - (1 to 63 characters, starting with a letter or digit).", what, msg)
}
