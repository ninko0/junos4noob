package main

import "testing"

func TestGenerateRule_ExistingObjectsExistingApp(t *testing.T) {
	req := Request{
		RuleName: "ALLOW-DEV-TO-API",
		FromZone: "trust",
		ToZone:   "dmz",
		Action:   ActionPermit,
		Source:   []Address{{Kind: AddrExisting, Name: "SRV-DEV-1"}},
		Destination: []Address{
			{Kind: AddrExisting, Name: "SRV-API-1"},
			{Kind: AddrNew, Name: "SRV-API-2", Prefix: "10.20.30.5"},
		},
		Applications: []Application{{Kind: AppExisting, Name: "junos-https"}},
	}
	res, err := GenerateRule(req)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	wantAddr := "set security zones security-zone dmz address-book address SRV-API-2 10.20.30.5"
	if !containsStr(res.AddressCommands, wantAddr) {
		t.Errorf("missing %q in %v", wantAddr, res.AddressCommands)
	}
	wantPolicy := `set security policies from-zone trust to-zone dmz policy ALLOW-DEV-TO-API match source-address SRV-DEV-1`
	if !containsStr(res.PolicyCommands, wantPolicy) {
		t.Errorf("missing %q in %v", wantPolicy, res.PolicyCommands)
	}
	wantAction := "set security policies from-zone trust to-zone dmz policy ALLOW-DEV-TO-API then permit"
	if !containsStr(res.PolicyCommands, wantAction) {
		t.Errorf("missing %q in %v", wantAction, res.PolicyCommands)
	}
	wantDelete := "delete security policies from-zone trust to-zone dmz policy ALLOW-DEV-TO-API"
	if !containsStr(res.Rollback, wantDelete) {
		t.Errorf("missing %q in %v", wantDelete, res.Rollback)
	}
}

func TestGenerateRule_NewApplicationSingleTerm(t *testing.T) {
	req := Request{
		RuleName:    "ALLOW-CUSTOM",
		FromZone:    "trust",
		ToZone:      "dmz",
		Action:      ActionPermit,
		Source:      []Address{{Kind: AddrAny}},
		Destination: []Address{{Kind: AddrAny}},
		Applications: []Application{{
			Kind: AppNew, Name: "APP-CUSTOM-8443",
			Terms: []Term{{Protocol: "tcp", Port: "8443"}},
		}},
	}
	res, err := GenerateRule(req)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	want := "set applications application APP-CUSTOM-8443 protocol tcp"
	if !containsStr(res.ApplicationCommands, want) {
		t.Errorf("missing %q in %v", want, res.ApplicationCommands)
	}
	want2 := "set applications application APP-CUSTOM-8443 destination-port 8443"
	if !containsStr(res.ApplicationCommands, want2) {
		t.Errorf("missing %q in %v", want2, res.ApplicationCommands)
	}
}

func TestGenerateRule_NewApplicationMultiTerm(t *testing.T) {
	req := Request{
		RuleName:    "ALLOW-WEB",
		FromZone:    "trust",
		ToZone:      "dmz",
		Action:      ActionPermit,
		Source:      []Address{{Kind: AddrAny}},
		Destination: []Address{{Kind: AddrAny}},
		Applications: []Application{{
			Kind: AppNew, Name: "APP-WEB",
			Terms: []Term{{Protocol: "tcp", Port: "80"}, {Protocol: "tcp", Port: "443"}},
		}},
	}
	res, err := GenerateRule(req)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	want := "set applications application APP-WEB term t1 protocol tcp"
	if !containsStr(res.ApplicationCommands, want) {
		t.Errorf("missing %q in %v", want, res.ApplicationCommands)
	}
	want2 := "set applications application APP-WEB term t2 destination-port 443"
	if !containsStr(res.ApplicationCommands, want2) {
		t.Errorf("missing %q in %v", want2, res.ApplicationCommands)
	}
}

// TestGenerateRule_MultipleApplications covers the actual feature request:
// several protocols/applications on the same rule — a mix of an existing
// application, a second existing application, and a brand-new one, all in
// the same "match application" clause.
func TestGenerateRule_MultipleApplications(t *testing.T) {
	req := Request{
		RuleName:    "ALLOW-MULTI",
		FromZone:    "trust",
		ToZone:      "dmz",
		Action:      ActionPermit,
		Source:      []Address{{Kind: AddrAny}},
		Destination: []Address{{Kind: AddrAny}},
		Applications: []Application{
			{Kind: AppExisting, Name: "junos-http"},
			{Kind: AppExisting, Name: "junos-https"},
			{Kind: AppNew, Name: "APP-CUSTOM-9000", Terms: []Term{{Protocol: "tcp", Port: "9000"}}},
		},
	}
	res, err := GenerateRule(req)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	base := "set security policies from-zone trust to-zone dmz policy ALLOW-MULTI match application "
	for _, name := range []string{"junos-http", "junos-https", "APP-CUSTOM-9000"} {
		if !containsStr(res.PolicyCommands, base+name) {
			t.Errorf("missing %q in %v", base+name, res.PolicyCommands)
		}
	}
	// Only the brand-new application should produce application_commands —
	// the two existing ones are reused as-is.
	wantAppCmd := "set applications application APP-CUSTOM-9000 protocol tcp"
	if !containsStr(res.ApplicationCommands, wantAppCmd) {
		t.Errorf("missing %q in %v", wantAppCmd, res.ApplicationCommands)
	}
	if containsStr(res.ApplicationCommands, "set applications application junos-http protocol tcp") {
		t.Errorf("should not generate a create command for an existing application: %v", res.ApplicationCommands)
	}
}

// TestGenerateRule_ApplicationAnyOverridesList checks the same
// "any wins" convention already used for source/destination: a single
// "any" entry among the applications makes the whole match "any",
// regardless of anything else in the list.
func TestGenerateRule_ApplicationAnyOverridesList(t *testing.T) {
	req := Request{
		RuleName:    "ALLOW-ANY-APP",
		FromZone:    "trust",
		ToZone:      "dmz",
		Action:      ActionPermit,
		Source:      []Address{{Kind: AddrAny}},
		Destination: []Address{{Kind: AddrAny}},
		Applications: []Application{
			{Kind: AppExisting, Name: "junos-http"},
			{Kind: AppAny},
		},
	}
	res, err := GenerateRule(req)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	want := "set security policies from-zone trust to-zone dmz policy ALLOW-ANY-APP match application any"
	if !containsStr(res.PolicyCommands, want) {
		t.Errorf("missing %q in %v", want, res.PolicyCommands)
	}
}

func TestGenerateRule_Rejects(t *testing.T) {
	cases := []Request{
		{RuleName: "bad name!", FromZone: "trust", ToZone: "dmz", Action: ActionPermit,
			Source: []Address{{Kind: AddrAny}}, Destination: []Address{{Kind: AddrAny}},
			Applications: []Application{{Kind: AppAny}}},
		{RuleName: "OK-NAME", FromZone: "", ToZone: "dmz", Action: ActionPermit,
			Source: []Address{{Kind: AddrAny}}, Destination: []Address{{Kind: AddrAny}},
			Applications: []Application{{Kind: AppAny}}},
		{RuleName: "OK-NAME", FromZone: "trust", ToZone: "dmz", Action: "reject",
			Source: []Address{{Kind: AddrAny}}, Destination: []Address{{Kind: AddrAny}},
			Applications: []Application{{Kind: AppAny}}},
		{RuleName: "OK-NAME", FromZone: "trust", ToZone: "dmz", Action: ActionPermit,
			Source: nil, Destination: []Address{{Kind: AddrAny}},
			Applications: []Application{{Kind: AppAny}}},
		{RuleName: "OK-NAME", FromZone: "trust", ToZone: "dmz", Action: ActionPermit,
			Source:       []Address{{Kind: AddrNew, Name: "X", Prefix: "not-an-ip"}},
			Destination:  []Address{{Kind: AddrAny}},
			Applications: []Application{{Kind: AppAny}}},
		{RuleName: "OK-NAME", FromZone: "trust", ToZone: "dmz", Action: ActionPermit,
			Source: []Address{{Kind: AddrAny}}, Destination: []Address{{Kind: AddrAny}},
			Applications: nil}, // no protocol/application picked at all
	}
	for i, req := range cases {
		if _, err := GenerateRule(req); err == nil {
			t.Errorf("case %d: expected an error, got none", i)
		}
	}
}

func TestQuoteAndValidateNewName(t *testing.T) {
	if _, err := validateNewName("bad name", ""); err == nil {
		t.Error("expected an error for a name with a space")
	}
	if _, err := quote("evil\nrm -rf"); err == nil {
		t.Error("expected an error for a name with a newline")
	}
	q, err := quote("SRV-1")
	if err != nil || q != "SRV-1" {
		t.Errorf("quote(\"SRV-1\") = %q, %v", q, err)
	}
}

func containsStr(ss []string, v string) bool {
	for _, s := range ss {
		if s == v {
			return true
		}
	}
	return false
}
