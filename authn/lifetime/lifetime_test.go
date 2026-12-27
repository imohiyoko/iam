package lifetime

import (
	"testing"
	"time"
)

func TestPick(t *testing.T) {
	p := Policy{
		ByAAL: map[int]Limits{1: {IdleTimeout: time.Hour}, 2: {AbsoluteLifetime: 30 * 24 * time.Hour, IdleTimeout: 24 * time.Hour}},
		Classes: []Class{
			{Name: "synced", AAL: 2, Limits: Limits{IdleTimeout: 2 * time.Hour}},
			{Name: "bound", AAL: 2, Passkey: PasskeyCond{DeviceBound: true}},
			{Name: "vendor", AAL: 2, Passkey: PasskeyCond{AAGUIDs: []string{"a"}, Attested: true}, Limits: Limits{AbsoluteLifetime: time.Hour}},
			{Name: "aal3_only", AAL: 3},
		},
	}
	passkeyAMR := []string{"hwk", "user"} // AAL2
	cases := []struct {
		name  string
		f     Facts
		label string
		want  Limits
		ok    bool
	}{
		{"email code", Facts{AMR: []string{"otp"}}, "aal1", Limits{IdleTimeout: time.Hour}, true},
		{"no setting for aal0", Facts{AMR: []string{"link"}}, "aal0", Limits{}, false},
		{"aal2 without passkey", Facts{AMR: []string{"pwd", "otp", "mfa"}}, "aal2", p.ByAAL[2], true},
		{"synced passkey", Facts{AMR: passkeyAMR, Passkeys: []Passkey{{BackupEligible: true}}}, "synced",
			Limits{AbsoluteLifetime: 30 * 24 * time.Hour, IdleTimeout: 2 * time.Hour}, true},
		{"device-bound passkey", Facts{AMR: passkeyAMR, Passkeys: []Passkey{{}}}, "bound", p.ByAAL[2], true},
		// AAGUID だけ合っても、attestation を確かめていなければ（自己申告）当たらず、弱い側に残る。
		{"self-asserted vendor", Facts{AMR: passkeyAMR, Passkeys: []Passkey{{AAGUID: "a", BackupEligible: true}}}, "synced",
			Limits{AbsoluteLifetime: 30 * 24 * time.Hour, IdleTimeout: 2 * time.Hour}, true},
		{"attested vendor", Facts{AMR: passkeyAMR, Passkeys: []Passkey{{AAGUID: "a", Attested: true}}}, "vendor",
			Limits{AbsoluteLifetime: time.Hour, IdleTimeout: 24 * time.Hour}, true},
		// 細かい段階は AAL を変えない：AAL1 の認証は AAL2 の段階に当たらない。
		{"passkey without uv", Facts{AMR: []string{"hwk"}, Passkeys: []Passkey{{}}}, "aal1", Limits{IdleTimeout: time.Hour}, true},
	}
	for _, c := range cases {
		r, ok := p.Pick(c.f)
		if ok != c.ok || r.Label() != c.label || r.Limits != c.want {
			t.Errorf("%s: got %s %+v %v, want %s %+v %v", c.name, r.Label(), r.Limits, ok, c.label, c.want, c.ok)
		}
	}
}
