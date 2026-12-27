package provider

import (
	"testing"
	"time"

	"github.com/imohiyoko/iam/shared/port"
)

func TestImpersonationStatus(t *testing.T) {
	now := time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC)
	at := func(d time.Duration) *time.Time { v := now.Add(d); return &v }
	base := port.ImpersonationRequest{PendingUntil: now.Add(time.Hour)}
	cases := map[string]struct {
		edit func(r *port.ImpersonationRequest)
		want string
		live bool
	}{
		"pending":  {func(*port.ImpersonationRequest) {}, RequestPending, true},
		"expired":  {func(r *port.ImpersonationRequest) { r.PendingUntil = now }, RequestExpired, false},
		"approved": {func(r *port.ImpersonationRequest) { r.ApprovedAt, r.EndsAt = at(-time.Minute), at(time.Minute) }, RequestApproved, true},
		"ended":    {func(r *port.ImpersonationRequest) { r.ApprovedAt, r.EndsAt = at(-time.Hour), at(0) }, RequestEnded, false},
		"denied":   {func(r *port.ImpersonationRequest) { r.DeniedAt = at(-time.Minute) }, RequestDenied, false},
		"revoked":  {func(r *port.ImpersonationRequest) { r.RevokedAt = at(-time.Minute) }, RequestRevoked, false},
		"revoked approved": {func(r *port.ImpersonationRequest) {
			r.ApprovedAt, r.EndsAt, r.RevokedAt = at(-time.Minute), at(time.Hour), at(0)
		}, RequestRevoked, false},
	}
	for name, c := range cases {
		r := base
		c.edit(&r)
		if got := ImpersonationStatus(r, now); got != c.want || ImpersonationLive(r, now) != c.live {
			t.Errorf("%s: %s live=%v", name, got, ImpersonationLive(r, now))
		}
	}
	held := base
	held.NotifyHoldUntil = at(time.Hour)
	if !NotifyHeld(held, now) || NotifyHeld(held, now.Add(time.Hour)) || NotifyHeld(base, now) {
		t.Error("NotifyHeld")
	}
}

func TestRequestPolicyWindows(t *testing.T) {
	p := RequestPolicy{WindowDefault: 30 * time.Minute, WindowMax: 2 * time.Hour}
	for name, c := range map[string]struct {
		pol      ExchangePolicy
		def, max time.Duration
	}{
		"realm":             {ExchangePolicy{}, 30 * time.Minute, 2 * time.Hour},
		"client narrower":   {ExchangePolicy{ImpersonationWindowDefault: 120, ImpersonationWindowMax: 300}, 2 * time.Minute, 5 * time.Minute},
		"client max only":   {ExchangePolicy{ImpersonationWindowMax: 600}, 10 * time.Minute, 10 * time.Minute},
		"client over realm": {ExchangePolicy{ImpersonationWindowDefault: 3 * 3600, ImpersonationWindowMax: 4 * 3600}, 2 * time.Hour, 2 * time.Hour},
	} {
		if def, maxW := p.windows(c.pol); def != c.def || maxW != c.max {
			t.Errorf("%s: %v %v", name, def, maxW)
		}
	}
	// 設定が無ければ既定（30 分・2 時間）。
	if def, maxW := (RequestPolicy{}).windows(ExchangePolicy{}); def != DefaultImpersonationWindow || maxW != DefaultImpersonationWindowMax {
		t.Errorf("defaults: %v %v", def, maxW)
	}
}
