package eventlog_test

import (
	"context"
	"testing"

	"github.com/imohiyoko/iam/internal/testkit"
	"github.com/imohiyoko/iam/shared/audit"
	"github.com/imohiyoko/iam/shared/eventlog"
	"github.com/imohiyoko/iam/shared/port"
)

// 不変条件：監査ログにログインの系列が付くのは、要求を認証した本人が主体のときだけ（ADR 0136）。
func TestRecordAddsLogin(t *testing.T) {
	k := testkit.New(t)
	ctx := eventlog.WithLogin(context.Background(), "ses_me", "usr_me")
	shared := map[string]any{"user_id": "usr_other"}
	for _, c := range []struct {
		name          string
		e             audit.Event
		sid, actorSID any
	}{
		{"own", audit.Event{Actor: audit.Actor{Type: "user", ID: "usr_me"}}, "ses_me", nil},
		{"another user", audit.Event{Actor: audit.Actor{Type: "user", ID: "usr_other"}}, "", nil},
		{"same id, not a user", audit.Event{Actor: audit.Actor{Type: "service_account", ID: "usr_me"}}, "", nil},
		{"system", audit.Event{Actor: audit.Actor{Type: "system"}}, "", nil},
		{"about another login", audit.Event{Actor: audit.Actor{Type: "user", ID: "usr_me"}, SID: "ses_other", Details: shared}, "ses_other", "ses_me"},
		{"about own login", audit.Event{Actor: audit.Actor{Type: "user", ID: "usr_me"}, SID: "ses_me"}, "ses_me", nil},
	} {
		t.Run(c.name, func(t *testing.T) {
			c.e.Type, c.e.Result, c.e.RealmID = "test.event", audit.ResultSuccess, k.RealmID
			var got audit.Event
			if err := k.Storage.Tx(ctx, func(ctx context.Context, tx port.Tx) error {
				var err error
				got, err = eventlog.Record(ctx, tx, k.Clock, c.e)
				return err
			}); err != nil {
				t.Fatal(err)
			}
			if got.SID != c.sid || got.Details[eventlog.DetailActorSID] != c.actorSID {
				t.Fatalf("sid = %q, details = %v", got.SID, got.Details)
			}
		})
	}
	if len(shared) != 1 {
		t.Fatalf("the caller's details were changed: %v", shared)
	}
}
