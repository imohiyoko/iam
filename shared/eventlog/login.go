package eventlog

import (
	"context"
	"maps"

	"github.com/imohiyoko/iam/shared/audit"
)

// DetailActorSID は、別の系列についてのイベント（運営者がほかの人のセッションを失効させたときなど）で、操作した人のログインの
// 系列を残す details の項目（ADR 0136）。
const DetailActorSID = "actor_sid"

type loginKey struct{}

type login struct{ sid, actorID string }

// WithLogin は、この要求を認証したログインの系列（sid）と本人の公開 ID を ctx に入れる。以後 Record は、本人が主体のイベントに
// sid を付ける（ADR 0136）。
func WithLogin(ctx context.Context, sid, actorID string) context.Context {
	return context.WithValue(ctx, loginKey{}, login{sid: sid, actorID: actorID})
}

// withLogin は e にログインの系列を付ける。主体が要求を認証した本人でなければ何もしない（同じブラウザに残っていた別の人の
// セッションを、これからログインする人のイベントに結び付けない）。
func withLogin(ctx context.Context, e *audit.Event) {
	l, _ := ctx.Value(loginKey{}).(login)
	if l.sid == "" || e.Actor.Type != "user" || e.Actor.ID != l.actorID {
		return
	}
	switch e.SID {
	case "":
		e.SID = l.sid
	case l.sid:
	default:
		d := maps.Clone(e.Details)
		if d == nil {
			d = map[string]any{}
		}
		d[DetailActorSID] = l.sid
		e.Details = d
	}
}
