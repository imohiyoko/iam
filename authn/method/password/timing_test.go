package password_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/imohiyoko/iam/authn/method/methodtest"
	"github.com/imohiyoko/iam/authn/method/password"
	"github.com/imohiyoko/iam/shared/errs"
	"github.com/imohiyoko/iam/shared/port"
)

// アカウントやパスワードが無くても、有るときと同じ重さの照合をする（design.md 4.9：応答時間を変えない）。
// 照合を省けば桁で速くなるので、最も速かった回どうしを緩い幅で比べる。
func TestMissingAccountTakesAsLong(t *testing.T) {
	ctx := context.Background()
	p := password.Params{Memory: 16 << 10, Time: 1, Threads: 1}
	m, s := &password.Method{Params: p}, &methodtest.Store{}
	h, err := password.Hash(password.Normalize(good), p)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Create(ctx, "usr_1", "", raw(t, password.Data{Hash: h})); err != nil {
		t.Fatal(err)
	}
	e := port.MethodEnv{RealmID: "rlm_1", Usage: port.UsageFirstFactor, Credentials: s, Now: time.Now(),
		Users: &users{m: map[string]string{"alice@example.com": "usr_1", "bob@example.com": "usr_2"}}}
	fastest := func(email string) time.Duration {
		best := time.Duration(0)
		for range 6 { // 1 回目はダミーのハッシュを作る分だけ遅い
			start := time.Now()
			_, err := m.Complete(ctx, e, port.MethodRequest{Payload: raw(t, map[string]string{"email": email, "password": "wrong password here"})})
			d := time.Since(start)
			if !errors.Is(err, errs.AuthenticationFailed) {
				t.Fatalf("%s = %v", email, err)
			}
			if best == 0 || d < best {
				best = d
			}
		}
		return best
	}
	known := fastest("alice@example.com")
	for name, email := range map[string]string{"no account": "nobody@example.com", "no password": "bob@example.com"} {
		if d := fastest(email); d < known/4 {
			t.Errorf("%s: %v, an existing password takes %v", name, d, known)
		}
	}
}
