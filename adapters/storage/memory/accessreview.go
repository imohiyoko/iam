package memory

import (
	"cmp"
	"context"
	"slices"
	"strings"
	"time"

	"github.com/imohiyoko/iam/shared/errs"
	"github.com/imohiyoko/iam/shared/port"
)

// アクセスの棚卸し（ADR 0139）。

type accessReviews struct{ t *tx }

type reviewItemKey struct {
	reviewID string
	seq      int
}

func (r accessReviews) Create(_ context.Context, x port.AccessReview, items []port.AccessReviewItem) error {
	for _, o := range r.t.s.accessReviews {
		if o.ID == x.ID || (o.RealmID == x.RealmID && (o.PublicID == x.PublicID ||
			(o.OrgID == x.OrgID && o.Status == port.AccessReviewOpen && x.Status == port.AccessReviewOpen))) {
			return errs.New(errs.KindConflict, "access review exists")
		}
	}
	setKey(r.t, r.t.s.accessReviews, x.ID, x)
	for _, i := range items {
		i.RealmID, i.ReviewID = x.RealmID, x.ID
		k := reviewItemKey{x.ID, i.Seq}
		if _, ok := r.t.s.accessReviewItems[k]; ok {
			return errs.New(errs.KindConflict, "access review item exists")
		}
		setKey(r.t, r.t.s.accessReviewItems, k, i)
	}
	return nil
}

func (r accessReviews) GetByPublicID(_ context.Context, realmID, publicID string) (port.AccessReview, error) {
	for _, x := range r.t.s.accessReviews {
		if x.RealmID == realmID && x.PublicID == publicID {
			return x, nil
		}
	}
	return port.AccessReview{}, errs.New(errs.KindNotFound, "access review")
}

func (r accessReviews) Get(ctx context.Context, realmID, orgID, publicID string) (port.AccessReview, error) {
	x, err := r.GetByPublicID(ctx, realmID, publicID)
	if err == nil && x.OrgID != orgID {
		return port.AccessReview{}, errs.New(errs.KindNotFound, "access review")
	}
	return x, err
}

func (r accessReviews) List(_ context.Context, realmID, orgID string, limit int) ([]port.AccessReview, error) {
	out := []port.AccessReview{}
	for _, x := range r.t.s.accessReviews {
		if x.RealmID == realmID && x.OrgID == orgID {
			out = append(out, x)
		}
	}
	slices.SortFunc(out, func(a, b port.AccessReview) int {
		return cmp.Or(b.CreatedAt.Compare(a.CreatedAt), strings.Compare(b.ID, a.ID))
	})
	return out[:min(limit, len(out))], nil
}

func (r accessReviews) Close(_ context.Context, realmID, id string, status port.AccessReviewStatus, at time.Time) error {
	x, ok := r.t.s.accessReviews[id]
	if !ok || x.RealmID != realmID || x.Status != port.AccessReviewOpen {
		return errs.New(errs.KindNotFound, "access review")
	}
	x.Status, x.ClosedAt = status, &at
	setKey(r.t, r.t.s.accessReviews, id, x)
	return nil
}

func (r accessReviews) items(ok func(port.AccessReviewItem) bool) []port.AccessReviewItem {
	out := []port.AccessReviewItem{}
	for _, x := range r.t.s.accessReviewItems {
		if ok(x) {
			out = append(out, x)
		}
	}
	slices.SortFunc(out, func(a, b port.AccessReviewItem) int {
		return cmp.Or(strings.Compare(a.ReviewID, b.ReviewID), a.Seq-b.Seq)
	})
	return out
}

func (r accessReviews) ListItems(_ context.Context, realmID, reviewID string, state port.AccessReviewState, after, limit int) ([]port.AccessReviewItem, error) {
	out := r.items(func(x port.AccessReviewItem) bool {
		return x.RealmID == realmID && x.ReviewID == reviewID && x.Seq > after && (state == "" || x.State == state)
	})
	return out[:min(limit, len(out))], nil
}

func (r accessReviews) GetItem(_ context.Context, realmID, reviewID string, seq int) (port.AccessReviewItem, error) {
	x, ok := r.t.s.accessReviewItems[reviewItemKey{reviewID, seq}]
	if !ok || x.RealmID != realmID {
		return port.AccessReviewItem{}, errs.New(errs.KindNotFound, "access review item")
	}
	return x, nil
}

func (r accessReviews) SetDecision(ctx context.Context, i port.AccessReviewItem) error {
	x, err := r.GetItem(ctx, i.RealmID, i.ReviewID, i.Seq)
	if err != nil {
		return err
	}
	x.State, x.DecidedByType, x.DecidedBy, x.DecidedAt, x.Comment = i.State, i.DecidedByType, i.DecidedBy, i.DecidedAt, i.Comment
	setKey(r.t, r.t.s.accessReviewItems, reviewItemKey{i.ReviewID, i.Seq}, x)
	return nil
}

func (r accessReviews) CountItems(_ context.Context, realmID, reviewID string) (map[port.AccessReviewState]int, error) {
	out := map[port.AccessReviewState]int{}
	for _, x := range r.t.s.accessReviewItems {
		if x.RealmID == realmID && x.ReviewID == reviewID {
			out[x.State]++
		}
	}
	return out, nil
}

func (r accessReviews) DeleteByOrg(_ context.Context, realmID, orgID string) error {
	for id, x := range r.t.s.accessReviews {
		if x.RealmID != realmID || x.OrgID != orgID {
			continue
		}
		for _, i := range r.items(func(i port.AccessReviewItem) bool { return i.ReviewID == id }) {
			deleteKey(r.t, r.t.s.accessReviewItems, reviewItemKey{id, i.Seq})
		}
		deleteKey(r.t, r.t.s.accessReviews, id)
	}
	return nil
}

func (r accessReviews) Count(context.Context) (int, error) {
	return len(r.t.s.accessReviews) + len(r.t.s.accessReviewItems), nil
}

func (r accessReviews) Purge(_ context.Context, limit int) (int, error) {
	n := 0
	for _, i := range r.items(func(port.AccessReviewItem) bool { return true }) {
		if n == limit {
			return n, nil
		}
		deleteKey(r.t, r.t.s.accessReviewItems, reviewItemKey{i.ReviewID, i.Seq})
		n++
	}
	for id := range r.t.s.accessReviews {
		if n == limit {
			return n, nil
		}
		deleteKey(r.t, r.t.s.accessReviews, id)
		n++
	}
	return n, nil
}
