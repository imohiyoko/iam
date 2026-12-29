package manage

import (
	"context"
	"errors"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/imohiyoko/iam/authz/check"
	"github.com/imohiyoko/iam/authz/role"
	"github.com/imohiyoko/iam/shared/audit"
	"github.com/imohiyoko/iam/shared/errs"
	"github.com/imohiyoko/iam/shared/eventlog"
	"github.com/imohiyoko/iam/shared/feature"
	"github.com/imohiyoko/iam/shared/id"
	"github.com/imohiyoko/iam/shared/port"
)

// アクセスの棚卸し（フィーチャー access_review。ADR 0139）。Org の管理者が、始めたときの付与と Group の所属の写しを1件ずつ見直し、
// 残すか外すかを記録する。操作には org:roles と org:groups の両方が要る（付与と所属の両方を見て、変えるため）。

// AccessReviewFeature はアクセスの棚卸しの宣言（features/accessreview が登録する）。
var AccessReviewFeature = feature.Feature{Name: feature.AccessReview, DataVersion: 1, Requires: []string{feature.Org}}

// EventReviewClosed は棚卸しが終わったこと。期限の後始末の予約にも使う。
const EventReviewClosed = "access_review.closed"

// 上限。
const (
	MaxReviewPeriod    = 366 * 24 * time.Hour
	MaxReviewDecisions = 100 // 1回に見直せる項目
	MaxReviewComment   = 500
	reviewPage         = 500
)

// エラー。
var (
	ErrInvalidDueAt      = errs.WithCode(errs.KindInvalid, "invalid_due_at", "invalid due date")
	ErrInvalidUnreviewed = errs.WithCode(errs.KindInvalid, "invalid_unreviewed", "unreviewed must be keep or remove")
	ErrInvalidDecision   = errs.WithCode(errs.KindInvalid, "invalid_decision", "invalid decision")
	// ErrReviewOpen は、その Org に開いている棚卸しが既にあること。
	ErrReviewOpen   = errs.WithCode(errs.KindConflict, "review_open", "an access review is already open")
	ErrReviewClosed = errs.WithCode(errs.KindFailedPrecondition, "review_closed", "the access review is closed")
	// ErrItemsPending は、見直していない項目が残っていること。
	ErrItemsPending = errs.WithCode(errs.KindFailedPrecondition, "items_pending", "some items are not reviewed yet")
	// ErrItemDecided は、項目の対象がもう無いこと（外した・無くなっていた）。
	ErrItemDecided = errs.WithCode(errs.KindFailedPrecondition, "item_decided", "the access is already gone")
)

// AuthorizeReview は棚卸しの操作（参照を含む）に要る権限を確かめる。
func (s *Service) AuthorizeReview(ctx context.Context, tx port.Tx, sc Scope, a Actor) error {
	if sc.OrgID == "" {
		return errs.New(errs.KindInternal, "access review needs an org")
	}
	if err := s.authorize(ctx, tx, sc, a, "", role.PermOrgRoles, nil); err != nil {
		return err
	}
	return s.authorize(ctx, tx, sc, a, "", role.PermOrgGroups, nil)
}

// StartReview は棚卸しを始める。いまの付与と所属（期限の過ぎたものを除く）を写して項目にする。
// 見直されなかったものを外す設定なら、期限の後始末は始めた人の代わりに外すので、外す付与の IAM の権限を期限まで持っていることを求める。
func (s *Service) StartReview(ctx context.Context, tx port.Tx, sc Scope, a Actor, name string, due time.Time, unreviewed port.AccessReviewDefault) (port.AccessReview, error) {
	name, err := NormalizeName(name)
	if err != nil {
		return port.AccessReview{}, err
	}
	now := s.Clock.Now()
	if !due.After(now) || due.After(now.Add(MaxReviewPeriod)) {
		return port.AccessReview{}, ErrInvalidDueAt
	}
	if unreviewed != port.AccessReviewKeep && unreviewed != port.AccessReviewRemove {
		return port.AccessReview{}, ErrInvalidUnreviewed
	}
	if err := s.AuthorizeReview(ctx, tx, sc, a); err != nil {
		return port.AccessReview{}, err
	}
	items, perms, err := s.snapshot(ctx, tx, sc, now)
	if err != nil {
		return port.AccessReview{}, err
	}
	if unreviewed == port.AccessReviewRemove {
		if err := s.authorizeUntil(ctx, tx, sc, a, "", role.PermOrgRoles, perms, &due); err != nil {
			return port.AccessReview{}, err
		}
	}
	r := port.AccessReview{ID: id.New(id.AccessReview), PublicID: id.NewExternal(id.AccessReview), RealmID: sc.RealmID, OrgID: sc.OrgID, Name: name,
		Unreviewed: unreviewed, Status: port.AccessReviewOpen, CreatedByType: a.Audit.Type, CreatedBy: a.Audit.ID, CreatedAt: now, DueAt: due}
	if err := tx.AccessReviews().Create(ctx, r, items); errors.Is(err, errs.Conflict) {
		return port.AccessReview{}, ErrReviewOpen
	} else if err != nil {
		return port.AccessReview{}, err
	}
	if err := eventlog.Schedule(ctx, tx, s.Clock, r.RealmID, "access_review:"+r.PublicID, EventReviewClosed, due,
		map[string]any{"review_id": r.PublicID, "org_id": sc.OrgPublicID}); err != nil {
		return port.AccessReview{}, err
	}
	return r, s.record(ctx, tx, sc, a, "access_review.started", map[string]any{"review_id": r.PublicID, "name": r.Name,
		"due_at": due.UTC().Format(time.RFC3339Nano), "unreviewed": string(unreviewed), "items": len(items)})
}

// snapshot は Org の付与と所属を項目にし、付与のロールの権限（重複を除く）も返す。Org の範囲のものだけを見る（realm の範囲の付与と
// Group は運営者のもので、Org の管理者には見せない）。
func (s *Service) snapshot(ctx context.Context, tx port.Tx, sc Scope, now time.Time) ([]port.AccessReviewItem, []string, error) {
	var items []port.AccessReviewItem
	var perms []string
	add := func(i port.AccessReviewItem) {
		i.Seq, i.State = len(items)+1, port.ReviewPending
		items = append(items, i)
	}
	bs, err := tx.RoleBindings().ListByOrg(ctx, sc.RealmID, sc.OrgID)
	if err != nil {
		return nil, nil, err
	}
	roles := map[string]port.Role{}
	for _, b := range bs {
		if b.Valid.Expired(now) {
			continue
		}
		r, ok := roles[b.Role]
		if !ok {
			if bi, builtin := role.Lookup(b.Role); builtin {
				r = port.Role{PublicID: bi.Name, Name: bi.Name, Permissions: bi.Permissions}
			} else if r, err = tx.Roles().Get(ctx, sc.RealmID, b.Role); err != nil && !errors.Is(err, errs.NotFound) {
				return nil, nil, err
			}
			roles[b.Role] = r
			perms = append(perms, r.Permissions...)
		}
		pid, err := PrincipalPublicID(ctx, tx, sc.RealmID, b.PrincipalType, b.PrincipalID)
		if err != nil {
			return nil, nil, err
		}
		add(port.AccessReviewItem{Kind: port.ReviewRoleBinding, BindingID: b.PublicID, Role: r.PublicID, RoleName: r.Name, ResourceType: b.ResourceType,
			ResourceID: b.ResourceID, PrincipalType: b.PrincipalType, PrincipalID: pid, Valid: b.Valid, GrantedAt: b.CreatedAt})
	}
	gs, err := tx.Groups().ListByOrg(ctx, sc.RealmID, sc.OrgID)
	if err != nil {
		return nil, nil, err
	}
	for _, g := range gs {
		ms, err := tx.Groups().ListMembers(ctx, sc.RealmID, g.ID)
		if err != nil {
			return nil, nil, err
		}
		for _, m := range ms {
			if m.Valid.Expired(now) {
				continue
			}
			pid, err := PrincipalPublicID(ctx, tx, sc.RealmID, m.MemberType, m.MemberID)
			if err != nil {
				return nil, nil, err
			}
			add(port.AccessReviewItem{Kind: port.ReviewGroupMember, GroupID: g.PublicID, GroupName: g.Name, PrincipalType: m.MemberType, PrincipalID: pid,
				Valid: m.Valid, GrantedAt: m.CreatedAt})
		}
	}
	slices.Sort(perms)
	return items, slices.Compact(perms), nil
}

// reviewOpen は、棚卸しがまだ見直せるか。期限は時刻から決める（後始末の遅れに依らない）。
func (s *Service) reviewOpen(r port.AccessReview) error {
	if r.Status != port.AccessReviewOpen || !s.Clock.Now().Before(r.DueAt) {
		return ErrReviewClosed
	}
	return nil
}

// Review は Org の棚卸しを公開 ID で返す。別の Org のものは無いものとして扱う。
func (s *Service) Review(ctx context.Context, tx port.Tx, sc Scope, a Actor, publicID string) (port.AccessReview, error) {
	if err := s.AuthorizeReview(ctx, tx, sc, a); err != nil {
		return port.AccessReview{}, err
	}
	return tx.AccessReviews().Get(ctx, sc.RealmID, sc.OrgID, publicID)
}

// Decide は項目をまとめて見直す。1つでも見直せなければ全体を断る。外すときは、対象をその場で消す（1件ずつ消すのと同じ権限が要る）。
// 対象がもう無い項目は ReviewGone になる。残すとした項目は、開いている間は見直し直せる。
func (s *Service) Decide(ctx context.Context, tx port.Tx, sc Scope, a Actor, publicID string, seqs []int, keep bool, comment string) ([]port.AccessReviewItem, error) {
	comment = strings.TrimSpace(comment)
	if len(seqs) == 0 || len(seqs) > MaxReviewDecisions || !utf8.ValidString(comment) || utf8.RuneCountInString(comment) > MaxReviewComment ||
		strings.ContainsRune(comment, 0) {
		return nil, ErrInvalidDecision
	}
	r, err := s.Review(ctx, tx, sc, a, publicID)
	if err != nil {
		return nil, err
	}
	if err := s.reviewOpen(r); err != nil {
		return nil, err
	}
	seqs = slices.Clone(seqs)
	slices.Sort(seqs)
	out := make([]port.AccessReviewItem, 0, len(seqs))
	for _, seq := range slices.Compact(seqs) {
		i, err := tx.AccessReviews().GetItem(ctx, r.RealmID, r.ID, seq)
		if err != nil {
			return nil, err
		}
		if i.State != port.ReviewPending && i.State != port.ReviewKept {
			return nil, ErrItemDecided
		}
		if i, err = s.decide(ctx, tx, sc, a, r, i, keep, comment); err != nil {
			return nil, err
		}
		out = append(out, i)
	}
	return out, nil
}

func (s *Service) decide(ctx context.Context, tx port.Tx, sc Scope, a Actor, r port.AccessReview, i port.AccessReviewItem, keep bool, comment string) (port.AccessReviewItem, error) {
	extra := map[string]any{"review_id": r.PublicID}
	i.State = port.ReviewKept
	switch i.Kind {
	case port.ReviewRoleBinding:
		b, ok, err := reviewedBinding(ctx, tx, r, i)
		switch {
		case err != nil:
			return i, err
		case !ok || b.Valid.Expired(s.Clock.Now()):
			i.State = port.ReviewGone
		case !keep:
			i.State = port.ReviewRemoved
			perms, err := bindingPermissions(ctx, tx, b)
			if err != nil {
				return i, err
			}
			if err := s.authorize(ctx, tx, sc, a, "", role.PermOrgRoles, perms); err != nil {
				return i, err
			}
			if err := s.unbind(ctx, tx, sc, a, b, i.PrincipalID, extra); err != nil {
				return i, err
			}
		}
	case port.ReviewGroupMember:
		g, t, m, ok, err := reviewedMember(ctx, tx, r, i)
		switch {
		case err != nil:
			return i, err
		case !ok || m.Valid.Expired(s.Clock.Now()):
			i.State = port.ReviewGone
		case !keep:
			i.State = port.ReviewRemoved
			perms, err := s.effectiveGroupPermissions(ctx, tx, sc.RealmID, g)
			if err != nil {
				return i, err
			}
			if err := s.authorize(ctx, tx, sc, a, "", role.PermOrgGroups, perms); err != nil {
				return i, err
			}
			if err := s.removeMember(ctx, tx, sc, a, g, t, extra); err != nil {
				return i, err
			}
		}
	default:
		return i, errs.New(errs.KindInternal, "unknown access review item kind %q", i.Kind)
	}
	now := s.Clock.Now()
	i.DecidedByType, i.DecidedBy, i.DecidedAt, i.Comment = a.Audit.Type, a.Audit.ID, &now, comment
	if err := tx.AccessReviews().SetDecision(ctx, i); err != nil {
		return i, err
	}
	details := itemDetails(r, i)
	// 自分の権限を自分で見直したことは、監査で見分けられるようにする（断らない。管理者が1人の Org では、ほかに見直せる人がいない）。
	if a.Principal.Type == i.PrincipalType && a.Audit.ID == i.PrincipalID {
		details["self_review"] = true
	}
	return i, s.record(ctx, tx, sc, a, "access_review.item_reviewed", details)
}

// itemDetails は項目を監査ログの詳細にする。コメントは個人情報を含みうるので、付いていることも含めて出さない。
func itemDetails(r port.AccessReview, i port.AccessReviewItem) map[string]any {
	d := map[string]any{"review_id": r.PublicID, "item": i.Seq, "result": string(i.State), "principal_type": string(i.PrincipalType), "principal_id": i.PrincipalID}
	if i.Kind == port.ReviewRoleBinding {
		d["binding_id"], d["role"] = i.BindingID, i.Role
	} else {
		d["group_id"] = i.GroupID
	}
	return d
}

// bindingPermissions は付与のロールの権限。消えたロールなら空。
func bindingPermissions(ctx context.Context, tx port.Tx, b port.RoleBinding) ([]string, error) {
	if bi, ok := role.Lookup(b.Role); ok {
		return bi.Permissions, nil
	}
	r, err := tx.Roles().Get(ctx, b.RealmID, b.Role)
	if errors.Is(err, errs.NotFound) {
		return nil, nil
	}
	return r.Permissions, err
}

// reviewedBinding は項目の付与。もう無ければ ok は false。
func reviewedBinding(ctx context.Context, tx port.Tx, r port.AccessReview, i port.AccessReviewItem) (port.RoleBinding, bool, error) {
	b, err := tx.RoleBindings().GetByPublicID(ctx, r.RealmID, i.BindingID)
	if errors.Is(err, errs.NotFound) || (err == nil && b.OrgID != r.OrgID) {
		return port.RoleBinding{}, false, nil
	}
	return b, err == nil, err
}

// reviewedMember は項目の所属。もう無いか、外して付け直されていれば ok は false。
func reviewedMember(ctx context.Context, tx port.Tx, r port.AccessReview, i port.AccessReviewItem) (port.Group, Target, port.GroupMember, bool, error) {
	none := func(err error) (port.Group, Target, port.GroupMember, bool, error) {
		if errors.Is(err, errs.NotFound) {
			err = nil
		}
		return port.Group{}, Target{}, port.GroupMember{}, false, err
	}
	g, err := tx.Groups().GetByPublicID(ctx, r.RealmID, i.GroupID)
	if err != nil || g.OrgID != r.OrgID {
		return none(err)
	}
	memberID := i.PrincipalID // サービスアカウントの ID は外部 ID（ADR 0045）
	switch i.PrincipalType {
	case port.PrincipalUser:
		u, err := tx.Users().GetByPublicID(ctx, r.RealmID, i.PrincipalID)
		if err != nil {
			return none(err)
		}
		memberID = u.ID
	case port.PrincipalGroup:
		c, err := tx.Groups().GetByPublicID(ctx, r.RealmID, i.PrincipalID)
		if err != nil {
			return none(err)
		}
		memberID = c.ID
	}
	ms, err := tx.Groups().ListMembers(ctx, r.RealmID, g.ID)
	if err != nil {
		return none(err)
	}
	for _, m := range ms {
		if m.MemberType == i.PrincipalType && m.MemberID == memberID && m.CreatedAt.Equal(i.GrantedAt) {
			return g, Target{Principal: check.Principal{Type: m.MemberType, ID: m.MemberID}, PublicID: i.PrincipalID}, m, true, nil
		}
	}
	return none(nil)
}

// CompleteReview は、すべての項目を見直した棚卸しを期限の前に終える。
func (s *Service) CompleteReview(ctx context.Context, tx port.Tx, sc Scope, a Actor, publicID string) (port.AccessReview, error) {
	return s.endReview(ctx, tx, sc, a, publicID, port.AccessReviewCompleted)
}

// CancelReview は棚卸しを途中でやめる。見直した結果（外したものを含む）はそのまま残り、見直していないものには触れない。
func (s *Service) CancelReview(ctx context.Context, tx port.Tx, sc Scope, a Actor, publicID string) (port.AccessReview, error) {
	return s.endReview(ctx, tx, sc, a, publicID, port.AccessReviewCancelled)
}

func (s *Service) endReview(ctx context.Context, tx port.Tx, sc Scope, a Actor, publicID string, status port.AccessReviewStatus) (port.AccessReview, error) {
	r, err := s.Review(ctx, tx, sc, a, publicID)
	if err != nil {
		return r, err
	}
	if err := s.reviewOpen(r); err != nil {
		return r, err
	}
	counts, err := tx.AccessReviews().CountItems(ctx, r.RealmID, r.ID)
	if err != nil {
		return r, err
	}
	if status == port.AccessReviewCompleted && counts[port.ReviewPending] > 0 {
		return r, ErrItemsPending
	}
	now := s.Clock.Now()
	if err := tx.AccessReviews().Close(ctx, r.RealmID, r.ID, status, now); err != nil {
		return r, err
	}
	r.Status, r.ClosedAt = status, &now
	details := map[string]any{"review_id": r.PublicID}
	closedDetails(details, status, counts)
	return r, s.record(ctx, tx, sc, a, EventReviewClosed, details)
}

func closedDetails(details map[string]any, status port.AccessReviewStatus, counts map[port.AccessReviewState]int) {
	items := map[string]any{}
	for k, n := range counts {
		items[string(k)] = n
	}
	details["status"], details["items"] = string(status), items
}

// ReviewDue は期限の来た棚卸しを閉じる（eventlog.Handler）。見直されていない項目を、始めたときに選んだとおりに残すか外す。
// 先に閉じていれば何もしない。
func (s *Service) ReviewDue(ctx context.Context, tx port.Tx, e port.ScheduledEvent, details map[string]any) error {
	publicID, _ := details["review_id"].(string)
	orgID, _ := details["org_id"].(string)
	now := s.Clock.Now()
	r, err := tx.AccessReviews().GetByPublicID(ctx, e.RealmID, publicID)
	if errors.Is(err, errs.NotFound) || (err == nil && (r.Status != port.AccessReviewOpen || now.Before(r.DueAt))) {
		return eventlog.ErrSkip
	}
	if err != nil {
		return err
	}
	sc := Scope{RealmID: r.RealmID, OrgID: r.OrgID, OrgPublicID: orgID}
	status := port.AccessReviewCompleted
	for after := 0; ; {
		items, err := tx.AccessReviews().ListItems(ctx, r.RealmID, r.ID, port.ReviewPending, after, reviewPage)
		if err != nil {
			return err
		}
		for _, i := range items {
			after, status = i.Seq, port.AccessReviewExpired
			if err := s.settle(ctx, tx, sc, r, i, now); err != nil {
				return err
			}
		}
		if len(items) < reviewPage {
			break
		}
	}
	if err := tx.AccessReviews().Close(ctx, r.RealmID, r.ID, status, now); err != nil {
		return err
	}
	counts, err := tx.AccessReviews().CountItems(ctx, r.RealmID, r.ID)
	if err != nil {
		return err
	}
	closedDetails(details, status, counts)
	return nil
}

// settle は見直されないまま期限の来た項目を片付ける。外したものは1件ずつ role.revoked・group.member_removed に残る。
func (s *Service) settle(ctx context.Context, tx port.Tx, sc Scope, r port.AccessReview, i port.AccessReviewItem, now time.Time) error {
	system := Actor{Audit: audit.Actor{Type: "system"}}
	extra := map[string]any{"review_id": r.PublicID}
	remove := r.Unreviewed == port.AccessReviewRemove
	i.State, i.DecidedAt = port.ReviewUnreviewedKept, &now
	if remove {
		i.State = port.ReviewUnreviewedRemoved
	}
	if i.Kind == port.ReviewRoleBinding {
		b, ok, err := reviewedBinding(ctx, tx, r, i)
		switch {
		case err != nil:
			return err
		case !ok || b.Valid.Expired(now):
			i.State = port.ReviewGone
		case remove:
			if err := s.unbind(ctx, tx, sc, system, b, i.PrincipalID, extra); err != nil {
				return err
			}
		}
	} else {
		g, t, m, ok, err := reviewedMember(ctx, tx, r, i)
		switch {
		case err != nil:
			return err
		case !ok || m.Valid.Expired(now):
			i.State = port.ReviewGone
		case remove:
			if err := s.removeMember(ctx, tx, sc, system, g, t, extra); err != nil {
				return err
			}
		}
	}
	return tx.AccessReviews().SetDecision(ctx, i)
}
