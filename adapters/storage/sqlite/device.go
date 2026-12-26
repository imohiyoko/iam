package sqlite

import (
	"context"
	"time"

	"github.com/imohiyoko/iam/adapters/storage/sqlite/db"
	"github.com/imohiyoko/iam/shared/port"
)

// knownDevices は本人がログインした端末（authn_known_devices。ADR 0105）。
type knownDevices struct{ q *db.Queries }

func toKnownDevice(r db.AuthnKnownDevice) (port.KnownDevice, error) {
	var p times
	d := port.KnownDevice{ID: r.ID, PublicID: r.PublicID, RealmID: r.RealmID, UserID: r.UserID, Lookup: r.Lookup, Data: r.Data,
		CreatedAt: p.at(r.CreatedAt), LastSeenAt: p.at(r.LastSeenAt)}
	return d, p.err
}

func (r knownDevices) Create(ctx context.Context, d port.KnownDevice) error {
	return mapErr(r.q.CreateKnownDevice(ctx, db.CreateKnownDeviceParams{ID: d.ID, PublicID: d.PublicID, RealmID: d.RealmID, UserID: d.UserID,
		Lookup: nonNil(d.Lookup), Data: nonNil(d.Data), CreatedAt: formatTime(d.CreatedAt), LastSeenAt: formatTime(d.LastSeenAt)}))
}

func (r knownDevices) ListByUser(ctx context.Context, realmID, userID string) ([]port.KnownDevice, error) {
	rs, err := r.q.ListKnownDevicesByUser(ctx, db.ListKnownDevicesByUserParams{RealmID: realmID, UserID: userID})
	return rows(rs, err, toKnownDevice)
}

func (r knownDevices) Seen(ctx context.Context, realmID, id string, data []byte, at time.Time) error {
	n, err := r.q.SeeKnownDevice(ctx, db.SeeKnownDeviceParams{Data: nonNil(data), LastSeenAt: formatTime(at), RealmID: realmID, ID: id})
	return affected(n, err, "device")
}

func (r knownDevices) Delete(ctx context.Context, realmID, id string) error {
	n, err := r.q.DeleteKnownDevice(ctx, db.DeleteKnownDeviceParams{RealmID: realmID, ID: id})
	return affected(n, err, "device")
}

func (r knownDevices) DeleteByUser(ctx context.Context, realmID, userID string) (int, error) {
	n, err := r.q.DeleteKnownDevicesByUser(ctx, db.DeleteKnownDevicesByUserParams{RealmID: realmID, UserID: userID})
	return int(n), mapErr(err)
}

func (r knownDevices) Count(ctx context.Context) (int, error) {
	n, err := r.q.CountKnownDevices(ctx)
	return int(n), mapErr(err)
}

func (r knownDevices) Purge(ctx context.Context, limit int) (int, error) {
	n, err := r.q.PurgeKnownDevices(ctx, int64(limit))
	return int(n), mapErr(err)
}

// networkProfiles はユーザーが普段使う接続元の一覧（authn_network_profiles。ADR 0128）。
type networkProfiles struct{ q *db.Queries }

func toNetworkProfile(r db.AuthnNetworkProfile) (port.NetworkProfile, error) {
	var p times
	n := port.NetworkProfile{RealmID: r.RealmID, UserID: r.UserID, Data: r.Data, UpdatedAt: p.at(r.UpdatedAt)}
	return n, p.err
}

func (r networkProfiles) Get(ctx context.Context, realmID, userID string) (port.NetworkProfile, error) {
	row, err := r.q.GetNetworkProfile(ctx, db.GetNetworkProfileParams{RealmID: realmID, UserID: userID})
	return one(row, err, toNetworkProfile)
}

func (r networkProfiles) Put(ctx context.Context, p port.NetworkProfile) error {
	return mapErr(r.q.PutNetworkProfile(ctx, db.PutNetworkProfileParams{RealmID: p.RealmID, UserID: p.UserID, Data: nonNil(p.Data),
		UpdatedAt: formatTime(p.UpdatedAt)}))
}

func (r networkProfiles) Delete(ctx context.Context, realmID, userID string) error {
	return mapErr(r.q.DeleteNetworkProfile(ctx, db.DeleteNetworkProfileParams{RealmID: realmID, UserID: userID}))
}

func (r networkProfiles) Count(ctx context.Context) (int, error) {
	n, err := r.q.CountNetworkProfiles(ctx)
	return int(n), mapErr(err)
}

func (r networkProfiles) Purge(ctx context.Context, limit int) (int, error) {
	n, err := r.q.PurgeNetworkProfiles(ctx, int64(limit))
	return int(n), mapErr(err)
}

// deviceBlocks は本人が締め出した端末（authn_device_blocks。ADR 0133）。
type deviceBlocks struct{ q *db.Queries }

func toDeviceBlock(r db.AuthnDeviceBlock) (port.DeviceBlock, error) {
	var p times
	b := port.DeviceBlock{ID: r.ID, PublicID: r.PublicID, RealmID: r.RealmID, UserID: r.UserID, Lookup: r.Lookup, DeviceID: r.DeviceID,
		ReportedSID: r.ReportedSid, TargetStartedAt: p.at(r.TargetStartedAt), CreatedAt: p.at(r.CreatedAt), ExpiresAt: p.at(r.ExpiresAt)}
	return b, p.err
}

func (r deviceBlocks) Create(ctx context.Context, b port.DeviceBlock) error {
	return mapErr(r.q.CreateDeviceBlock(ctx, db.CreateDeviceBlockParams{ID: b.ID, PublicID: b.PublicID, RealmID: b.RealmID, UserID: b.UserID,
		Lookup: nonNil(b.Lookup), DeviceID: b.DeviceID, ReportedSid: b.ReportedSID, TargetStartedAt: formatTime(b.TargetStartedAt),
		CreatedAt: formatTime(b.CreatedAt), ExpiresAt: formatTime(b.ExpiresAt)}))
}

func (r deviceBlocks) ListByUser(ctx context.Context, realmID, userID string) ([]port.DeviceBlock, error) {
	rs, err := r.q.ListDeviceBlocksByUser(ctx, db.ListDeviceBlocksByUserParams{RealmID: realmID, UserID: userID})
	return rows(rs, err, toDeviceBlock)
}

func (r deviceBlocks) Find(ctx context.Context, realmID, userID string, lookup []byte) (port.DeviceBlock, error) {
	row, err := r.q.FindDeviceBlock(ctx, db.FindDeviceBlockParams{RealmID: realmID, UserID: userID, Lookup: nonNil(lookup)})
	return one(row, err, toDeviceBlock)
}

func (r deviceBlocks) GetByPublicID(ctx context.Context, realmID, publicID string) (port.DeviceBlock, error) {
	row, err := r.q.GetDeviceBlockByPublicID(ctx, db.GetDeviceBlockByPublicIDParams{RealmID: realmID, PublicID: publicID})
	return one(row, err, toDeviceBlock)
}

func (r deviceBlocks) Delete(ctx context.Context, realmID, id string) error {
	n, err := r.q.DeleteDeviceBlock(ctx, db.DeleteDeviceBlockParams{RealmID: realmID, ID: id})
	return affected(n, err, "device block")
}

func (r deviceBlocks) DeleteByUser(ctx context.Context, realmID, userID string) (int, error) {
	n, err := r.q.DeleteDeviceBlocksByUser(ctx, db.DeleteDeviceBlocksByUserParams{RealmID: realmID, UserID: userID})
	return int(n), mapErr(err)
}

func (r deviceBlocks) Count(ctx context.Context) (int, error) {
	n, err := r.q.CountDeviceBlocks(ctx)
	return int(n), mapErr(err)
}

func (r deviceBlocks) Purge(ctx context.Context, limit int) (int, error) {
	n, err := r.q.PurgeDeviceBlocks(ctx, int64(limit))
	return int(n), mapErr(err)
}
