package memory

import (
	"bytes"
	"context"
	"sort"
	"time"

	"github.com/imohiyoko/iam/shared/errs"
	"github.com/imohiyoko/iam/shared/port"
)

// knownDevices は本人がログインした端末（ADR 0105）。
type knownDevices struct{ t *tx }

func cloneDevice(d port.KnownDevice) port.KnownDevice {
	d.Lookup, d.Data = bytes.Clone(d.Lookup), bytes.Clone(d.Data)
	return d
}

func (r knownDevices) Create(_ context.Context, d port.KnownDevice) error {
	if _, ok := r.t.s.devices[d.ID]; ok {
		return errs.New(errs.KindConflict, "device %s exists", d.ID)
	}
	for _, x := range r.t.s.devices {
		if x.RealmID != d.RealmID {
			continue
		}
		if x.PublicID == d.PublicID {
			return errs.New(errs.KindConflict, "device public id exists in realm")
		}
		if x.UserID == d.UserID && bytes.Equal(x.Lookup, d.Lookup) {
			return errs.New(errs.KindConflict, "device lookup exists for user")
		}
	}
	setKey(r.t, r.t.s.devices, d.ID, cloneDevice(d))
	return nil
}

func (r knownDevices) ListByUser(_ context.Context, realmID, userID string) ([]port.KnownDevice, error) {
	var out []port.KnownDevice
	for _, x := range r.t.s.devices {
		if x.RealmID == realmID && x.UserID == userID {
			out = append(out, cloneDevice(x))
		}
	}
	sortByCreated(out, func(x port.KnownDevice) (time.Time, string) { return x.CreatedAt, x.ID })
	return out, nil
}

func (r knownDevices) Seen(_ context.Context, realmID, id string, data []byte, at time.Time) error {
	d, err := get(r.t.s.devices, realmID, id, func(d port.KnownDevice) string { return d.RealmID }, "device")
	if err != nil {
		return err
	}
	d = cloneDevice(d)
	d.Data, d.LastSeenAt = bytes.Clone(data), at
	setKey(r.t, r.t.s.devices, id, d)
	return nil
}

func (r knownDevices) Delete(_ context.Context, realmID, id string) error {
	if _, err := get(r.t.s.devices, realmID, id, func(d port.KnownDevice) string { return d.RealmID }, "device"); err != nil {
		return err
	}
	deleteKey(r.t, r.t.s.devices, id)
	return nil
}

func (r knownDevices) DeleteByUser(_ context.Context, realmID, userID string) (int, error) {
	var keys []string
	for k, x := range r.t.s.devices {
		if x.RealmID == realmID && x.UserID == userID {
			keys = append(keys, k)
		}
	}
	for _, k := range keys {
		deleteKey(r.t, r.t.s.devices, k)
	}
	return len(keys), nil
}

func (r knownDevices) Count(context.Context) (int, error) { return len(r.t.s.devices), nil }

func (r knownDevices) Purge(_ context.Context, limit int) (int, error) {
	keys := make([]string, 0, len(r.t.s.devices))
	for k := range r.t.s.devices {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	if len(keys) > limit {
		keys = keys[:max(limit, 0)]
	}
	for _, k := range keys {
		deleteKey(r.t, r.t.s.devices, k)
	}
	return len(keys), nil
}

// networkProfiles はユーザーが普段使う接続元の一覧（ADR 0128）。
type networkProfiles struct{ t *tx }

func profileKey(realmID, userID string) string { return realmID + "\x00" + userID }

func (r networkProfiles) Get(_ context.Context, realmID, userID string) (port.NetworkProfile, error) {
	p, ok := r.t.s.networkProfiles[profileKey(realmID, userID)]
	if !ok {
		return port.NetworkProfile{}, errs.New(errs.KindNotFound, "network profile")
	}
	p.Data = bytes.Clone(p.Data)
	return p, nil
}

func (r networkProfiles) Put(_ context.Context, p port.NetworkProfile) error {
	p.Data = bytes.Clone(p.Data)
	setKey(r.t, r.t.s.networkProfiles, profileKey(p.RealmID, p.UserID), p)
	return nil
}

func (r networkProfiles) Delete(_ context.Context, realmID, userID string) error {
	deleteKey(r.t, r.t.s.networkProfiles, profileKey(realmID, userID))
	return nil
}

func (r networkProfiles) Count(context.Context) (int, error) { return len(r.t.s.networkProfiles), nil }

func (r networkProfiles) Purge(_ context.Context, limit int) (int, error) {
	keys := make([]string, 0, len(r.t.s.networkProfiles))
	for k := range r.t.s.networkProfiles {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	if len(keys) > limit {
		keys = keys[:max(limit, 0)]
	}
	for _, k := range keys {
		deleteKey(r.t, r.t.s.networkProfiles, k)
	}
	return len(keys), nil
}

// deviceBlocks は本人が締め出した端末（ADR 0133）。
type deviceBlocks struct{ t *tx }

func cloneBlock(b port.DeviceBlock) port.DeviceBlock {
	b.Lookup = bytes.Clone(b.Lookup)
	return b
}

func (r deviceBlocks) Create(_ context.Context, b port.DeviceBlock) error {
	if _, ok := r.t.s.deviceBlocks[b.ID]; ok {
		return errs.New(errs.KindConflict, "device block %s exists", b.ID)
	}
	for _, x := range r.t.s.deviceBlocks {
		if x.RealmID != b.RealmID {
			continue
		}
		if x.PublicID == b.PublicID {
			return errs.New(errs.KindConflict, "device block public id exists in realm")
		}
		if x.UserID == b.UserID && bytes.Equal(x.Lookup, b.Lookup) {
			return errs.New(errs.KindConflict, "device block exists for user")
		}
	}
	setKey(r.t, r.t.s.deviceBlocks, b.ID, cloneBlock(b))
	return nil
}

func (r deviceBlocks) ListByUser(_ context.Context, realmID, userID string) ([]port.DeviceBlock, error) {
	var out []port.DeviceBlock
	for _, x := range r.t.s.deviceBlocks {
		if x.RealmID == realmID && x.UserID == userID {
			out = append(out, cloneBlock(x))
		}
	}
	sortByCreated(out, func(x port.DeviceBlock) (time.Time, string) { return x.CreatedAt, x.ID })
	return out, nil
}

func (r deviceBlocks) Find(_ context.Context, realmID, userID string, lookup []byte) (port.DeviceBlock, error) {
	for _, x := range r.t.s.deviceBlocks {
		if x.RealmID == realmID && x.UserID == userID && bytes.Equal(x.Lookup, lookup) {
			return cloneBlock(x), nil
		}
	}
	return port.DeviceBlock{}, errs.New(errs.KindNotFound, "device block")
}

func (r deviceBlocks) GetByPublicID(_ context.Context, realmID, publicID string) (port.DeviceBlock, error) {
	for _, x := range r.t.s.deviceBlocks {
		if x.RealmID == realmID && x.PublicID == publicID {
			return cloneBlock(x), nil
		}
	}
	return port.DeviceBlock{}, errs.New(errs.KindNotFound, "device block")
}

func (r deviceBlocks) Delete(_ context.Context, realmID, id string) error {
	if _, err := get(r.t.s.deviceBlocks, realmID, id, func(b port.DeviceBlock) string { return b.RealmID }, "device block"); err != nil {
		return err
	}
	deleteKey(r.t, r.t.s.deviceBlocks, id)
	return nil
}

func (r deviceBlocks) DeleteByUser(_ context.Context, realmID, userID string) (int, error) {
	var keys []string
	for k, x := range r.t.s.deviceBlocks {
		if x.RealmID == realmID && x.UserID == userID {
			keys = append(keys, k)
		}
	}
	for _, k := range keys {
		deleteKey(r.t, r.t.s.deviceBlocks, k)
	}
	return len(keys), nil
}

func (r deviceBlocks) Count(context.Context) (int, error) { return len(r.t.s.deviceBlocks), nil }

func (r deviceBlocks) Purge(_ context.Context, limit int) (int, error) {
	keys := make([]string, 0, len(r.t.s.deviceBlocks))
	for k := range r.t.s.deviceBlocks {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	if len(keys) > limit {
		keys = keys[:max(limit, 0)]
	}
	for _, k := range keys {
		deleteKey(r.t, r.t.s.deviceBlocks, k)
	}
	return len(keys), nil
}
