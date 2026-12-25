package store

import "time"

// RestoreMappings takes live records in snapshot order. Preserve current access
// decisions, usage, credentials, and any grants issued after the snapshot.
func RestoreMappings(snap MigrationSnapshot, live *MigrationSnapshot, now time.Time) error {
	if len(snap.Members) != len(live.Members) || len(snap.Devices) != len(live.Devices) || len(snap.Grants) != len(live.Grants) {
		return ErrVersionConflict
	}
	for i, old := range snap.Members {
		m := &live.Members[i]
		if old.OwnerID != snap.OwnerID || m.OwnerID != snap.OwnerID || old.MemberID != m.MemberID {
			return ErrVersionConflict
		}
		m.MigratedIntoID = old.MigratedIntoID
		m.LegacyMemberIDs = old.LegacyMemberIDs
		m.UpdatedAt = now
	}
	for i, old := range snap.Devices {
		d := &live.Devices[i]
		if old.OwnerID != snap.OwnerID || d.OwnerID != snap.OwnerID || old.DeviceID != d.DeviceID {
			return ErrVersionConflict
		}
		if d.Status == "migrated" {
			d.Status = old.Status
		}
		d.UpdatedAt = now
	}
	for i, old := range snap.Grants {
		g := &live.Grants[i]
		if old.OwnerID != snap.OwnerID || g.OwnerID != snap.OwnerID || old.GrantID != g.GrantID || old.PublicKey != g.PublicKey || old.NodeKey != g.NodeKey {
			return ErrVersionConflict
		}
		g.MemberID, g.DeviceID, g.IsOwner = old.MemberID, old.DeviceID, old.IsOwner
		g.UpdatedAt = now
	}
	return nil
}
