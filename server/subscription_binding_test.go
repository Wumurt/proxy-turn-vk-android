package main

import (
	"path/filepath"
	"testing"
	"time"
)

func TestRenewalReleasesOnlyAnExpiredDeviceBinding(t *testing.T) {
	withTestDB(t)
	oldDBFile := dbFile
	dbFile = filepath.Join(t.TempDir(), "passwords.json")
	t.Cleanup(func() { dbFile = oldDBFile })

	const id = "test-device"
	const oldPass = "original-subscription"
	const newPass = "replacement-subscription"
	old := &PasswordEntry{DeviceIDs: []string{id}, MaxDevices: 1}
	replacement := &PasswordEntry{MaxDevices: 1}
	db.Passwords[oldPass], db.Passwords[newPass] = old, replacement
	db.Devices[id] = &ClientDevice{DeviceID: id, RawOwnerID: wrapKeyID(oldPass)}
	setDeviceOwner(db.Devices[id], oldPass)

	releaseExpiredBindingLocked(id, replacement, nil)
	if authorizeDeviceOwnerLocked(id, newPass, false, replacement) || db.Devices[id] == nil {
		t.Fatal("a replacement key took over an active binding")
	}
	if got := diagPasswordStatusLocked(newPass, id); got != diagStatusDeviceLimit {
		t.Fatalf("diagnostic for active owner = %q", got)
	}

	old.ExpiresAt = time.Now().Add(-time.Hour).Unix()
	replacement.DeviceIDs = []string{"another-device"}
	releaseExpiredBindingLocked(id, replacement, nil)
	if db.Devices[id] == nil {
		t.Fatal("a replacement key without a free slot released the binding")
	}

	replacement.DeviceIDs = nil
	if got := diagPasswordStatusLocked(newPass, id); got != diagStatusOK || db.Devices[id] == nil {
		t.Fatalf("diagnostic for expired owner = %q or it changed the binding", got)
	}
	releaseExpiredBindingLocked(id, replacement, nil)
	if db.Devices[id] != nil || db.Passwords[oldPass] != nil ||
		!authorizeDeviceOwnerLocked(id, newPass, false, replacement) || !replacement.canConnectAndBind(id) {
		t.Fatal("replacement could not bind after the original subscription expired")
	}
}
