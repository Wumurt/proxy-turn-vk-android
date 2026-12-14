package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
)

func TestAdminAccessSupportsProfilesWithoutVKHash(t *testing.T) {
	withTestDB(t)
	prevFile := dbFile
	dbFile = filepath.Join(t.TempDir(), "passwords.json")
	t.Cleanup(func() { dbFile = prevFile })
	resetAdminAuth(t)
	setAdminAPIToken("test-token")

	post := func(path string, handler http.HandlerFunc, form url.Values) adminPasswordView {
		t.Helper()
		req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("Authorization", "Bearer test-token")
		res := httptest.NewRecorder()
		handler.ServeHTTP(res, req)
		if res.Code != http.StatusOK {
			t.Fatalf("%s: HTTP %d: %s", path, res.Code, res.Body)
		}
		var view adminPasswordView
		if err := json.Unmarshal(res.Body.Bytes(), &view); err != nil {
			t.Fatal(err)
		}
		return view
	}

	created := post("/admin/passwords", handleAdminCreatePassword, url.Values{"label": {"Teams"}})
	if created.Password == "" || created.VkHash != "" {
		t.Fatalf("invalid Teams profile: %+v", created)
	}
	fields := url.Values{"password": {created.Password}, "vk_hash": {"existing-call-hash"}}
	const updatePath = "/admin/passwords/update"
	if got := post(updatePath, handleAdminUpdatePassword, fields); got.VkHash != "existing-call-hash" {
		t.Fatalf("legacy call hash missing: %+v", got)
	}
	fields.Del("vk_hash")
	fields.Set("label", "Renamed")
	if got := post(updatePath, handleAdminUpdatePassword, fields); got.VkHash != "existing-call-hash" {
		t.Fatalf("omitted VK hash was overwritten: %+v", got)
	}
	fields.Set("vk_hash", "")
	if got := post(updatePath, handleAdminUpdatePassword, fields); got.VkHash != "" {
		t.Fatalf("explicitly cleared VK hash was retained: %+v", got)
	}
}
