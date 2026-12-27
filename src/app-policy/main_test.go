package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestReadFilters(t *testing.T) {
	path := filepath.Join(t.TempDir(), "prefs.xml")
	const fixture = `<map><string name="filtering_permissions_list">[{"packageNames":["org.example.app"],"filterHttpsTraffic":false}]</string></map>`
	if err := os.WriteFile(path, []byte(fixture), 0600); err != nil {
		t.Fatal(err)
	}
	rules, err := permissions(path)
	if err != nil || len(rules) != 1 || !disabled(rules[0].FilterHTTPSTraffic) || disabled(rules[0].BlockAds) {
		t.Fatalf("unexpected filter settings %v, error %v", rules, err)
	}
	if err := os.WriteFile(path, []byte("<map>"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := permissions(path); err == nil {
		t.Fatal("truncated preferences accepted")
	}
}

func TestPackageUIDs(t *testing.T) {
	path := filepath.Join(t.TempDir(), "packages.list")
	const fixture = "org.example.service 10100 0 /data/test\norg.example.peer 10100 0\nbad nope\nroot 0\n"
	if err := os.WriteFile(path, []byte(fixture), 0600); err != nil {
		t.Fatal(err)
	}
	uids, err := packageUIDs(path)
	if err != nil || len(uids) != 2 || uids["org.example.service"] != 10100 || uids["org.example.peer"] != 10100 {
		t.Fatalf("unexpected UID map %v, error %v", uids, err)
	}
}
