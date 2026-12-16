package main

import (
	"testing"
)

func TestParseOptions(t *testing.T) {
	opts, err := parseOptions([]string{
		"-version", "1",
		"-operator-id", "44444444-4444-4444-8444-444444444444",
	})
	if err != nil {
		t.Fatal(err)
	}
	if opts.version != 1 || opts.operatorID != "44444444-4444-4444-8444-444444444444" {
		t.Fatalf("options = %+v", opts)
	}

	invalid := [][]string{
		{"-operator-id", "44444444-4444-4444-8444-444444444444"},
		{"-version", "0", "-operator-id", "44444444-4444-4444-8444-444444444444"},
		{"-version", "4294967296", "-operator-id", "44444444-4444-4444-8444-444444444444"},
		{"-version", "1"},
		{"-version", "1", "-operator-id", "not-a-uuid"},
		{"-version", "1", "-operator-id", "44444444-4444-4444-8444-444444444444", "extra"},
	}
	for _, args := range invalid {
		if _, err := parseOptions(args); err == nil {
			t.Fatalf("parseOptions(%v) accepted invalid options", args)
		}
	}
}

func TestParseVersions(t *testing.T) {
	versions, err := parseVersions("")
	if err != nil || len(versions) != 1 || versions[0] != 1 {
		t.Fatalf("default versions = %v, err = %v", versions, err)
	}
	versions, err = parseVersions(" 1, 2 ")
	if err != nil || len(versions) != 2 || versions[0] != 1 || versions[1] != 2 {
		t.Fatalf("versions = %v, err = %v", versions, err)
	}
	for _, raw := range []string{"0", "abc", "1,abc", ",,"} {
		if _, err := parseVersions(raw); err == nil {
			t.Fatalf("parseVersions(%q) accepted invalid configuration", raw)
		}
	}
}
