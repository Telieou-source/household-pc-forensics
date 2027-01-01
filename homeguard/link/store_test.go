package main

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"tailscale.com/ipn"
)

func TestStore(t *testing.T) {
	dir := t.TempDir()
	key := bytes.Repeat([]byte{7}, 32)
	old := filepath.Join(dir, "tailscaled.state")
	// "c2VjcmV0" is "secret"
	if err := os.WriteFile(old, []byte(`{"_machinekey":"c2VjcmV0"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	s, err := openStore(dir, key)
	if err != nil {
		t.Fatal(err)
	}
	if b, err := s.ReadState("_machinekey"); err != nil || string(b) != "secret" {
		t.Fatal("the old state was not taken over", b, err)
	}
	if _, err := os.Stat(old); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("the unencrypted file is still there")
	}
	if err := s.WriteState("x", []byte("private")); err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(filepath.Join(dir, "state.sealed"))
	for _, w := range []string{"secret", "c2VjcmV0", "private", "_machinekey"} {
		if bytes.Contains(raw, []byte(w)) {
			t.Fatal("readable on disk:", w)
		}
	}
	s, _ = openStore(dir, key)
	if b, _ := s.ReadState("x"); string(b) != "private" {
		t.Fatal("not kept")
	}
	s.WriteState("x", nil)
	if _, err := s.ReadState("x"); !errors.Is(err, ipn.ErrStateNotExist) {
		t.Fatal("not deleted")
	}
	s, err = openStore(dir, bytes.Repeat([]byte{8}, 32))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.ReadState("_machinekey"); !errors.Is(err, ipn.ErrStateNotExist) {
		t.Fatal("opened with the wrong key")
	}
	if _, err := openStore(dir, nil); err == nil {
		t.Fatal("opened without a key")
	}
}
