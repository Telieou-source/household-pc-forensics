package main

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sync"

	"tailscale.com/ipn"
)

// sealedStore keeps this device's Tailscale keys in one encrypted file. HomeGuard holds the key to it in the system's own secret store
// and hands it over on stdin, so a copy of the folder alone cannot be used to join the person's network.
type sealedStore struct {
	mu   sync.Mutex
	file string
	box  cipher.AEAD
	data map[ipn.StateKey][]byte
}

func openStore(dir string, key []byte) (*sealedStore, error) {
	if len(key) != 32 {
		return nil, errors.New("no key for the saved link")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	box, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	s := &sealedStore{file: filepath.Join(dir, "state.sealed"), box: box, data: map[ipn.StateKey][]byte{}}
	old := filepath.Join(dir, "tailscaled.state") // written without encryption by HomeGuard 0.9.0 and 0.10.0
	b, err := os.ReadFile(s.file)
	switch {
	case err == nil:
		if n := box.NonceSize(); len(b) > n {
			if plain, err := box.Open(nil, b[:n], b[n:], nil); err == nil {
				if json.Unmarshal(plain, &s.data) != nil || s.data == nil {
					s.data = map[ipn.StateKey][]byte{}
				}
			}
		} // a file that cannot be opened means signing in again
	case errors.Is(err, os.ErrNotExist):
		if p, err := os.ReadFile(old); err == nil {
			if json.Unmarshal(p, &s.data) != nil || s.data == nil {
				s.data = map[ipn.StateKey][]byte{}
			} else if err := s.save(); err != nil {
				return nil, err
			}
		}
	default:
		return nil, err
	}
	if err := os.Remove(old); err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	return s, nil
}

func (s *sealedStore) save() error {
	plain, err := json.Marshal(s.data)
	if err != nil {
		return err
	}
	nonce := make([]byte, s.box.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return err
	}
	if err := os.WriteFile(s.file+".tmp", s.box.Seal(nonce, nonce, plain, nil), 0o600); err != nil {
		return err
	}
	return os.Rename(s.file+".tmp", s.file)
}

func (s *sealedStore) ReadState(id ipn.StateKey) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	b, ok := s.data[id]
	if !ok {
		return nil, ipn.ErrStateNotExist
	}
	return append([]byte{}, b...), nil
}

func (s *sealedStore) WriteState(id ipn.StateKey, b []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if b == nil {
		delete(s.data, id)
	} else {
		s.data[id] = append([]byte{}, b...)
	}
	return s.save()
}
