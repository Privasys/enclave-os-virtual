package sessionrelay

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"testing"
)

// A cleared Host serves a fresh key, never the one it had.
func TestClearEncStaticKeyForHost(t *testing.T) {
	m := NewManager()
	k, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if err := m.SetEncStaticKeyForHost("App.Example:443", k); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(m.EncStaticPubForHost("app.example"), k.PublicKey().Bytes()) {
		t.Fatal("key not installed")
	}
	m.ClearEncStaticKeyForHost("APP.example")
	if m.EncStaticPubForHost("app.example") != nil {
		t.Fatal("key still there after clear")
	}
	_, pub, err := m.encKeyForHost("app.example")
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(pub, k.PublicKey().Bytes()) {
		t.Fatal("the cleared key came back")
	}
}
