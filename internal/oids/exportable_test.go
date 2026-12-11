package oids

import (
	"bytes"
	"crypto/x509/pkix"
	"encoding/asn1"
	"testing"
)

func extValue(t *testing.T, exts []pkix.Extension, id asn1.ObjectIdentifier) ([]byte, bool) {
	t.Helper()
	for _, e := range exts {
		if e.Id.Equal(id) {
			return e.Value, true
		}
	}
	return nil, false
}

// 6.2 is exactly 01 01 FF or 01 01 00, absent when unknown; storage moved to
// 6.4 and is never published at 6.2 any more.
func TestWorkloadKeyExportableAndStorage(t *testing.T) {
	yes, no := true, false
	var root [32]byte
	for _, c := range []struct {
		name string
		v    *bool
		want []byte
	}{
		{"exportable", &yes, []byte{0x01, 0x01, 0xFF}},
		{"not exportable", &no, []byte{0x01, 0x01, 0x00}},
		{"unknown", nil, nil},
	} {
		exts := ContainerExtensions(root, []byte{1}, "img", "vault:h", c.v, "volume,holder-folders", nil)
		got, ok := extValue(t, exts, WorkloadKeyExportable)
		if c.want == nil {
			if ok {
				t.Fatalf("%s: 6.2 published as %x", c.name, got)
			}
		} else if !ok || !bytes.Equal(got, c.want) {
			t.Fatalf("%s: 6.2 = %x, %v; want %x", c.name, got, ok, c.want)
		}
		if s, ok := extValue(t, exts, WorkloadStorage); !ok || string(s) != "volume,holder-folders" {
			t.Fatalf("%s: storage = %q, %v", c.name, s, ok)
		}
	}
	if WorkloadStorage.String() != "1.3.6.1.4.1.65230.6.4" || WorkloadKeyExportable.String() != "1.3.6.1.4.1.65230.6.2" {
		t.Fatalf("numbers: storage %s, exportable %s", WorkloadStorage, WorkloadKeyExportable)
	}
}
