package apppolicy

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"
)

// existingDigest is the SHA-256 of the shared vectors' app policy document,
// a document signed before the backup field existed. It is written out here
// so that a change to how documents are read cannot move it unnoticed.
const existingDigest = "96c90fc798f961c189a36d6b8ab5970ac01fb4c9fecc50b1d13fa64eafbe5680"

// A document signed before the backup field existed still parses, keeps its
// exact bytes, has the same digest, and its approval still binds it.
func TestADocumentWithoutBackupKeepsItsDigest(t *testing.T) {
	v := loadApprovalVectors(t)
	if v.AppPolicy.Target != existingDigest {
		t.Fatalf("vector target %s, want %s", v.AppPolicy.Target, existingDigest)
	}
	raw, err := json.Marshal(Approved{Document: json.RawMessage(v.AppPolicy.Document), ApprovalToken: "t"})
	if err != nil {
		t.Fatal(err)
	}
	doc, rawDoc, _, err := Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(rawDoc, []byte(v.AppPolicy.Document)) {
		t.Fatalf("document bytes changed:\n%s\n%s", rawDoc, v.AppPolicy.Document)
	}
	if got := DocumentDigest(rawDoc); got != existingDigest {
		t.Fatalf("digest %s, want %s", got, existingDigest)
	}
	if doc.Backup != nil {
		t.Fatalf("a document without backup parsed one: %+v", doc.Backup)
	}
	sub, err := CheckApproval(v.AppPolicy.AppID, doc, rawDoc,
		approvalClaims("test-subject-1", v.AppPolicy.VaultOp, v.AppPolicy.Nonce, v.AppPolicy.Exp))
	if err != nil || sub != "test-subject-1" {
		t.Fatalf("the existing approval no longer binds: %q %v", sub, err)
	}
}

const backupJSON = `,"backup":{"provider":"ovh","endpoint":"s3.gra.io.cloud.ovh.net","bucket":"b1","prefix":"apps/x/","region":"gra",` +
	`"secondary":{"provider":"aws","endpoint":"s3.eu-west-3.amazonaws.com","bucket":"b2","prefix":"apps/x","region":"eu-west-3"}}`

// The field round-trips: parsed, digested over the exact bytes like every
// other member, pinned, returned, and kept across a reload.
func TestBackupDestinationRoundTrips(t *testing.T) {
	idp := newIdP()
	s := newStore(t, idp)
	doc := docJSON(1, backupJSON)
	parsed, rawDoc, _, err := Parse(envelope(t, doc, "t"))
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256([]byte(doc))
	if DocumentDigest(rawDoc) != hex.EncodeToString(sum[:]) {
		t.Fatal("the digest is not over the exact document bytes")
	}
	want := &BackupDestination{
		BackupLocation: BackupLocation{Provider: "ovh", Endpoint: "s3.gra.io.cloud.ovh.net", Bucket: "b1", Prefix: "apps/x/", Region: "gra"},
		Secondary:      &BackupLocation{Provider: "aws", Endpoint: "s3.eu-west-3.amazonaws.com", Bucket: "b2", Prefix: "apps/x", Region: "eu-west-3"},
	}
	if !reflect.DeepEqual(parsed.Backup, want) {
		t.Fatalf("parsed %+v", parsed.Backup)
	}
	// Re-encoding gives the same members back.
	again, err := json.Marshal(parsed)
	if err != nil {
		t.Fatal(err)
	}
	var back Document
	if err := json.Unmarshal(again, &back); err != nil || !reflect.DeepEqual(back.Backup, want) {
		t.Fatalf("re-encoded %s: %+v %v", again, back.Backup, err)
	}

	if _, _, err := s.Accept(envelope(t, doc, idp.approve(t, "owner-1", doc)), testApp, testOwners); err != nil {
		t.Fatal(err)
	}
	if got := s.BackupDestinationFor(testApp); !reflect.DeepEqual(got, want) {
		t.Fatalf("BackupDestinationFor = %+v", got)
	}
	// A copy: the caller cannot change the pin.
	s.BackupDestinationFor(testApp).Secondary.Bucket = "changed"
	if got := s.BackupDestinationFor(testApp); got.Secondary.Bucket != "b2" {
		t.Fatal("BackupDestinationFor handed out the pin itself")
	}
	reloaded, err := NewStore(s.path, idp)
	if err != nil {
		t.Fatal(err)
	}
	if got := reloaded.BackupDestinationFor(testApp); !reflect.DeepEqual(got, want) {
		t.Fatalf("after reload = %+v", got)
	}

	// A later document without the field keeps it.
	peers := docJSON(2, `,"dependencies":{"entries":[]}`)
	if _, _, err := s.Accept(envelope(t, peers, idp.approve(t, "owner-1", peers)), testApp, testOwners); err != nil {
		t.Fatal(err)
	}
	if got := s.BackupDestinationFor(testApp); !reflect.DeepEqual(got, want) {
		t.Fatalf("a document without backup changed it: %+v", got)
	}
	// The empty object removes it.
	remove := docJSON(3, `,"backup":{}`)
	if _, _, err := s.Accept(envelope(t, remove, idp.approve(t, "owner-1", remove)), testApp, testOwners); err != nil {
		t.Fatal(err)
	}
	if got := s.BackupDestinationFor(testApp); got != nil {
		t.Fatalf("the empty object did not remove it: %+v", got)
	}
	if got := s.BackupDestinationFor("ffffffffffffffffffffffffffffffff"); got != nil {
		t.Fatalf("an unknown app has a destination: %+v", got)
	}
}

// Credentials, nesting and shapes a target could not have are refused.
func TestBackupDestinationShapeIsChecked(t *testing.T) {
	for name, extra := range map[string]string{
		"credentials":         `,"backup":{"endpoint":"s3.example","bucket":"b","access_key_id":"AK","secret_access_key":"SK"}`,
		"secondary creds":     `,"backup":{"endpoint":"s3.example","bucket":"b","secondary":{"endpoint":"s3.example","bucket":"c","secret_access_key":"SK"}}`,
		"nested secondary":    `,"backup":{"endpoint":"s3.example","bucket":"b","secondary":{"endpoint":"s3.example","bucket":"c","secondary":{}}}`,
		"no bucket":           `,"backup":{"endpoint":"s3.example"}`,
		"no endpoint":         `,"backup":{"bucket":"b"}`,
		"scheme":              `,"backup":{"endpoint":"https://s3.example","bucket":"b"}`,
		"secondary no bucket": `,"backup":{"endpoint":"s3.example","bucket":"b","secondary":{"endpoint":"s3.example"}}`,
		"line break":          `,"backup":{"endpoint":"s3.example","bucket":"b\n"}`,
		"too long":            `,"backup":{"endpoint":"s3.example","bucket":"` + strings.Repeat("b", maxBackupField+1) + `"}`,
	} {
		if _, _, _, err := Parse(envelope(t, docJSON(1, extra), "t")); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestBackupLocationDifferences(t *testing.T) {
	signed := BackupLocation{Provider: "ovh", Endpoint: "s3.gra.io.cloud.ovh.net", Bucket: "b1", Prefix: "apps/x/", Region: "gra"}
	cases := []struct {
		name                             string
		endpoint, bucket, region, prefix string
		want                             []string
	}{
		{"match", "s3.gra.io.cloud.ovh.net", "b1", "gra", "apps/x/", nil},
		{"host case", "S3.GRA.io.cloud.OVH.net", "b1", "gra", "apps/x/", nil},
		{"host trailing slash", "s3.gra.io.cloud.ovh.net/", "b1", "gra", "apps/x/", nil},
		{"prefix slashes", "s3.gra.io.cloud.ovh.net", "b1", "gra", "/apps/x", nil},
		{"prefix bare", "s3.gra.io.cloud.ovh.net", "b1", "gra", "apps/x", nil},
		{"endpoint", "s3.sbg.io.cloud.ovh.net", "b1", "gra", "apps/x/", []string{"endpoint"}},
		{"bucket", "s3.gra.io.cloud.ovh.net", "B1", "gra", "apps/x/", []string{"bucket"}},
		{"region", "s3.gra.io.cloud.ovh.net", "b1", "sbg", "apps/x/", []string{"region"}},
		{"region absent", "s3.gra.io.cloud.ovh.net", "b1", "", "apps/x/", []string{"region"}},
		{"prefix", "s3.gra.io.cloud.ovh.net", "b1", "gra", "apps/y/", []string{"prefix"}},
		{"prefix case", "s3.gra.io.cloud.ovh.net", "b1", "gra", "Apps/x/", []string{"prefix"}},
		{"all", "evil.example", "b9", "x", "p", []string{"endpoint", "bucket", "region", "prefix"}},
	}
	for _, c := range cases {
		if got := signed.Differences(c.endpoint, c.bucket, c.region, c.prefix); !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s: differences %v, want %v", c.name, got, c.want)
		}
	}
}

func TestBackupDestinationMatch(t *testing.T) {
	d := &BackupDestination{
		BackupLocation: BackupLocation{Endpoint: "s3.a.example", Bucket: "b1", Prefix: "p"},
		Secondary:      &BackupLocation{Endpoint: "s3.b.example", Bucket: "b2", Prefix: "p", Region: "r"},
	}
	if which, diff := d.Match("S3.A.example", "b1", "", "/p/"); which != "primary" || diff != nil {
		t.Errorf("primary: %q %v", which, diff)
	}
	if which, diff := d.Match("s3.b.example", "b2", "r", "p"); which != "secondary" || diff != nil {
		t.Errorf("secondary: %q %v", which, diff)
	}
	// Neither: the difference is reported against the primary.
	if which, diff := d.Match("s3.b.example", "b1", "", "p"); which != "" || !reflect.DeepEqual(diff, []string{"endpoint"}) {
		t.Errorf("neither: %q %v", which, diff)
	}
	var none *BackupDestination
	if which, diff := none.Match("s3.a.example", "b1", "", "p"); which != "" || diff != nil {
		t.Errorf("nil destination: %q %v", which, diff)
	}
}

// A pin from before documents were kept never restores its stamp from a
// document that names a backup destination: that would claim something the
// pin never enforced.
func TestAnOldPinRefusesADocumentNamingABackup(t *testing.T) {
	path := writeOldPin(t, pin{Approver: "owner-1", Seq: 5, Owners: []string{"owner-1"}})
	idp := newIdP()
	idp.fail = true
	s, err := NewStore(path, idp)
	if err != nil {
		t.Fatal(err)
	}
	doc := docJSON(5, `,"owners":["owner-1"]`+backupJSON)
	if _, _, err := s.Accept(envelope(t, doc, "expired-token"), testApp, testOwners); err == nil ||
		errors.Is(err, ErrStampRestored) || errors.Is(err, ErrAlreadyInForce) {
		t.Fatalf("re-delivery naming a backup = %v, want refused", err)
	}
	if got := s.BackupDestinationFor(testApp); got != nil {
		t.Fatalf("destination pinned without an approval: %+v", got)
	}
}
