// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package apppolicy

import (
	"fmt"
	"strings"
)

// BackupLocation is one bucket an app's backups may be written to. It names
// the place only: the bucket's credentials are never part of a policy
// document, and no comparison ever looks at them.
type BackupLocation struct {
	// Provider names the storage provider (e.g. "ovh", "aws"). The runtime's
	// backup target has no provider of its own (every target is S3
	// compatible), so it is recorded for the owner and the platform and not
	// compared.
	Provider string `json:"provider,omitempty"`
	// Endpoint is the S3 endpoint host, without scheme, as a backup target
	// names it (e.g. "s3.gra.io.cloud.ovh.net"). Compared case-insensitively.
	Endpoint string `json:"endpoint"`
	Bucket   string `json:"bucket"`
	// Prefix scopes the app's repository inside the bucket. Leading and
	// trailing slashes are not significant.
	Prefix string `json:"prefix,omitempty"`
	Region string `json:"region,omitempty"`
}

// BackupDestination is where an app's owner approved its backups to go: one
// location and, optionally, a second one (a move between the two, or a
// backup to either, is within what the owner signed).
type BackupDestination struct {
	BackupLocation
	Secondary *BackupLocation `json:"secondary,omitempty"`
}

// maxBackupField bounds each field of a backup location.
const maxBackupField = 512

// IsZero reports whether the destination names nothing: the empty object a
// document uses to remove a previously approved destination.
func (d *BackupDestination) IsZero() bool {
	return d == nil || (d.BackupLocation == BackupLocation{} && d.Secondary == nil)
}

// Validate checks the shape of a destination. nil and the empty object are
// valid (no change, and removal). Otherwise the location, and the secondary
// when present, must each name an endpoint host and a bucket.
func (d *BackupDestination) Validate() error {
	if d.IsZero() {
		return nil
	}
	if err := d.BackupLocation.validate("backup"); err != nil {
		return err
	}
	if d.Secondary != nil {
		if err := d.Secondary.validate("backup secondary"); err != nil {
			return err
		}
	}
	return nil
}

func (b BackupLocation) validate(what string) error {
	for name, v := range map[string]string{
		"provider": b.Provider, "endpoint": b.Endpoint, "bucket": b.Bucket,
		"prefix": b.Prefix, "region": b.Region,
	} {
		if len(v) > maxBackupField {
			return fmt.Errorf("apppolicy: %s %s is longer than %d bytes", what, name, maxBackupField)
		}
		if strings.ContainsFunc(v, func(r rune) bool { return r < 0x20 || r == 0x7f }) {
			return fmt.Errorf("apppolicy: %s %s holds a control character", what, name)
		}
	}
	if strings.TrimSpace(b.Endpoint) == "" || strings.TrimSpace(b.Bucket) == "" {
		return fmt.Errorf("apppolicy: %s names no endpoint or no bucket", what)
	}
	if strings.Contains(b.Endpoint, "://") {
		return fmt.Errorf("apppolicy: %s endpoint is a host name, without scheme", what)
	}
	return nil
}

// Differences compares this location with a backup target's endpoint,
// bucket, region and prefix, and returns the names of the fields that
// differ (none when it matches). The endpoint is compared as a host name
// (case-insensitively, a trailing slash ignored), the prefix with its
// leading and trailing slashes trimmed, the bucket and region exactly. The
// provider is not compared: a target has none.
func (b BackupLocation) Differences(endpoint, bucket, region, prefix string) []string {
	var diff []string
	if normEndpoint(b.Endpoint) != normEndpoint(endpoint) {
		diff = append(diff, "endpoint")
	}
	if b.Bucket != bucket {
		diff = append(diff, "bucket")
	}
	if b.Region != region {
		diff = append(diff, "region")
	}
	if normPrefix(b.Prefix) != normPrefix(prefix) {
		diff = append(diff, "prefix")
	}
	return diff
}

// Match reports which signed location a backup target is: "primary",
// "secondary", or "" for neither. diff lists the fields that differ from the
// primary location (and is nil on a match).
func (d *BackupDestination) Match(endpoint, bucket, region, prefix string) (which string, diff []string) {
	if d.IsZero() {
		return "", nil
	}
	diff = d.BackupLocation.Differences(endpoint, bucket, region, prefix)
	if len(diff) == 0 {
		return "primary", nil
	}
	if d.Secondary != nil && len(d.Secondary.Differences(endpoint, bucket, region, prefix)) == 0 {
		return "secondary", nil
	}
	return "", diff
}

// clone returns a deep copy, nil for nil.
func (d *BackupDestination) clone() *BackupDestination {
	if d == nil {
		return nil
	}
	c := *d
	if d.Secondary != nil {
		s := *d.Secondary
		c.Secondary = &s
	}
	return &c
}

func normEndpoint(s string) string {
	return strings.ToLower(strings.TrimRight(strings.TrimSpace(s), "/"))
}

func normPrefix(s string) string {
	return strings.Trim(strings.TrimSpace(s), "/")
}
