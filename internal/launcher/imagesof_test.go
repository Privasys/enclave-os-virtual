// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

package launcher

import (
	"slices"
	"testing"

	"go.uber.org/zap"
)

// ImagesOf names the image a load on its way brings, once, and nothing once
// the load is over; an unknown name and a nil launcher stand for nothing.
func TestImagesOf(t *testing.T) {
	var nilL *Launcher
	if got := nilL.ImagesOf("app"); got != nil {
		t.Fatalf("nil launcher: %v", got)
	}
	l := New(Config{}, zap.NewNop())
	if got := l.ImagesOf("app"); len(got) != 0 {
		t.Fatalf("unknown name: %v", got)
	}
	_, done1 := l.AnnounceLoad("app", "r/app@sha256:aaa")
	_, done2 := l.AnnounceLoad("app", "r/app@sha256:aaa")
	if got := l.ImagesOf("app"); !slices.Equal(got, []string{"r/app@sha256:aaa"}) {
		t.Fatalf("loading: %v", got)
	}
	if got := l.ImagesOf("other"); len(got) != 0 {
		t.Fatalf("other name: %v", got)
	}
	done1()
	done2()
	if got := l.ImagesOf("app"); len(got) != 0 {
		t.Fatalf("after the load: %v", got)
	}
}
