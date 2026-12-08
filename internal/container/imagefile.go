package container

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/containerd/containerd/v2/client"
	"github.com/containerd/containerd/v2/core/mount"
	"github.com/containerd/continuity/fs"
	"github.com/opencontainers/image-spec/identity"
)

// ReadImageFile reads one regular file of at most max bytes from a pulled
// image's root filesystem, as the image's layers have it: through a
// read-only view of the unpacked image, never the running container's
// root, so what is read is what the digest pins. The path is resolved
// inside the image root (symlinks cannot leave it), and anything but a
// regular file is refused.
func (m *Manager) ReadImageFile(ctx context.Context, img client.Image, path string, max int64) ([]byte, error) {
	ctx = m.ctx(ctx)
	diffIDs, err := img.RootFS(ctx)
	if err != nil {
		return nil, fmt.Errorf("container: image layers: %w", err)
	}
	sn := m.client.SnapshotService("")
	key := fmt.Sprintf("privasys-image-read-%d", time.Now().UnixNano())
	mounts, err := sn.View(ctx, key, identity.ChainID(diffIDs).String())
	if err != nil {
		return nil, fmt.Errorf("container: image view: %w", err)
	}
	defer func() { _ = sn.Remove(ctx, key) }()

	var out []byte
	err = mount.WithReadonlyTempMount(ctx, mounts, func(root string) error {
		full, err := fs.RootPath(root, path)
		if err != nil {
			return err
		}
		fi, err := os.Lstat(full)
		if err != nil {
			return err
		}
		if !fi.Mode().IsRegular() {
			return errors.New("not a regular file")
		}
		if fi.Size() > max {
			return fmt.Errorf("%d bytes, more than %d", fi.Size(), max)
		}
		f, err := os.Open(full)
		if err != nil {
			return err
		}
		defer func() { _ = f.Close() }()
		out, err = io.ReadAll(io.LimitReader(f, max+1))
		if err == nil && int64(len(out)) > max {
			err = fmt.Errorf("more than %d bytes", max)
		}
		return err
	})
	if err != nil {
		return nil, fmt.Errorf("container: %s in the image: %w", path, err)
	}
	return out, nil
}
