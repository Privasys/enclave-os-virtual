// Package fileperm keeps secrets on /data readable by their owner only.
package fileperm

import (
	"fmt"
	"os"
)

// OwnerOnly is the mode a secret file must have.
const OwnerOnly os.FileMode = 0o600

// Tighten sets path to OwnerOnly when its group or others have any access,
// and returns the mode it had and whether it changed it. A missing file is
// not an error and is left alone. Anything but a regular file (a symlink
// included, which is never followed) is refused untouched.
//
// Files written before the runtime wrote them 0600 (manager.env) keep their
// old mode until something rewrites them; Tighten fixes them in place at
// start rather than refusing to start, which would strand those hosts.
func Tighten(path string) (old os.FileMode, changed bool, err error) {
	fi, err := os.Lstat(path)
	if os.IsNotExist(err) {
		return 0, false, nil
	}
	if err != nil {
		return 0, false, err
	}
	if !fi.Mode().IsRegular() {
		return fi.Mode(), false, fmt.Errorf("%s is not a regular file", path)
	}
	old = fi.Mode().Perm()
	if old&0o077 == 0 {
		return old, false, nil
	}
	if err := os.Chmod(path, OwnerOnly); err != nil {
		return old, false, err
	}
	return old, true, nil
}
