//go:build !windows

package credentials

import "os"

func atomicReplace(source, target string) error {
	return os.Rename(source, target)
}
