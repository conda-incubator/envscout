//go:build darwin || linux

package inventory

import (
	"os"

	"golang.org/x/sys/unix"
)

func openPythonMetadata(root *os.Root, name string) (*os.File, error) {
	// Do not block if a FIFO replaces the file before the post-open type check.
	return root.OpenFile(name, os.O_RDONLY|unix.O_NONBLOCK|unix.O_NOFOLLOW, 0)
}
