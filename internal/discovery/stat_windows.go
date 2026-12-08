package discovery

import (
	"errors"
	"io/fs"
	"os"
	"syscall"
	"time"
)

// getFileCreateTS extracts the file creation timestamp from the stat info.
func getFileCreatedTS(scope *os.Root, name string, info *os.FileInfo) (time.Time, error) {
	if info == nil {
		if scope == nil {
			return time.Time{}, nil
		}
		infoVal, err := scope.Lstat(name)
		if errors.Is(err, fs.ErrNotExist) {
			return time.Time{}, nil
		} else if err != nil {
			return time.Time{}, err
		}
		*info = infoVal
	}
	raw := (*info).Sys().(*syscall.Win32FileAttributeData)
	return time.Unix(0, raw.CreationTime.Nanoseconds()), nil
}
