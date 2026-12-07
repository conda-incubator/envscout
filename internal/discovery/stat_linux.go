package discovery

import (
	"os"
	"time"

	"golang.org/x/sys/unix"
)

// getFileCreatedTS returns the birth time of name inside scope. Stat_t.Ctim is the last
// status change (updated by every write), not creation, so this uses statx(2) instead.
// It returns zero when the filesystem does not record a birth time.
func getFileCreatedTS(scope *os.Root, name string, _ *os.FileInfo) (time.Time, error) {
	if scope == nil {
		return time.Time{}, nil
	}
	// O_PATH opens the entry without reading it; opening through scope keeps it confined.
	f, err := scope.OpenFile(name, unix.O_PATH, 0)
	if err != nil {
		return time.Time{}, err
	}
	defer func() { _ = f.Close() }()
	var stx unix.Statx_t
	if err := unix.Statx(int(f.Fd()), "", unix.AT_EMPTY_PATH, unix.STATX_BTIME, &stx); err != nil {
		return time.Time{}, err
	}
	if stx.Mask&unix.STATX_BTIME == 0 {
		return time.Time{}, nil
	}
	return time.Unix(stx.Btime.Sec, int64(stx.Btime.Nsec)), nil
}
