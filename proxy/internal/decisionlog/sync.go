package decisionlog

import "syscall"

// sync flushes written records. On macOS, os.File.Sync issues F_FULLFSYNC
// (through the drive cache), while a plain fsync(2) only reaches the drive.
// On Linux both are fsync.
func (l *Log) sync() error {
	if l.mode == SyncFull {
		return l.f.Sync()
	}
	return syscall.Fsync(int(l.f.Fd()))
}
