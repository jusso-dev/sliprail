package api

import (
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// RecordingsStorageStats summarises disk footprint of onshore recorded session files.
type RecordingsStorageStats struct {
	FileCount  int   `json:"file_count"`
	TotalBytes int64 `json:"total_bytes"`
}

const recordingsUsageMaxAge = time.Minute

// recordingsUsage remembers the size of the recordings folder briefly, because every open console
// asks for it every 10 seconds and measuring reads the details of every file.
type recordingsUsage struct {
	mu         sync.Mutex
	stats      RecordingsStorageStats
	measuredAt time.Time
}

func (u *recordingsUsage) get(dir string, now time.Time) RecordingsStorageStats {
	u.mu.Lock()
	defer u.mu.Unlock()
	if age := now.Sub(u.measuredAt); u.measuredAt.IsZero() || age < 0 || age >= recordingsUsageMaxAge {
		u.stats = MeasureRecordingsDir(dir)
		u.measuredAt = now
	}
	return u.stats
}

// MeasureRecordingsDir scans recordingsDir for regular session recording files (.cast, .guac, .rec)
// without following symlinks (including rejecting a symlinked recordingsDir itself) and returns
// the file count and total bytes on disk.
func MeasureRecordingsDir(recordingsDir string) RecordingsStorageStats {
	dir := strings.TrimSpace(recordingsDir)
	if dir == "" {
		return RecordingsStorageStats{}
	}
	dirInfo, statErr := os.Lstat(dir)
	if statErr != nil || dirInfo.Mode()&os.ModeSymlink != 0 || !dirInfo.IsDir() {
		return RecordingsStorageStats{}
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return RecordingsStorageStats{}
	}
	var stats RecordingsStorageStats
	for _, entry := range entries {
		if entry.IsDir() || entry.Type()&os.ModeSymlink != 0 {
			continue
		}
		ext := strings.ToLower(filepath.Ext(entry.Name()))
		if ext != ".cast" && ext != ".guac" && ext != ".rec" {
			continue
		}
		info, infoErr := entry.Info()
		if infoErr != nil || !info.Mode().IsRegular() {
			continue
		}
		stats.FileCount++
		stats.TotalBytes += info.Size()
	}
	return stats
}
