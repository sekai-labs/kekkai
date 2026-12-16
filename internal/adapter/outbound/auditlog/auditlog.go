package auditlog

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/sekai-labs/kekkai/internal/core/domain"
)

type Logger struct {
	mu  sync.Mutex
	w   io.Writer
	cls io.Closer
	now func() time.Time
}

func NewFileLogger(path string) (*Logger, error) {
	if path == "" {
		return nil, fmt.Errorf("audit log path must not be empty")
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, fmt.Errorf("create audit log directory: %w", err)
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return nil, fmt.Errorf("open audit log: %w", err)
	}
	return &Logger{
		w:   f,
		cls: f,
		now: func() time.Time { return time.Now().UTC() },
	}, nil
}

func NewWriterLogger(w io.Writer) *Logger {
	return &Logger{
		w:   w,
		now: func() time.Time { return time.Now().UTC() },
	}
}

func (l *Logger) Log(ev domain.AuditEvent) error {
	if l == nil {
		return nil
	}
	if ev.Timestamp == "" {
		ev.Timestamp = l.now().Format(time.RFC3339Nano)
	}
	if ev.KeyName == "" {
		ev.KeyName = "anonymous"
	}
	line, err := json.Marshal(ev)
	if err != nil {
		return err
	}
	line = append(line, '\n')

	l.mu.Lock()
	defer l.mu.Unlock()
	_, err = l.w.Write(line)
	return err
}

func (l *Logger) Close() error {
	if l == nil || l.cls == nil {
		return nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.cls.Close()
}
