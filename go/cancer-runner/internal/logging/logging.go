package logging

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"
)

// Logger is a minimal structured logger that writes to a file and/or stderr.
type Logger struct {
	writers []io.Writer
}

// New creates a Logger that writes to stderr by default.
func New() *Logger {
	return &Logger{writers: []io.Writer{os.Stderr}}
}

// NewWithFile creates a Logger that writes to both stderr and a log file.
func NewWithFile(logPath string) (*Logger, func(), error) {
	if err := ensureParentDir(logPath); err != nil {
		return nil, nil, err
	}
	f, err := os.OpenFile(logPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, nil, fmt.Errorf("cannot open log file %s: %w", logPath, err)
	}
	l := &Logger{writers: []io.Writer{os.Stderr, f}}
	return l, func() { _ = f.Close() }, nil
}

func (l *Logger) write(level, msg string) {
	line := fmt.Sprintf("[%s] %s %s\n", level, time.Now().UTC().Format("2006-01-02T15:04:05Z"), msg)
	for _, w := range l.writers {
		_, _ = io.WriteString(w, line)
	}
}

// Info logs an informational message.
func (l *Logger) Info(msg string) { l.write("INFO", msg) }

// Infof logs a formatted informational message.
func (l *Logger) Infof(format string, args ...interface{}) {
	l.write("INFO", fmt.Sprintf(format, args...))
}

// Error logs an error message.
func (l *Logger) Error(msg string) { l.write("ERROR", msg) }

// Errorf logs a formatted error message.
func (l *Logger) Errorf(format string, args ...interface{}) {
	l.write("ERROR", fmt.Sprintf(format, args...))
}

func ensureParentDir(path string) error {
	if path == "" {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return fmt.Errorf("cannot create parent directory for %s: %w", path, err)
	}
	return nil
}
