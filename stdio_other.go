//go:build !windows

package main

// Ввод-вывод для не-Windows платформ.
//
// Здесь нет проблемы асинхронных дескрипторов Squid: os.Stdin/os.Stdout —
// обычные файловые дескрипторы, поэтому используются напрямую.
// Интерфейсы newStdinReader/newStdoutWriter общие с stdio_windows.go,
// поэтому основной код от платформы не зависит.

import (
	"io"
	"os"
)

type logFunc func(format string, args ...any)

// newStdinReader возвращает reader для stdin (обычный os.Stdin).
func newStdinReader(logf logFunc) (io.Reader, error) {
	return os.Stdin, nil
}

// stdoutWriter — интерфейс записи в stdout с гарантией полной записи.
type stdoutWriter interface {
	WriteAll(p []byte) error
}

// osStdoutWriter реализует stdoutWriter поверх os.Stdout.
type osStdoutWriter struct{}

// WriteAll записывает все байты; os.Stdout.Write пишет всё или возвращает
// ошибку, дополнительных повторов не требуется.
func (osStdoutWriter) WriteAll(p []byte) error {
	_, err := os.Stdout.Write(p)
	return err
}

// newStdoutWriter возвращает writer для stdout (обычный os.Stdout).
func newStdoutWriter(logf logFunc) (stdoutWriter, error) {
	return osStdoutWriter{}, nil
}
