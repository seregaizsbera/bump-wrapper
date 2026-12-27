//go:build windows

package main

// Ввод-вывод для Windows.
//
// Проблема: Squid под Windows при запуске helper-процесса может установить
// stdin/stdout дочернего процесса как асинхронные (overlapped) сокеты.
// Стандартная библиотека Go читает os.Stdin и пишет в os.Stdout через
// ReadFile/WriteFile с lpOverlapped = nil, а для асинхронного дескриптора
// это даёт ERROR_INVALID_PARAMETER (87): программа падает сразу при первом
// чтении (см. golang.org/x/sys и Go issue #15388).
//
// Решение: не трогать os.Stdin/os.Stdout как потоки, а взять их дескрипторы
// (syscall.Handle) и выполнять ввод-вывод напрямую через syscall.ReadFile/
// syscall.WriteFile с собственным OVERLAPPED и событием завершения
// (CreateEvent/WaitForSingleObject/GetOverlappedResult из kernel32.dll).
// Для синхронных дескрипторов тот же код работает штатно: ReadFile с
// непустым OVERLAPPED на синхронном дескрипторе блокируется и завершается
// сразу. Внешние зависимости не требуются: ReadFile/WriteFile/
// WaitForSingleObject есть в стандартном пакете syscall, остальные три
// функции вызываются через syscall.NewLazyDLL.

import (
	"errors"
	"fmt"
	"io"
	"os"
	"syscall"
	"time"
	"unsafe"
)

var (
	modkernel32             = syscall.NewLazyDLL("kernel32.dll")
	procCreateEvent         = modkernel32.NewProc("CreateEventW")
	procResetEvent          = modkernel32.NewProc("ResetEvent")
	procGetOverlappedResult = modkernel32.NewProc("GetOverlappedResult")
)

// Коды ошибок Win32 и константы, используемые ниже.
const (
	errIoPending  = syscall.Errno(997)   // ERROR_IO_PENDING: операция перекрывающегося ввода-вывода запущена
	errBrokenPipe = syscall.Errno(109)   // ERROR_BROKEN_PIPE: канал/сокет закрыт
	errNoData     = syscall.Errno(232)   // ERROR_NO_DATA: другой конец закрыл соединение
	errHandleEOF  = syscall.Errno(38)    // ERROR_HANDLE_EOF: достигнут конец файла/потока
	errWouldBlock = syscall.Errno(10035) // WSAEWOULDBLOCK: сокет неблокирующий, данных пока нет

	waitObject0 = 0 // WAIT_OBJECT_0

	// Параметры эмуляции блокирующего чтения при временных ошибках:
	// не более maxIoAttempts попыток с паузой ioRetryInterval.
	maxIoAttempts   = 600
	ioRetryInterval = 100 * time.Millisecond
)

// logFunc — функция для отладочных сообщений в logFile1.
type logFunc func(format string, args ...any)

// overlappedIO — обёртка над дескриптором Windows для перекрывающегося
// (asynchronous) ввода-вывода через ReadFile/WriteFile + событие завершения.
type overlappedIO struct {
	h  syscall.Handle
	ev syscall.Handle
}

// newOverlappedIO создаёт обёртку для данного дескриптора.
func newOverlappedIO(h syscall.Handle) (*overlappedIO, error) {
	// CreateEventW(NULL, bManualReset=FALSE, bInitialState=FALSE, NULL):
	// авто-сбрасываемое событие без имени.
	r1, _, err := procCreateEvent.Call(0, 0, 0, 0)
	if r1 == 0 {
		return nil, fmt.Errorf("CreateEvent: %w", err)
	}
	return &overlappedIO{h: h, ev: syscall.Handle(r1)}, nil
}

// readOne выполняет одно чтение с OVERLAPPED. Для синхронного дескриптора
// блокируется до появления данных; для асинхронного получает
// ERROR_IO_PENDING и дожидается события завершения.
func (o *overlappedIO) readOne(p []byte) (int, error) {
	var ov syscall.Overlapped
	ov.HEvent = o.ev
	if err := resetEvent(o.ev); err != nil {
		return 0, fmt.Errorf("ResetEvent(чтение): %w", err)
	}
	var done uint32
	if err := syscall.ReadFile(o.h, p, &done, &ov); err != nil {
		if errors.Is(err, errIoPending) {
			return o.waitCompletion(&ov, "чтение")
		}
		return 0, err
	}
	return int(done), nil
}

// writeOne выполняет одну запись с OVERLAPPED (зеркально readOne).
func (o *overlappedIO) writeOne(p []byte) (int, error) {
	var ov syscall.Overlapped
	ov.HEvent = o.ev
	if err := resetEvent(o.ev); err != nil {
		return 0, fmt.Errorf("ResetEvent(запись): %w", err)
	}
	var done uint32
	if err := syscall.WriteFile(o.h, p, &done, &ov); err != nil {
		if errors.Is(err, errIoPending) {
			return o.waitCompletion(&ov, "запись")
		}
		return 0, err
	}
	return int(done), nil
}

// waitCompletion дожидается завершения перекрывающейся операции и
// забирает количество переданных байт через GetOverlappedResult.
func (o *overlappedIO) waitCompletion(ov *syscall.Overlapped, op string) (int, error) {
	ev, err := syscall.WaitForSingleObject(o.ev, syscall.INFINITE)
	if err != nil {
		return 0, fmt.Errorf("WaitForSingleObject(%s): %w", op, err)
	}
	if ev != waitObject0 {
		return 0, fmt.Errorf("неожиданное состояние события (%s): код %d", op, ev)
	}
	var done uint32
	r1, _, gerr := procGetOverlappedResult.Call(
		uintptr(o.h), uintptr(unsafe.Pointer(ov)), uintptr(unsafe.Pointer(&done)), 0)
	if r1 == 0 {
		return 0, fmt.Errorf("GetOverlappedResult(%s): %w", op, gerr)
	}
	return int(done), nil
}

// Read реализует io.Reader для stdin. Временные ошибки (WSAEWOULDBLOCK —
// неблокирующий сокет, данных ещё нет) не прерывают работу: чтение
// повторяется с паузой, эмулируя блокирующий режим, и только исчерпание
// попыток или фатальная ошибка приводят к возврату ошибки вызывающему коду.
// Достижение конца потока возвращается как io.EOF.
func (o *overlappedIO) Read(p []byte) (int, error) {
	for attempt := 1; ; attempt++ {
		n, err := o.readOne(p)
		if err == nil {
			// n == 0 означает EOF (например, другой конец закрыл поток).
			return n, nil
		}
		if isEOSError(err) {
			return 0, io.EOF
		}
		if !isTransientError(err) {
			if attempt > 1 {
				return 0, fmt.Errorf("чтение stdin после %d попыток: %w", attempt-1, err)
			}
			return 0, err
		}
		if attempt >= maxIoAttempts {
			return 0, fmt.Errorf("чтение stdin: %d временных ошибок подряд, последняя: %w", attempt, err)
		}
		if attempt == 1 || attempt%50 == 0 {
			o.logf("временная ошибка чтения stdin (попытка %d): %v", attempt, err)
		}
		time.Sleep(ioRetryInterval)
	}
}

// WriteAll записывает все байты в stdout. Как и Read, повторяет попытку
// при временной ошибке; фатальная ошибка возвращается вызывающему коду
// (в stdout ничего не выводится, диагностика идёт в logFile1).
func (o *overlappedIO) WriteAll(p []byte) error {
	for attempt := 1; len(p) > 0; {
		n, err := o.writeOne(p)
		if err == nil {
			if n <= 0 {
				return fmt.Errorf("запись stdout: без ошибки записано 0 байт")
			}
			p = p[n:]
			attempt = 1
			continue
		}
		if !isTransientError(err) {
			return fmt.Errorf("запись stdout после %d попыток: %w", attempt, err)
		}
		if attempt >= maxIoAttempts {
			return fmt.Errorf("запись stdout: %d временных ошибок подряд, последняя: %w", attempt, err)
		}
		if attempt == 1 || attempt%50 == 0 {
			o.logf("временная ошибка записи stdout (попытка %d): %v", attempt, err)
		}
		time.Sleep(ioRetryInterval)
	}
	return nil
}

// logf — хук диагностики; устанавливается до первого использования.
var stdioLogf logFunc = func(string, ...any) {}

func (o *overlappedIO) logf(format string, args ...any) {
	if stdioLogf != nil {
		stdioLogf(format, args...)
	}
}

// isEOSError возвращает true для кодов, означающих конец потока.
func isEOSError(err error) bool {
	switch err {
	case errBrokenPipe, errNoData, errHandleEOF:
		return true
	}
	return false
}

// isTransientError возвращает true для ошибок, которые имеет смысл
// повторить (в отличие от фатальных, например ERROR_INVALID_PARAMETER).
func isTransientError(err error) bool {
	switch err {
	case errWouldBlock:
		return true
	}
	return false
}

func resetEvent(ev syscall.Handle) error {
	r1, _, err := procResetEvent.Call(uintptr(ev))
	if r1 == 0 {
		return err
	}
	return nil
}

// newStdinReader возвращает reader для stdin. На Windows дескриптор
// используется напрямую через перекрывающийся ReadFile, а не через
// буферизованный os.Stdin (см. комментарий в начале файла).
func newStdinReader(logf logFunc) (io.Reader, error) {
	stdioLogf = logf
	o, err := newOverlappedIO(syscall.Handle(os.Stdin.Fd()))
	if err != nil {
		return nil, fmt.Errorf("инициализация чтения stdin: %w", err)
	}
	return o, nil
}

// stdoutWriter — интерфейс записи в stdout с гарантией полной записи.
type stdoutWriter interface {
	WriteAll(p []byte) error
}

// newStdoutWriter возвращает writer для stdout на том же принципе.
func newStdoutWriter(logf logFunc) (stdoutWriter, error) {
	stdioLogf = logf
	o, err := newOverlappedIO(syscall.Handle(os.Stdout.Fd()))
	if err != nil {
		return nil, fmt.Errorf("инициализация записи stdout: %w", err)
	}
	return o, nil
}
