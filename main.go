// bump-wrapper — обёртка над дочерним процессом, обслуживающим запросы
// формата "new_certificate <длина> <body>".
//
// Использование:
//
//	bump-wrapper <logFile1> <logFile2> <команда> [аргументы...]
//
//	logFile1 — файл для всех сообщений об ошибках и отладочной информации;
//	logFile2 — файл, куда направляется stderr дочернего процесса;
//	команда и её аргументы — дочерний процесс (начиная с 3-го аргумента).
//
// Рабочий цикл (бесконечный — до закрытия stdin):
//
//  1. запрос читается из stdin (п. 5.4);
//  2. запрос пишется в logFile1 (п. 5.5) и передаётся в stdin дочернего
//     процесса (п. 5.6);
//  3. ответ читается из stdout дочернего процесса (п. 5.7);
//  4. ответ пишется в logFile1 (п. 5.8) и в stdout (п. 5.9);
//     шаги повторяются для каждого следующего запроса;
//  5. при закрытии stdin (или при ошибке в потоке) stdin дочернего
//     процесса закрывается, ожидается его завершение, и bump-wrapper
//     завершается с тем же кодом (п. 6).
//
// Форматы сообщений (пп. 7–9):
//
//	запрос:  new_certificate <длина> <body>
//	ответ:   <код> <длина> <body>
//
// где <длина> — количество байт в <body>, между полями ровно один пробел,
// <код> — строка из латинских букв, цифр и символа подчеркивания.
//
// Дочерний процесс security_file_certgen после тела каждого ответа пишет
// байт-терминатор 0x01; обёртка пересылает его (как и любые оставшиеся
// байты после последнего ответа) без изменений, чтобы выход побайтово
// совпадал с прямым запуском дочернего процесса.
//
// Ввод-вывод stdin/stdout вынесен в платформозависимые newStdinReader/
// newStdoutWriter (stdio_windows.go / stdio_other.go): под Windows Squid
// передаёт эти дескрипторы как асинхронные сокеты, при которых чтение
// стандартной библиотекой (os.Stdin с lpOverlapped = nil) завершается
// ошибкой ERROR_INVALID_PARAMETER (87); на Windows используются прямые
// вызовы syscall.ReadFile/syscall.WriteFile с OVERLAPPED.
package main

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"os/exec"
	"regexp"
	"strconv"
)

// requestCommand — единственная допустимая команда запроса (п. 7).
const requestCommand = "new_certificate"

// maxBodySize — защитный ограничитель размера тела: испорченное поле
// <длина> не должно приводить к выделению огромного буфера.
const maxBodySize = 1 << 28 // 256 МиБ

// responseCodeRe — допустимые символы кода ответа: латинские буквы,
// цифры и подчеркивание (п. 8.1).
var responseCodeRe = regexp.MustCompile(`^[A-Za-z0-9_]+$`)

// message — разобранное сообщение: первое поле (команда запроса или код
// ответа), длина, тело и исходные байты в каноническом формате
// "<поле> <длина> <body>".
type message struct {
	first  string
	length int
	body   []byte
	raw    []byte
}

func main() {
	args := os.Args[1:]

	// П. 3: меньше 3 аргументов — сообщение об ошибке и выход.
	if len(args) < 3 {
		msg := "ошибка: требуется не менее 3 аргументов: " +
			"bump-wrapper <logFile1> <logFile2> <команда> [аргументы...]"
		fmt.Fprintln(os.Stderr, msg)
		// Если путь к logFile1 уже известен, дублируем сообщение туда (п. 10).
		if len(args) >= 1 {
			if f, err := os.OpenFile(args[0], os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644); err == nil {
				fmt.Fprintln(f, msg)
				f.Close()
			}
		}
		os.Exit(1)
	}

	logFile1Path := args[0]
	logFile2Path := args[1]
	childArgs := args[2:]

	// П. 5.1: открываем logFile1. Сюда пишутся все сообщения об ошибках
	// и отладочная информация (п. 10).
	logFile1, err := os.OpenFile(logFile1Path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		fmt.Fprintf(os.Stderr, "ошибка: не удалось открыть лог-файл %q: %v\n", logFile1Path, err)
		os.Exit(1)
	}
	defer logFile1.Close()
	logger := log.New(logFile1, "", log.LstdFlags)
	logger.Printf("старт: logFile1=%s logFile2=%s команда=%v", logFile1Path, logFile2Path, childArgs)

	// П. 5.3: stderr дочернего процесса будет направлен в logFile2.
	logFile2, err := os.OpenFile(logFile2Path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		logger.Printf("ошибка: не удалось открыть лог-файл %q: %v", logFile2Path, err)
		fmt.Fprintf(os.Stderr, "ошибка: не удалось открыть лог-файл %q: %v\n", logFile2Path, err)
		os.Exit(1)
	}
	defer logFile2.Close()

	// Создаём обёртки stdin/stdout. Прямое использование os.Stdin/os.Stdout
	// здесь недопустимо: под Windows Squid может передать эти дескрипторы
	// как асинхронные сокеты, и стандартное чтение/запись завершается
	// ошибкой 87. stdout зарезервирован под протокол: любая диагностика
	// идёт только в logFile1.
	stdinReader, err := newStdinReader(logger.Printf)
	if err != nil {
		logger.Printf("фатальная ошибка: %v", err)
		fmt.Fprintln(os.Stderr, "фатальная ошибка: не удалось инициализировать stdin")
		os.Exit(1)
	}
	stdoutW, err := newStdoutWriter(logger.Printf)
	if err != nil {
		logger.Printf("фатальная ошибка: %v", err)
		fmt.Fprintln(os.Stderr, "фатальная ошибка: не удалось инициализировать stdout")
		os.Exit(1)
	}

	// П. 5.2: запускаем дочерний процесс по аргументам, начиная с 3-го.
	cmd := exec.Command(childArgs[0], childArgs[1:]...)
	childStdin, err := cmd.StdinPipe()
	if err != nil {
		logger.Printf("ошибка: не удалось создать stdin дочернего процесса: %v", err)
		fmt.Fprintln(os.Stderr, "ошибка: не удалось создать stdin дочернего процесса")
		os.Exit(1)
	}
	childStdout, err := cmd.StdoutPipe()
	if err != nil {
		logger.Printf("ошибка: не удалось создать stdout дочернего процесса: %v", err)
		fmt.Fprintln(os.Stderr, "ошибка: не удалось создать stdout дочернего процесса")
		os.Exit(1)
	}
	cmd.Stderr = logFile2

	if err := cmd.Start(); err != nil {
		logger.Printf("ошибка: не удалось запустить дочерний процесс %v: %v", childArgs, err)
		fmt.Fprintln(os.Stderr, "ошибка: не удалось запустить дочерний процесс")
		os.Exit(1)
	}
	logger.Printf("дочерний процесс запущен: pid=%d", cmd.Process.Pid)

	// Пп. 5.4–5.9: обрабатываем запросы в бесконечном цикле, пока stdin
	// не закрыт. Буферные reader'ы создаются один раз вне цикла, чтобы не
	// потерять буферизованные байты между итерациями.
	stdin := bufio.NewReader(stdinReader)
	childOut := bufio.NewReader(childStdout)
	for {
		// П. 5.4: читаем запрос из stdin.
		req, err := readRequest(stdin)
		if err != nil {
			if errors.Is(err, io.EOF) {
				logger.Printf("stdin закрыт, завершаем работу")
			} else {
				logger.Printf("ошибка чтения запроса из stdin: %v", err)
				fmt.Fprintln(os.Stderr, "ошибка: некорректный запрос из stdin")
			}
			break
		}
		logger.Printf("принят запрос: команда=%s длина=%d байт_всего=%d",
			req.first, req.length, len(req.raw))
		logRaw(logger, logFile1, "запрос", req.raw) // п. 5.5
		// П. 5.6: передаем запрос в stdin дочернего процесса.
		if _, werr := childStdin.Write(req.raw); werr != nil {
			logger.Printf("ошибка передачи запроса в stdin дочернего процесса: %v", werr)
			fmt.Fprintln(os.Stderr, "ошибка: не удалось передать запрос дочернему процессу")
			break
		}

		// Дочерний процесс (security_file_certgen) пишет байт-терминатор
		// 0x01 после тела каждого ответа. Читаем и пересылаем эти байты,
		// чтобы выход побайтово совпадал с прямым запуском дочернего
		// процесса. Вызов стоит после отправки запроса: если терминаторов
		// в потоке нет, Peek(1) дождется байтов следующего ответа.
		term, terr := skipResponseTerminators(childOut)
		if len(term) > 0 {
			logger.Printf("терминатор ответа (%d байт)", len(term))
			logRaw(logger, logFile1, "терминатор", term)
			if werr := stdoutW.WriteAll(term); werr != nil {
				logger.Printf("ошибка записи терминатора в stdout: %v", werr)
			}
		}
		if terr != nil {
			if errors.Is(terr, io.EOF) {
				logger.Printf("дочерний процесс закрыл stdout, завершаем работу")
			} else {
				logger.Printf("ошибка чтения stdout дочернего процесса: %v", terr)
				fmt.Fprintln(os.Stderr, "ошибка: ошибка чтения stdout дочернего процесса")
			}
			break
		}

		// П. 5.7: читаем ответ из stdout дочернего процесса.
		resp, err := readResponse(childOut)
		if err != nil {
			if errors.Is(err, io.EOF) {
				logger.Printf("дочерний процесс закрыл stdout, завершаем работу")
			} else {
				logger.Printf("ошибка чтения ответа из stdout дочернего процесса: %v", err)
				fmt.Fprintln(os.Stderr, "ошибка: некорректный ответ дочернего процесса")
			}
			break
		}
		logger.Printf("получен ответ: код=%s длина=%d байт_всего=%d",
			resp.first, resp.length, len(resp.raw))
		logRaw(logger, logFile1, "ответ", resp.raw) // п. 5.8
		// П. 5.9: пишем ответ в stdout.
		if werr := stdoutW.WriteAll(resp.raw); werr != nil {
			logger.Printf("фатальная ошибка: не удалось записать ответ в stdout: %v", werr)
			break
		}
	}

	// Закрываем stdin дочернего процесса, чтобы он увидел конец ввода.
	childStdin.Close()

	// Дочитываем остаток stdout дочернего процесса (например, терминатор
	// последнего ответа) и пересылаем его в stdout: выход должен
	// побайтово совпадать с прямым запуском дочернего процесса.
	rest, derr := io.ReadAll(childOut)
	if derr != nil {
		logger.Printf("ошибка чтения остатка stdout дочернего процесса: %v", derr)
	}
	if len(rest) > 0 {
		logger.Printf("остаточные байты stdout дочернего процесса (%d байт)", len(rest))
		logRaw(logger, logFile1, "остаток", rest)
		if werr := stdoutW.WriteAll(rest); werr != nil {
			logger.Printf("ошибка записи остатка в stdout: %v", werr)
		}
	}

	// П. 6: ждем завершения дочернего процесса и завершаемся с его кодом.
	waitErr := cmd.Wait()
	exitCode := 0
	if waitErr != nil {
		var exitErr *exec.ExitError
		if errors.As(waitErr, &exitErr) {
			exitCode = exitErr.ExitCode()
		} else {
			logger.Printf("ошибка ожидания дочернего процесса: %v", waitErr)
			exitCode = 1
		}
	}
	logger.Printf("дочерний процесс завершился с кодом %d", exitCode)
	os.Exit(exitCode)
}

// responseTerminator — байт, которым security_file_certgen завершает
// каждое сообщение-ответ (пишется сразу после тела ответа).
const responseTerminator = byte(0x01)

// skipResponseTerminators читает байты-терминаторы (0x01), которыми
// дочерний процесс завершил тела предыдущих ответов. Возвращает прочитанные
// байты и ошибку, с которой закончилось чтение (io.EOF — если вход закрыт).
// Если терминаторов в потоке нет, блокируется до появления следующего байта
// (начала ответа) или закрытия входа: вызывается после отправки запроса.
func skipResponseTerminators(r *bufio.Reader) ([]byte, error) {
	var term []byte
	for {
		b, err := r.Peek(1)
		if err != nil {
			return term, err
		}
		if b[0] != responseTerminator {
			return term, nil
		}
		r.Discard(1)
		term = append(term, responseTerminator)
	}
}

// readRequest читает запрос формата "new_certificate <длина> <body>"
// (п. 7) и проверяет, что команда равна new_certificate.
func readRequest(r *bufio.Reader) (*message, error) {
	first, err := readField(r)
	if err != nil {
		return nil, fmt.Errorf("команда запроса: %w", err)
	}
	if first != requestCommand {
		return nil, fmt.Errorf("ожидалась команда %q, получено %q", requestCommand, first)
	}
	return readMessage(r, first)
}

// readResponse читает ответ формата "<код> <длина> <body>" (пп. 8, 8.1).
func readResponse(r *bufio.Reader) (*message, error) {
	first, err := readField(r)
	if err != nil {
		return nil, fmt.Errorf("код ответа: %w", err)
	}
	if !responseCodeRe.MatchString(first) {
		return nil, fmt.Errorf("недопустимый код ответа %q", first)
	}
	return readMessage(r, first)
}

// readMessage читает вторую половину сообщения: "<длина> <body>", где
// <длина> — количество байт в <body> (пп. 7.1, 8.2).
func readMessage(r *bufio.Reader, first string) (*message, error) {
	lenField, err := readField(r)
	if err != nil {
		return nil, fmt.Errorf("длина: %w", err)
	}
	if !isDigits(lenField) {
		return nil, fmt.Errorf("длина %q не является неотрицательным числом", lenField)
	}
	length, err := strconv.Atoi(lenField)
	if err != nil || length < 0 {
		return nil, fmt.Errorf("длина %q не разобрана: %v", lenField, err)
	}
	if length > maxBodySize {
		return nil, fmt.Errorf("длина %d превышает допустимый максимум %d", length, maxBodySize)
	}
	body := make([]byte, length)
	if _, err := io.ReadFull(r, body); err != nil {
		return nil, fmt.Errorf("тело (%d байт): %w", length, err)
	}
	raw := []byte(first + " " + lenField + " ")
	raw = append(raw, body...)
	return &message{first: first, length: length, body: body, raw: raw}, nil
}

// readField читает одно поле сообщения до ровно одного пробела (п. 9).
func readField(r *bufio.Reader) (string, error) {
	var field []byte
	for {
		c, err := r.ReadByte()
		if err != nil {
			// io.EOF возвращается как есть: вызывающий код по errors.Is
			// отличает "вход закрыт" от прочих сбоев.
			return "", err
		}
		if c == ' ' {
			return string(field), nil
		}
		field = append(field, c)
	}
}

// logRaw пишет отладочную запись о сообщении и его исходные байты в
// лог-файл.
func logRaw(logger *log.Logger, f *os.File, kind string, raw []byte) {
	logger.Printf("%s (%d байт), содержимое:", kind, len(raw))
	f.Write(raw)
	f.Write([]byte{'\n'})
}

// isDigits проверяет, что строка состоит только из цифр.
func isDigits(s string) bool {
	if s == "" {
		return false
	}
	for _, c := range s {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}
