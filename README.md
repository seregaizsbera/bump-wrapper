# bump-wrapper

A debugging wrapper for Squid helper processes, written in Go.

`bump-wrapper` sits between Squid and one of its helper processes (in practice,
the SSL bump certificate helper `security_file_certgen`), forwards every
request and response between them, and records all of it to log files. This
makes it possible to inspect the exact byte-level interaction between Squid
and its helpers and to diagnose and fix errors that occur in that interaction.

## Why it exists

- **Debugging helper interaction.** Squid talks to helpers over their stdin and
  stdout. When something goes wrong, it is often impossible to tell whether the
  fault lies with Squid or with the helper. `bump-wrapper` logs every request
  and response verbatim, so the conversation can be replayed and analyzed.
- **Making `security_file_certgen` work on Windows.** The `security_file_certgen.exe`
  shipped with Squid for Windows does not work: under Windows, Squid hands the
  helper's stdin/stdout to the child process as **asynchronous (overlapped)
  sockets**, and a Go program reading `os.Stdin` with a non-overlapped read
  fails immediately with `ERROR_INVALID_PARAMETER (87)` (see
  [golang/go#15388](https://github.com/golang/go/issues/15388)).
  `bump-wrapper` avoids `os.Stdin`/`os.Stdout` entirely on Windows and performs
  the I/O with direct `syscall.ReadFile`/`syscall.WriteFile` calls using its own
  `OVERLAPPED` structure and completion event. The same code also works with
  ordinary synchronous descriptors, so nothing changes on other platforms.

## Usage

```
bump-wrapper <logFile1> <logFile2> <command> [arguments...]
```

- `logFile1` — file for all error and debug messages, plus a verbatim dump of
  every request and response;
- `logFile2` — file receiving the child process's `stderr`;
- `command` and its arguments — the helper process to run (everything from the
  third argument onward).

`stdout` is reserved for the protocol: any diagnostics go only to `logFile1`.

Example (Windows, from `squid.conf`):

```
sslcrtd_program "C:\squid\bump-wrapper.exe" C:\squid\logs\certgen-wrapper.log C:\squid\logs\certgen-child.log C:\squid\security_file_certgen.exe -s C:\squid\ssl_db -M 20MB
```

## Behavior

The wrapper runs an infinite loop until its stdin is closed:

1. reads a request from stdin;
2. logs it to `logFile1` and forwards it to the child's stdin;
3. reads the response from the child's stdout;
4. logs the response to `logFile1` and writes it to its own stdout;
5. when stdin is closed (or a stream error occurs), closes the child's stdin,
   waits for the child to exit, and exits with the child's exit code.

Message formats:

```
request:  new_certificate <length> <body>\n
response: <code> <length> <body>\x01
```

where `<length>` is the number of bytes in `<body>` and fields are separated by
exactly one space. The trailing newline of the request is consumed and
forwarded to the child together with the request; if the input ends right after
the request body (EOF instead of `\n`), the request is treated as valid and
final. The response is not parsed: it is read up to and including the `0x01`
terminator and forwarded as-is. Any leftover bytes after the last response (for
example, a partial response if the input was cut off) are forwarded too, so the
wrapper's output is byte-for-byte identical to running the child process
directly.

Safety limits: request bodies are capped at 256 MiB and responses at 64 MiB,
so a corrupted length field or a child that never sends the terminator cannot
make the wrapper buffer unbounded data.

## Building

Requires Go 1.21 or newer. No external dependencies.

```
go build -o bump-wrapper .
```

Cross-compile for Windows from any platform:

```
GOOS=windows GOARCH=amd64 go build -o bump-wrapper.exe .
```

On non-Windows platforms the wrapper uses plain `os.Stdin`/`os.Stdout`
(`stdio_other.go`); on Windows it uses the overlapped-I/O implementation
(`stdio_windows.go`).

## License

See the repository for license information.