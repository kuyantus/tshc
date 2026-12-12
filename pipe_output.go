package main

import (
	"context"
	"errors"
	"io"
	"math"
	"os"
	"time"

	"golang.org/x/sys/unix"
)

var errOutputStalled = errors.New("tsh output stalled")

// A redirected standard stream can be an inherited, blocking pipe without
// support for SetWriteDeadline. Never change O_NONBLOCK on a shared file
// description. The polling fallback assumes one writer for this pipe.
func loginOutput(ctx context.Context, w io.Writer) io.Writer {
	f, ok := w.(*os.File)
	if !ok {
		return w
	}
	info, err := f.Stat()
	if err != nil || info.Mode()&os.ModeNamedPipe == 0 {
		return w
	}
	return loginPipe{ctx: ctx, file: f}
}

type loginPipe struct {
	ctx  context.Context
	file *os.File
}

func (p loginPipe) Write(data []byte) (int, error) {
	conn, err := p.file.SyscallConn()
	if err != nil {
		return 0, err
	}
	written := 0
	for written < len(data) {
		var readyErr error
		if err := conn.Control(func(fd uintptr) { readyErr = waitPipeOutput(p.ctx, fd) }); err != nil {
			return written, err
		}
		if readyErr != nil {
			return written, errors.Join(errOutputStalled, readyErr)
		}
		// Limit each write to the portable lower bound for PIPE_BUF.
		size := min(512, len(data)-written)
		n, err := p.file.Write(data[written : written+size])
		written += n
		if err != nil {
			return written, err
		}
		if n == 0 {
			return written, io.ErrShortWrite
		}
	}
	return written, nil
}

func waitPipeOutput(ctx context.Context, fd uintptr) error {
	if fd > math.MaxInt32 {
		return errors.New("pipe descriptor is out of range")
	}
	fds := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLOUT}}
	const interval = 50 * time.Millisecond
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		ready, err := unix.Poll(fds, int(interval.Milliseconds()))
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if err != nil {
			return err
		}
		if ready == 0 {
			continue
		}
		if fds[0].Revents&(unix.POLLERR|unix.POLLHUP|unix.POLLNVAL) != 0 {
			return io.ErrClosedPipe
		}
		if fds[0].Revents&unix.POLLOUT != 0 {
			return ctx.Err()
		}
	}
}
