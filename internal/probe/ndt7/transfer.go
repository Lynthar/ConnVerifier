package ndt7

import (
	"context"
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/coder/websocket"
)

const (
	minMessage = 1 << 10
	maxMessage = 16 << 20
	chunkSize  = 32 << 10
	closeWait  = 2 * time.Second
)

var (
	durationLimit = errors.New("ndt7 duration limit")
	byteLimit     = errors.New("ndt7 byte limit")
)

type liveTransfer struct {
	bytes, first atomic.Int64 // payload bytes and time from the handshake to the first byte
	server       atomic.Pointer[Measurement]
}

func transfer(ctx context.Context, ws *websocket.Conn, raw net.Conn, o Options, upload []byte, r *Result) {
	deadline, cancel := context.WithDeadlineCause(ctx, r.Handshake.Add(o.Duration), durationLimit)
	defer cancel()
	running, finish := context.WithCancelCause(deadline)
	defer finish(nil)

	var live *liveTransfer
	if o.rates != nil {
		live = &liveTransfer{}
		dir := "download"
		if upload != nil {
			dir = "upload"
		}
		wait := o.rates.Sample(running, dir, func() (float64, bool) {
			s := Result{LastMeasurement: live.server.Load(), Bytes: live.bytes.Load(),
				First: time.Duration(live.first.Load()), Last: time.Since(r.Handshake)}
			n, span, ok := s.goodputInputs(upload != nil, s.serverReport())
			if !ok {
				return 0, false
			}
			return float64(n) * 8 / span.Seconds(), true
		})
		defer wait()
	}

	// The reader owns all server fields. Only the payload direction updates byte counts and times.
	var workers sync.WaitGroup
	var readErr error
	var stopSampling func()
	if o.OnTransfer != nil {
		stopSampling = o.OnTransfer(upload != nil, raw.RemoteAddr())
	}
	workers.Go(func() {
		readErr = receive(ctx, running, finish, ws, r, live, upload != nil, o.Bytes)
		finish(readErr)
	})
	if upload != nil {
		workers.Go(func() { finish(send(ctx, running, ws, r, live, o.Bytes, upload)) })
	}
	<-running.Done()
	if stopSampling != nil {
		stopSampling()
	}
	cause := context.Cause(running)
	if cause == durationLimit || cause == byteLimit {
		// Canceling a WebSocket I/O context tears down TCP before Close can send its frame.
		force := time.AfterFunc(closeWait, func() { raw.Close() })
		ws.Close(websocket.StatusNormalClosure, "")
		force.Stop()
	}
	raw.Close()
	ws.CloseNow()
	workers.Wait()

	switch {
	case ctx.Err() != nil:
		r.End, r.Err = EndCanceled, ctx.Err()
	case cause == durationLimit:
		r.End = EndDuration
	case cause == byteLimit:
		r.End = EndBytes
	default:
		// A pending upload write can see a closed socket before the reader returns its close code.
		if websocket.CloseStatus(readErr) != -1 {
			cause = readErr
		}
		switch websocket.CloseStatus(readErr) {
		case websocket.StatusNormalClosure, websocket.StatusGoingAway, websocket.StatusNoStatusRcvd:
			r.End = EndServer
		default:
			r.End, r.Err = EndError, cause
		}
	}
}

func receive(ctx, running context.Context, finish context.CancelCauseFunc, ws *websocket.Conn, r *Result, live *liveTransfer, upload bool, limit int64) error {
	var buf [chunkSize]byte
	for {
		kind, reader, err := ws.Reader(ctx)
		if err != nil {
			return err
		}
		switch {
		case running.Err() != nil:
			_, err = io.Copy(io.Discard, reader)
		case kind == websocket.MessageText:
			err = r.readText(reader, upload)
			if upload && live != nil {
				live.server.Store(r.LastMeasurement)
			}
		case upload:
			return errors.New("ndt7: server sent binary data during upload")
		default:
			err = r.readBinary(running, reader, buf[:], limit, live)
			if err == byteLimit || err == durationLimit {
				// The peer may have to finish its write before it can read our close frame.
				finish(err)
				_, err = io.Copy(io.Discard, reader)
			}
		}
		if err != nil {
			return err
		}
	}
}

func (r *Result) readText(reader io.Reader, upload bool) error {
	b, err := io.ReadAll(io.LimitReader(reader, maxJSON+1))
	if err != nil {
		return err
	}
	if len(b) > maxJSON {
		r.OversizedText++
		_, err = io.Copy(io.Discard, reader)
		return err
	}
	m := decodeMeasurement(b)
	test := "download"
	if upload {
		test = "upload"
	}
	if m == nil || (m.Test != nil && *m.Test != test) || (m.Origin != nil && *m.Origin != "server") {
		return nil
	}
	r.LastMeasurement = m
	if m.ConnectionInfo != nil && m.ConnectionInfo.UUID != nil && *m.ConnectionInfo.UUID != "" {
		r.UUID = *m.ConnectionInfo.UUID
	}
	return nil
}

func (r *Result) readBinary(running context.Context, reader io.Reader, buf []byte, limit int64, live *liveTransfer) error {
	var size int64
	for running.Err() == nil {
		want := min(int64(len(buf)), limit-r.Bytes)
		if r.Bytes == 0 {
			want = 1 // The WebSocket reader fills the slice; stamp the first byte on arrival.
		}
		n, err := reader.Read(buf[:want])
		if n > 0 && running.Err() == nil {
			r.payload(n, live)
			size += int64(n)
			if size > maxMessage {
				return errors.New("ndt7: binary message exceeds 16 MiB")
			}
			if r.Bytes == limit {
				return byteLimit
			}
		}
		if err == io.EOF {
			if size < minMessage {
				return errors.New("ndt7: binary message below 1 KiB")
			}
			return nil
		}
		if err != nil {
			return err
		}
	}
	return context.Cause(running)
}

func send(ctx, running context.Context, ws *websocket.Conn, r *Result, live *liveTransfer, limit int64, buf []byte) error {
	if limit < minMessage {
		return byteLimit
	}
	size := int64(8 << 10)
	for running.Err() == nil {
		size = nextUploadSize(size, r.Bytes, limit-r.Bytes)
		w, err := ws.Writer(ctx, websocket.MessageBinary)
		if err != nil {
			return err
		}
		for data := buf[:size]; len(data) > 0; {
			if running.Err() != nil {
				return context.Cause(running)
			}
			written, err := w.Write(data[:min(len(data), chunkSize)])
			if written > 0 && running.Err() == nil {
				r.Bytes += int64(written)
				if live != nil {
					live.bytes.Store(r.Bytes)
				}
			}
			if err != nil {
				return err
			}
			data = data[written:]
		}
		if err := w.Close(); err != nil {
			return err
		}
		if running.Err() != nil {
			return context.Cause(running)
		}
		if r.Bytes == limit {
			return byteLimit
		}
	}
	return context.Cause(running)
}

func nextUploadSize(size, sent, left int64) int64 {
	if size < sent/16 {
		size = min(2*size, maxMessage)
	}
	size = min(size, left)
	if tail := left - size; tail > 0 && tail < minMessage {
		return left - minMessage // Leave a legal final message within the byte budget.
	}
	return size
}

func (r *Result) payload(n int, live *liveTransfer) {
	elapsed := time.Since(r.Handshake)
	if r.Bytes == 0 {
		r.First = elapsed
		if live != nil {
			live.first.Store(int64(elapsed))
		}
	}
	r.Last = elapsed
	r.Bytes += int64(n)
	if live != nil {
		live.bytes.Store(r.Bytes)
	}
}
