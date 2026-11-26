//go:build !linux

package netx

import (
	"context"
	"errors"
	"net"
)

func originalPort(net.Conn) (int, error) { return 0, errors.ErrUnsupported }

func listenDst(context.Context, string) (DstConn, error) { return nil, errors.ErrUnsupported }
