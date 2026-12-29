package hap

import (
	"net"
)

// maxConns is more than a home has Apple devices that talk to an accessory
// directly, and more than the 8 that HAP asks for.
const maxConns = 16

type listener struct {
	*net.TCPListener
	room chan struct{}
}

func newListener(ln *net.TCPListener) *listener {
	return &listener{ln, make(chan struct{}, maxConns)}
}

func (ln *listener) Accept() (con net.Conn, err error) {
	// With its keepalives, as nothing else notices a client that is gone.
	con, err = ln.AcceptTCP()
	if err != nil {
		return
	}
	for {
		select {
		case ln.room <- struct{}{}:
		default:
			con.Close()
			if con, err = ln.AcceptTCP(); err != nil {
				return
			}
			continue
		}
		break
	}

	conn := newConn(con, func() { <-ln.room })
	setConn(conn.RemoteAddr().String(), conn)

	return conn, err
}

func (ln *listener) Close() error {
	return ln.TCPListener.Close()
}

func (ln *listener) Addr() net.Addr {
	return ln.TCPListener.Addr()
}
