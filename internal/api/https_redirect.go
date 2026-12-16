package api

// Plain HTTP on the panel's HTTPS ports (http://host:2087/) gets a redirect to the same URL
// over HTTPS instead of Go's "Client sent an HTTP request to an HTTPS server" page. The
// listener looks at each new connection's first byte: a TLS handshake (0x16) goes on to
// ServeTLS untouched; anything else is read as one HTTP request and answered with a 301.

import (
	"bufio"
	"errors"
	"net"
	"net/http"
	"regexp"
	"sync"
	"time"
)

// redirectHostRE: a Host header fit for the Location header (name or IP, optional port).
var redirectHostRE = regexp.MustCompile(`^(?:[A-Za-z0-9.-]{1,253}|\[[0-9A-Fa-f:.]{2,45}\])(?::[0-9]{1,5})?$`)

// HTTPSRedirectListener wraps a TCP listener for http.Server.ServeTLS.
func HTTPSRedirectListener(inner net.Listener) net.Listener {
	l := &redirectListener{Listener: inner, conns: make(chan net.Conn), done: make(chan struct{}), sniffers: make(chan struct{}, 512)}
	go l.loop()
	return l
}

type redirectListener struct {
	net.Listener
	conns    chan net.Conn
	done     chan struct{}
	once     sync.Once
	err      error
	sniffers chan struct{} // bounds connections still being looked at
}

// loop accepts and sniffs each connection in its own goroutine, so a client that sends
// nothing never stalls the others.
func (l *redirectListener) loop() {
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				time.Sleep(50 * time.Millisecond)
				continue
			}
			l.once.Do(func() { l.err = err; close(l.done) })
			return
		}
		select {
		case l.sniffers <- struct{}{}:
			go func() { defer func() { <-l.sniffers }(); l.sniff(c) }()
		default:
			c.Close() // too many half-open connections at once
		}
	}
}

func (l *redirectListener) sniff(c net.Conn) {
	_ = c.SetReadDeadline(time.Now().Add(10 * time.Second))
	br := bufio.NewReaderSize(c, 4096)
	first, err := br.Peek(1)
	if err != nil {
		c.Close()
		return
	}
	_ = c.SetReadDeadline(time.Time{})
	if first[0] == 0x16 { // TLS handshake record
		select {
		case l.conns <- &peekedConn{Conn: c, r: br}:
		case <-l.done:
			c.Close()
		}
		return
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	req, err := http.ReadRequest(br) // bufio's 4 KiB caps the request line and headers
	if err != nil {
		return
	}
	host := req.Host
	if !redirectHostRE.MatchString(host) {
		host = c.LocalAddr().String()
	}
	uri := req.URL.RequestURI()
	if len(uri) > 2048 || len(uri) == 0 || uri[0] != '/' {
		uri = "/"
	}
	resp := "HTTP/1.1 301 Moved Permanently\r\nLocation: https://" + host + uri + "\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
	_, _ = c.Write([]byte(resp))
}

func (l *redirectListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.conns:
		return c, nil
	case <-l.done:
		return nil, l.err
	}
}

func (l *redirectListener) Close() error {
	err := l.Listener.Close()
	l.once.Do(func() { l.err = net.ErrClosed; close(l.done) })
	return err
}

// peekedConn returns the sniffed byte before reading on from the connection.
type peekedConn struct {
	net.Conn
	r *bufio.Reader
}

func (p *peekedConn) Read(b []byte) (int, error) { return p.r.Read(b) }
