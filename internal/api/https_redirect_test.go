package api

import (
	"bufio"
	"net"
	"net/http"
	"strings"
	"testing"
)

func TestHTTPSRedirectListener(t *testing.T) {
	inner, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	l := HTTPSRedirectListener(inner)
	defer l.Close()
	for _, c := range []struct{ host, want string }{
		{"panel.example.test:2087", "https://panel.example.test:2087/login?x=1"},
		{"bad host\"", "https://" + inner.Addr().String() + "/login?x=1"},
	} {
		conn, err := net.Dial("tcp", inner.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		_, _ = conn.Write([]byte("GET /login?x=1 HTTP/1.1\r\nHost: " + c.host + "\r\n\r\n"))
		resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
		conn.Close()
		if err != nil {
			t.Fatal(err)
		}
		if resp.StatusCode != 301 || resp.Header.Get("Location") != c.want {
			t.Errorf("%q: %d %q", c.host, resp.StatusCode, resp.Header.Get("Location"))
		}
	}
	// A TLS handshake byte is passed on to Accept untouched.
	conn, err := net.Dial("tcp", inner.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_, _ = conn.Write([]byte{0x16, 0x03, 0x01})
	got, err := l.Accept()
	if err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 3)
	if n, _ := got.Read(buf); n < 1 || buf[0] != 0x16 || !strings.HasPrefix(string(buf[:n]), "\x16") {
		t.Errorf("tls bytes: %v", buf[:n])
	}
	got.Close()
}
