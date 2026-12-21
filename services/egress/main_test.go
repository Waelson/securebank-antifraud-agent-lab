package main

import (
	"bufio"
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func connect(t *testing.T, proxy, target string) (int, net.Conn, *bufio.Reader) {
	t.Helper()
	c, err := net.Dial("tcp", proxy)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.WriteString(c, "CONNECT "+target+" HTTP/1.1\r\nHost: "+target+"\r\n\r\n")
	br := bufio.NewReader(c)
	res, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil {
		t.Fatal(err)
	}
	return res.StatusCode, c, br
}

func TestSoLiberaAllowlist(t *testing.T) {
	// "api.openai.com:443" vira um eco local: o teste não sai para a internet.
	echo, _ := net.Listen("tcp", "127.0.0.1:0")
	defer echo.Close()
	go func() {
		for {
			c, err := echo.Accept()
			if err != nil {
				return
			}
			go func() { _, _ = io.Copy(c, c); c.Close() }()
		}
	}()
	p := &Proxy{Allow: parseAllow("API.openai.com"), Dial: func(ctx context.Context, n, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, n, echo.Addr().String())
	}}
	srv := httptest.NewServer(p)
	defer srv.Close()
	addr := strings.TrimPrefix(srv.URL, "http://")

	code, c, br := connect(t, addr, "api.openai.com:443")
	if code != 200 {
		t.Fatalf("api.openai.com: %d", code)
	}
	_, _ = io.WriteString(c, "ping\n")
	line, _ := br.ReadString('\n')
	c.Close()
	if line != "ping\n" {
		t.Fatalf("túnel não ecoou: %q", line)
	}

	for _, target := range []string{"github.com:443", "api.openai.com:80", "api.openai.com.evil.com:443", "10.0.0.1:5432"} {
		if code, c, _ := connect(t, addr, target); code != http.StatusForbidden {
			t.Errorf("%s: %d, esperado 403", target, code)
		} else {
			c.Close()
		}
	}
	res, err := http.Get(srv.URL + "/qualquer")
	if err != nil || res.StatusCode != http.StatusForbidden {
		t.Errorf("GET simples deveria ser 403")
	}
	if p.opened.Load() != 1 || p.denied.Load() != 5 {
		t.Errorf("contadores: aberto=%d negado=%d", p.opened.Load(), p.denied.Load())
	}
}

func TestParseAllow(t *testing.T) {
	got := parseAllow(" api.openai.com , x.com:8443,,")
	if len(got) != 2 || got[0] != "api.openai.com:443" || got[1] != "x.com:8443" {
		t.Fatal(got)
	}
}
