// Proxy de saída da rede do agente (fase 6).
//
// A rede "agente" é interna (sem rota para fora): o único caminho para a internet é este
// proxy, que fica nas redes agente e app e só abre túnel (HTTP CONNECT) para os destinos de
// EGRESS_ALLOW (padrão api.openai.com:443). Qualquer outro destino recebe 403 e vira log. Não
// há proxy de HTTP simples: o agente só fala HTTPS com a OpenAI; o resto é interno.
//
//	egress serve        proxy em :3128, saúde em :8080/healthz
//	egress healthcheck  usado pelo healthcheck do compose (imagem distroless, sem shell)
package main

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

const version = "0.6.0"

type Proxy struct {
	Allow  []string // host:porta, comparação exata e sem diferença de caixa
	Dial   func(ctx context.Context, network, addr string) (net.Conn, error)
	Idle   time.Duration
	opened atomic.Int64
	denied atomic.Int64
}

func (p *Proxy) allowed(target string) bool {
	host, port, err := net.SplitHostPort(target)
	if err != nil || host == "" || port == "" {
		return false
	}
	return slices.Contains(p.Allow, strings.ToLower(net.JoinHostPort(host, port)))
}

func (p *Proxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodConnect {
		p.denied.Add(1)
		slog.Warn("egress negado", "motivo", "só CONNECT", "metodo", r.Method, "destino", r.Host, "origem", r.RemoteAddr)
		http.Error(w, "egress: só túnel CONNECT para destinos liberados", http.StatusForbidden)
		return
	}
	target := r.Host
	if !p.allowed(target) {
		p.denied.Add(1)
		slog.Warn("egress negado", "motivo", "destino fora da allowlist", "destino", target, "origem", r.RemoteAddr)
		http.Error(w, "egress: destino fora da allowlist", http.StatusForbidden)
		return
	}
	dial := p.Dial
	if dial == nil {
		dial = (&net.Dialer{Timeout: 10 * time.Second}).DialContext
	}
	up, err := dial(r.Context(), "tcp", target)
	if err != nil {
		slog.Warn("egress: destino não respondeu", "destino", target, "erro", err)
		http.Error(w, "egress: destino indisponível", http.StatusBadGateway)
		return
	}
	hj, ok := w.(http.Hijacker)
	if !ok {
		up.Close()
		http.Error(w, "egress: hijack indisponível", http.StatusInternalServerError)
		return
	}
	down, buf, err := hj.Hijack()
	if err != nil {
		up.Close()
		return
	}
	_, _ = down.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n"))
	p.opened.Add(1)
	start := time.Now()
	slog.Info("egress túnel aberto", "destino", target, "origem", r.RemoteAddr)
	var wg sync.WaitGroup
	wg.Add(2)
	go func() { // cliente -> destino (inclui o que já estava no buffer de leitura)
		defer wg.Done()
		_, _ = io.Copy(up, buf)
		closeWrite(up)
	}()
	go func() {
		defer wg.Done()
		_, _ = io.Copy(down, up)
		closeWrite(down)
	}()
	wg.Wait()
	up.Close()
	down.Close()
	slog.Info("egress túnel fechado", "destino", target, "duracao_ms", time.Since(start).Milliseconds())
}

func closeWrite(c net.Conn) {
	if tc, ok := c.(interface{ CloseWrite() error }); ok {
		_ = tc.CloseWrite()
	}
}

func parseAllow(s string) []string {
	var out []string
	for _, a := range strings.Split(s, ",") {
		a = strings.ToLower(strings.TrimSpace(a))
		if a == "" {
			continue
		}
		if !strings.Contains(a, ":") {
			a += ":443"
		}
		out = append(out, a)
	}
	return out
}

func env(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

func main() {
	slog.SetDefault(slog.New(slog.NewJSONHandler(os.Stdout, nil)).With("service", "egress-proxy", "version", version))
	cmd := "serve"
	if len(os.Args) > 1 {
		cmd = os.Args[1]
	}
	health := env("HEALTH_ADDR", ":8080")
	if cmd == "healthcheck" {
		c := http.Client{Timeout: 2 * time.Second}
		res, err := c.Get("http://127.0.0.1" + health + "/healthz")
		if err != nil || res.StatusCode != http.StatusOK {
			os.Exit(1)
		}
		return
	}
	p := &Proxy{Allow: parseAllow(env("EGRESS_ALLOW", "api.openai.com:443"))}
	slog.Info("egress proxy", "allow", p.Allow)

	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"status":"ok"}`)
	})
	mux.HandleFunc("GET /stats", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"opened":`+strconv.FormatInt(p.opened.Load(), 10)+`,"denied":`+strconv.FormatInt(p.denied.Load(), 10)+`}`)
	})
	srv := &http.Server{Addr: env("PROXY_ADDR", ":3128"), Handler: p, ReadHeaderTimeout: 10 * time.Second}
	hs := &http.Server{Addr: health, Handler: mux, ReadHeaderTimeout: 5 * time.Second}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	go func() {
		if err := hs.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			slog.Error("saúde", "erro", err)
			os.Exit(1)
		}
	}()
	go func() {
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			slog.Error("proxy", "erro", err)
			os.Exit(1)
		}
	}()
	<-ctx.Done()
	sctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = srv.Shutdown(sctx)
	_ = hs.Shutdown(sctx)
}
