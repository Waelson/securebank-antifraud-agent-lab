package main

import (
	"context"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/redis/go-redis/v9"
)

// TestDailyLimitConcurrent: 21 propostas ao mesmo tempo com limite 20 geram no máximo 20
// MEDs. Precisa de um Redis de verdade (REDIS_TEST_ADDR, ex.: localhost:6379 no CI).
func TestDailyLimitConcurrent(t *testing.T) {
	addr := os.Getenv("REDIS_TEST_ADDR")
	if addr == "" {
		t.Skip("REDIS_TEST_ADDR não definido")
	}
	rdb := redis.NewClient(&redis.Options{Addr: addr})
	defer rdb.Close()
	ctx := context.Background()
	c := &RedisCounter{R: rdb, Prefix: "teste:med:" + time.Now().Format("150405.000000") + ":"}
	defer rdb.Del(ctx, c.key())

	var ok, denied atomic.Int64
	var wg sync.WaitGroup
	start := make(chan struct{})
	for range 21 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			_, got, err := c.Reserve(ctx, 20)
			if err != nil {
				t.Error(err)
				return
			}
			if got {
				ok.Add(1)
			} else {
				denied.Add(1)
			}
		}()
	}
	close(start)
	wg.Wait()
	if ok.Load() != 20 || denied.Load() != 1 {
		t.Fatalf("esperava 20 vagas e 1 negada, veio %d e %d", ok.Load(), denied.Load())
	}
	if used, _ := c.Used(ctx); used != 20 {
		t.Fatalf("contador deveria ficar em 20, ficou em %d", used)
	}
	// O SPI recusou um MED: a vaga volta.
	if err := c.Release(ctx); err != nil {
		t.Fatal(err)
	}
	if _, got, _ := c.Reserve(ctx, 20); !got {
		t.Fatal("a vaga devolvida deveria poder ser usada")
	}
	if ttl := rdb.TTL(ctx, c.key()).Val(); ttl != -1 {
		t.Fatalf("a chave não pode ter TTL (volatile-lru descartaria o contador): %v", ttl)
	}
}

func TestDailyKeyUsesLocalDay(t *testing.T) {
	loc, _ := time.LoadLocation("America/Sao_Paulo")
	// 01:30 UTC de 22/12 ainda é 21/12 em São Paulo.
	c := &RedisCounter{Prefix: "p:", Loc: loc, Now: func() time.Time { return time.Date(2026, 12, 22, 1, 30, 0, 0, time.UTC) }}
	if c.key() != "p:2026-12-21" {
		t.Fatalf("chave do dia: %s", c.key())
	}
}

func TestCaseTypology(t *testing.T) {
	for in, want := range map[string]string{"conta_laranja": "conta_laranja", "pequenas_em_sequencia": "outra", "recebedor_novo_madrugada": "outra"} {
		if got := caseTypology(in); got == nil || *got != want {
			t.Errorf("%s -> %v", in, got)
		}
	}
	if caseTypology("") != nil {
		t.Error("vazio deveria ser nil")
	}
}
