package main

import (
	"errors"
	"testing"
	"time"
)

func TestSettleIsIdempotentAndReturns(t *testing.T) {
	l := NewLedger(0, 1, 10)
	a := l.Settle("t1", 1000, "12345678")
	b := l.Settle("t1", 1000, "12345678")
	if a != b || a.Status != "SETTLED" || len(a.E2EID) != 32 {
		t.Fatalf("liquidação: %+v", a)
	}
	if _, err := l.Return(a.E2EID, 600, "med_fraude"); err != nil {
		t.Fatal(err)
	}
	if _, err := l.Return(a.E2EID, 600, "med_fraude"); !errors.Is(err, ErrOverReturn) {
		t.Fatalf("esperado erro de devolução acima do valor, veio %v", err)
	}
	s, _ := l.Return(a.E2EID, 400, "operacional")
	if s.Status != "RETURNED" {
		t.Fatalf("devolução total deveria marcar RETURNED: %+v", s)
	}
}

func TestReturnRateAndBound(t *testing.T) {
	l := NewLedger(1, 1, 3)
	for _, id := range []string{"a", "b", "c", "d"} {
		if s := l.Settle(id, 10, "1"); s.Status != "RETURNED" {
			t.Fatalf("com taxa 1 tudo volta: %+v", s)
		}
	}
	if len(l.byTransfer) != 3 {
		t.Fatalf("limite de memória: %d", len(l.byTransfer))
	}
}

func TestRequestMED(t *testing.T) {
	l := NewLedger(0, 1, 10)
	s := l.Settle("t1", 1000, "123")
	if _, err := l.Return(s.E2EID, 300, "operacional"); err != nil {
		t.Fatal(err)
	}
	m, err := l.RequestMED(s.E2EID, "caso-1", time.Now())
	if err != nil || m.ReturnedCents != 700 || m.Protocol == "" {
		t.Fatalf("MED: %+v %v", m, err)
	}
	again, _ := l.RequestMED(s.E2EID, "caso-1", time.Now())
	if again.Protocol != m.Protocol {
		t.Fatal("o segundo pedido deveria ter o mesmo protocolo")
	}
	if _, err := l.RequestMED("E-inexistente", "x", time.Now()); err != ErrNotFound {
		t.Fatalf("esperava ErrNotFound: %v", err)
	}
}
