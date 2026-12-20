package main

import (
	"testing"
	"time"
)

func newTestEngine(t *testing.T) *Engine {
	b, err := LoadBands(nil)
	if err != nil {
		t.Fatal(err)
	}
	loc, _ := time.LoadLocation("America/Sao_Paulo")
	return NewEngine(b, []string{"chave-bloqueada"}, loc)
}

func req(customer, payee string, amount int64, at time.Time) Request {
	r := Request{TransferID: "t", CustomerID: customer, AccountID: "a", Segment: "varejo", AmountCents: amount,
		AccountCreatedAt: at.Add(-400 * 24 * time.Hour), RequestedAt: at}
	r.Destination.PixKey = payee
	old := at.Add(-300 * 24 * time.Hour)
	r.Destination.KeyCreatedAt = &old
	dev := "dev-" + customer
	r.Device.ID = &dev
	r.Geo = &struct {
		Lat float64 `json:"lat"`
		Lon float64 `json:"lon"`
	}{-23.55, -46.63}
	return r
}

func TestBands(t *testing.T) {
	b, _ := LoadBands(nil)
	cases := []struct {
		seg   string
		score float64
		want  string
	}{
		{"varejo", 0.49, "APPROVED"}, {"varejo", 0.50, "APPROVED_FLAGGED"}, {"varejo", 0.80, "STEP_UP"},
		{"varejo", 0.90, "BLOCKED"}, {"alta_renda", 0.55, "APPROVED"}, {"pj", 0.60, "APPROVED_FLAGGED"},
	}
	for _, c := range cases {
		if got := b.Decide(c.seg, c.score); got != c.want {
			t.Errorf("%s %.2f = %s, esperado %s", c.seg, c.score, got, c.want)
		}
	}
	if _, err := LoadBands([]byte(`{"segments":{"varejo":{"flag":0.9,"step_up":0.5,"block":0.95}}}`)); err == nil {
		t.Error("faixas fora de ordem deveriam falhar")
	}
}

func TestFlaggedKeyIsBlockedByRule(t *testing.T) {
	e := newTestEngine(t)
	r := req("c1", "k1", 1000, time.Now())
	r.Destination.Flagged = true
	res := e.Evaluate(r)
	if res.Decision != "BLOCKED" || len(res.RulesHit) == 0 {
		t.Fatalf("esperado BLOCKED por regra, veio %s %v", res.Decision, res.RulesHit)
	}
	if res := e.Evaluate(req("c1", "chave-bloqueada", 1000, time.Now())); res.Decision != "BLOCKED" {
		t.Fatalf("lista de bloqueio: %s", res.Decision)
	}
}

func TestUsualPaymentIsApproved(t *testing.T) {
	e := newTestEngine(t)
	at := time.Date(2026, 12, 20, 15, 0, 0, 0, time.UTC)
	var res Result
	for i := 0; i < 5; i++ {
		res = e.Evaluate(req("c1", "padaria", 20_000, at.Add(time.Duration(i)*24*time.Hour)))
	}
	if res.Decision != "APPROVED" || res.Score > 0.1 {
		t.Fatalf("pagamento habitual: %s %.3f %+v", res.Decision, res.Score, res.Reasons)
	}
}

func TestMuleAccountScoreGrowsWithDistinctPayers(t *testing.T) {
	e := newTestEngine(t)
	at := time.Date(2026, 12, 20, 15, 0, 0, 0, time.UTC)
	newKey := at.Add(-24 * time.Hour)
	var first, last Result
	for i := 0; i < 8; i++ {
		r := req("vitima-"+string(rune('a'+i)), "laranja", 80_000, at.Add(time.Duration(i)*10*time.Minute))
		r.Destination.KeyCreatedAt = &newKey
		res := e.Evaluate(r)
		if i == 0 {
			first = res
		}
		last = res
	}
	if !(last.Score > first.Score) || last.Decision == "APPROVED" {
		t.Fatalf("conta laranja deveria subir o score: primeiro %.3f, último %.3f %s", first.Score, last.Score, last.Decision)
	}
	if last.Reasons[0].Feature != "payee_distinct_payers_24h" {
		t.Fatalf("principal motivo deveria ser pagadores distintos: %+v", last.Reasons)
	}
}

func TestAccountTakeoverIsBlockedOrSteppedUp(t *testing.T) {
	e := newTestEngine(t)
	at := time.Date(2026, 12, 20, 15, 0, 0, 0, time.UTC)
	for i := 0; i < 5; i++ {
		e.Evaluate(req("c1", "mercado", 20_000, at.Add(time.Duration(i)*time.Hour*24)))
	}
	r := req("c1", "golpista", 300_000, at.Add(6*24*time.Hour))
	other := "dev-fraudador"
	r.Device.ID = &other
	r.Geo.Lat, r.Geo.Lon = -3.10, -60.02 // Manaus
	res := e.Evaluate(r)
	if res.Decision != "BLOCKED" && res.Decision != "STEP_UP" {
		t.Fatalf("account takeover: %s %.3f %+v", res.Decision, res.Score, res.Reasons)
	}
}

func TestPruneUsesTransactionClock(t *testing.T) {
	e := newTestEngine(t)
	at := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	e.Evaluate(req("c1", "k1", 1000, at))
	e.Evaluate(req("c2", "k2", 1000, at.Add(10*24*time.Hour)))
	c, p := e.Prune(7 * 24 * time.Hour)
	if c != 1 || p != 1 {
		t.Fatalf("depois do prune: %d clientes, %d recebedores", c, p)
	}
}
