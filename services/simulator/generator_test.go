package main

import (
	"testing"
	"time"
)

func testPopulation(t *testing.T) *Population {
	accounts, payees := Generate(GenerateRequest{Customers: 300, Seed: 42}, time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC))
	p := &Population{Accounts: accounts}
	for _, s := range payees {
		switch {
		case s.Kind == "legit":
			p.Legit = append(p.Legit, s)
		case s.Flagged:
			p.Flagged = append(p.Flagged, s)
		default:
			p.Mules = append(p.Mules, s)
		}
	}
	return p
}

func TestScenariosLoadAndValidate(t *testing.T) {
	sc, err := LoadScenarios("")
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"conta-laranja", "falsa-central", "account-takeover", "pequenas-em-sequencia",
		"fraude-discreta", "legitimo-estranho"} {
		if sc[id] == nil {
			t.Errorf("cenário %s ausente", id)
		}
	}
	if sc["conta-laranja"].Transfers != 8 || sc["falsa-central"].Transfers != 3 {
		t.Errorf("transferências por instância erradas")
	}
	bad := Scenario{ID: "x", Label: "fraud", StepUpResponse: "talvez", Steps: []Step{{Repeat: 1}}}
	if bad.validate() == nil {
		t.Error("step_up_response inválido deveria falhar")
	}
}

func TestPopulationIsDeterministic(t *testing.T) {
	a1, p1 := Generate(GenerateRequest{Customers: 50, Seed: 7}, time.Unix(0, 0))
	a2, p2 := Generate(GenerateRequest{Customers: 50, Seed: 7}, time.Unix(0, 0))
	if a1[10].AccountID != a2[10].AccountID || p1[3].PixKey != p2[3].PixKey {
		t.Fatal("mesma seed deveria gerar a mesma população")
	}
	victims := 0
	for _, a := range a1 {
		if a.Role == "vitima" {
			victims++
		}
	}
	if victims == 0 {
		t.Fatal("população sem vítimas")
	}
}

func run(t *testing.T, req RunRequest, n int) []Job {
	sc, _ := LoadScenarios("")
	var list []*Scenario
	for _, id := range req.ScenarioIDs {
		list = append(list, sc[id])
	}
	loc, _ := time.LoadLocation("America/Sao_Paulo")
	g, err := NewGenerator(req, list, testPopulation(t), loc, time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatal(err)
	}
	var out []Job
	for len(out) < n {
		j, ok := g.Next()
		if !ok {
			break
		}
		out = append(out, j)
	}
	return out
}

func TestContinuousMixAndClock(t *testing.T) {
	ratio := 0.04
	req := RunRequest{Mode: "continuous", Seed: 1, FraudRatio: &ratio,
		ScenarioIDs: []string{"conta-laranja", "falsa-central", "account-takeover", "pequenas-em-sequencia", "fraude-discreta"}}
	jobs := run(t, req, 10_000)
	if len(jobs) != 10_000 {
		t.Fatalf("gerou %d", len(jobs))
	}
	fraud, night := 0, 0
	loc, _ := time.LoadLocation("America/Sao_Paulo")
	for i, j := range jobs {
		if j.Label == "fraud" {
			fraud++
		}
		if i > 0 && j.SimulatedAt.Before(jobs[i-1].SimulatedAt) {
			t.Fatalf("relógio simulado voltou no tempo no job %d", i)
		}
		if j.ScenarioID == legitScenario && j.SimulatedAt.In(loc).Hour() < 5 {
			night++
		}
	}
	share := float64(fraud) / float64(len(jobs))
	if share < 0.02 || share > 0.07 {
		t.Fatalf("proporção de fraude %.3f fora de 2%%-7%%", share)
	}
	days := jobs[len(jobs)-1].SimulatedAt.Sub(jobs[0].SimulatedAt).Hours() / 24
	if days < 5 {
		t.Fatalf("10 mil transações de 300 clientes deveriam cobrir vários dias simulados, cobriram %.1f", days)
	}
	if float64(night)/float64(len(jobs)) > 0.02 {
		t.Fatalf("tráfego normal de madrugada demais: %d", night)
	}
	again := run(t, req, 100)
	if again[50].AmountCents != jobs[50].AmountCents || again[50].PixKey != jobs[50].PixKey {
		t.Fatal("mesma seed deveria gerar a mesma sequência")
	}
}

func TestScenarioModeShapes(t *testing.T) {
	jobs := run(t, RunRequest{Mode: "scenarios", Seed: 3, ScenarioIDs: []string{"conta-laranja", "recebedor-novo-madrugada"}}, 1000)
	if len(jobs) != 9 {
		t.Fatalf("esperado 8 + 1 transferências, veio %d", len(jobs))
	}
	payers, payee := map[string]bool{}, ""
	loc, _ := time.LoadLocation("America/Sao_Paulo")
	for _, j := range jobs {
		switch j.ScenarioID {
		case "conta-laranja":
			payers[j.Account.AccountID] = true
			if payee != "" && payee != j.PixKey {
				t.Fatal("conta laranja: todos pagam a mesma chave")
			}
			payee = j.PixKey
		case "recebedor-novo-madrugada":
			if h := j.SimulatedAt.In(loc).Hour(); h >= 5 {
				t.Fatalf("madrugada às %dh", h)
			}
		}
	}
	if len(payers) < 6 {
		t.Fatalf("conta laranja precisa de pagadores distintos: %d", len(payers))
	}
}
