package main

import (
	"bufio"
	"compress/gzip"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"math/rand/v2"
	"os"
	"path/filepath"
	"sort"
	"time"
)

// Dataset de treino da fase 2: o mesmo gerador das execuções (população, tráfego normal
// e cenários YAML), rodado offline por meses simulados, sem passar pelo core. Cada linha
// tem exatamente o corpo que o core manda ao POST /fraud/evaluate, mais o rótulo do
// cenário. As features não saem daqui: o pacote Python securebank-ml as calcula com o
// mesmo código que roda online.
//
//	simulator dataset -out /data/dataset.jsonl.gz -days 90 -customers 1500 -seed 42

// DatasetConfig são os parâmetros do dataset.
type DatasetConfig struct {
	Out        string
	Days       int
	Customers  int
	FraudRatio float64
	Seed       int64
	Start      time.Time
	Force      bool
}

// DatasetRow é uma linha do dataset (JSON Lines).
type DatasetRow struct {
	TransferID       string         `json:"transfer_id"`
	CustomerID       string         `json:"customer_id"`
	AccountID        string         `json:"account_id"`
	Segment          string         `json:"segment"`
	AmountCents      int64          `json:"amount_cents"`
	AccountCreatedAt time.Time      `json:"account_created_at"`
	Destination      map[string]any `json:"destination"`
	Device           map[string]any `json:"device"`
	Geo              map[string]any `json:"geo"`
	RequestedAt      time.Time      `json:"requested_at"`
	// Rótulo e origem (não vão para o motor).
	Label      int    `json:"label"`
	ScenarioID string `json:"scenario_id"`
	InstanceID string `json:"instance_id,omitempty"`
	Typology   string `json:"typology,omitempty"`
	// O que o "cliente" responde no step-up (confirm, deny ou timeout), para medir o
	// valor salvo: o golpista nega, a vítima guiada pela falsa central confirma.
	StepUpResponse string `json:"step_up_response"`
}

func parseDatasetFlags(args []string) (DatasetConfig, error) {
	fs := flag.NewFlagSet("dataset", flag.ContinueOnError)
	c := DatasetConfig{}
	start := fs.String("start", "2026-06-01T03:00:00Z", "início do relógio simulado (RFC 3339)")
	fs.StringVar(&c.Out, "out", "/data/dataset.jsonl.gz", "arquivo de saída (.jsonl.gz)")
	fs.IntVar(&c.Days, "days", 90, "dias simulados")
	fs.IntVar(&c.Customers, "customers", 1500, "clientes sintéticos")
	fs.Float64Var(&c.FraudRatio, "fraud-ratio", 0.02, "fração de transferências de cenários (fraude e ruído)")
	fs.Int64Var(&c.Seed, "seed", 42, "seed (o mesmo valor gera o mesmo dataset)")
	fs.BoolVar(&c.Force, "force", false, "regera mesmo se o arquivo já existir")
	if err := fs.Parse(args); err != nil {
		return c, err
	}
	t, err := time.Parse(time.RFC3339, *start)
	if err != nil {
		return c, fmt.Errorf("-start: %w", err)
	}
	c.Start = t
	if c.Days < 1 || c.Customers < 10 || c.FraudRatio <= 0 || c.FraudRatio >= 1 {
		return c, fmt.Errorf("parâmetros inválidos: days>=1, customers>=10, 0<fraud-ratio<1")
	}
	return c, nil
}

func datasetCmd(ctx context.Context) error {
	cfg, err := parseDatasetFlags(os.Args[2:])
	if err != nil {
		return err
	}
	if _, err := os.Stat(cfg.Out); err == nil && !cfg.Force {
		slog.Info("dataset já existe; nada a fazer (use -force para regerar)", "arquivo", cfg.Out)
		return nil
	}
	scenarios, err := LoadScenarios(os.Getenv("SCENARIOS_DIR"))
	if err != nil {
		return err
	}
	loc, err := time.LoadLocation("America/Sao_Paulo")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(cfg.Out), 0o755); err != nil {
		return err
	}
	tmp := cfg.Out + ".tmp"
	f, err := os.Create(tmp)
	if err != nil {
		return err
	}
	defer os.Remove(tmp)
	gz := gzip.NewWriter(f)
	bw := bufio.NewWriterSize(gz, 1<<20)
	stats, err := WriteDataset(ctx, bw, cfg, scenarios, loc)
	if err == nil {
		err = bw.Flush()
	}
	if err == nil {
		err = gz.Close()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	if err := os.Rename(tmp, cfg.Out); err != nil {
		return err
	}
	slog.Info("dataset gerado", "arquivo", cfg.Out, "linhas", stats.Rows, "fraudes", stats.Fraud,
		"por_cenario", stats.ByScenario)
	return nil
}

// DatasetStats resume o que foi gerado.
type DatasetStats struct {
	Rows       int
	Fraud      int
	ByScenario map[string]int
}

// WriteDataset gera as linhas em ordem de relógio simulado.
func WriteDataset(ctx context.Context, w io.Writer, cfg DatasetConfig, scenarios map[string]*Scenario, loc *time.Location) (DatasetStats, error) {
	stats := DatasetStats{ByScenario: map[string]int{}}
	accounts, payees := Generate(GenerateRequest{Customers: cfg.Customers, Seed: cfg.Seed}, cfg.Start)
	pop := &Population{Accounts: accounts}
	for _, s := range payees {
		switch {
		case s.Kind == "legit":
			pop.Legit = append(pop.Legit, s)
		case s.Flagged:
			pop.Flagged = append(pop.Flagged, s)
		default:
			pop.Mules = append(pop.Mules, s)
		}
	}

	// Atributos que, nas execuções, vêm do core (conta) e do DICT simulado (chave).
	r := rand.New(rand.NewPCG(uint64(cfg.Seed), 0xda7a5e7))
	accountCreated := map[string]time.Time{}
	for _, a := range accounts {
		accountCreated[a.AccountID] = cfg.Start.Add(-time.Duration(60+r.IntN(3000)) * 24 * time.Hour)
	}
	type dictEntry struct {
		holderType, ispb string
		keyCreated       time.Time
		flagged, mule    bool
		aged             bool      // laranja antiga (chave com meses)
		firstUse         time.Time // zero = nunca usada
		lifetime         time.Duration
	}
	dict := map[string]*dictEntry{}
	for _, p := range payees {
		ht := "pf"
		if x := r.Float64(); (p.Kind == "legit" && x < 0.4) || (p.Kind == "mule" && x < 0.15) {
			ht = "pj"
		}
		dict[p.PixKey] = &dictEntry{holderType: ht, ispb: pick(r, otherISPBs), keyCreated: p.KeyCreatedAt,
			flagged: p.Flagged, mule: p.Kind == "mule", aged: cfg.Start.Sub(p.KeyCreatedAt) > 10*24*time.Hour}
	}
	current := map[string]string{} // chave original da laranja -> chave em uso agora

	var ids []string
	for id := range scenarios {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	var scen []*Scenario
	for _, id := range ids {
		scen = append(scen, scenarios[id])
	}
	ratio := cfg.FraudRatio
	gen, err := NewGenerator(RunRequest{Mode: "continuous", Seed: cfg.Seed, FraudRatio: &ratio}, scen, pop, loc, cfg.Start)
	if err != nil {
		return stats, err
	}
	end := cfg.Start.Add(time.Duration(cfg.Days) * 24 * time.Hour)
	enc := json.NewEncoder(w)
	for {
		if stats.Rows%10000 == 0 && ctx.Err() != nil {
			return stats, ctx.Err()
		}
		j, ok := gen.Next()
		if !ok || j.SimulatedAt.After(end) {
			break
		}
		if k, ok := current[j.PixKey]; ok {
			j.PixKey = k
		}
		d := dict[j.PixKey]
		if d.mule {
			// Em meses simulados as laranjas se renovam: cada uma é "queimada" depois de 7 a
			// 30 dias de uso (MED, bloqueio) e outra, do mesmo tipo, entra no lugar. Sem isso
			// a mesma laranja acumularia histórico por 90 dias e o modelo aprenderia isso.
			if !d.firstUse.IsZero() && j.SimulatedAt.Sub(d.firstUse) > d.lifetime {
				orig := j.PixKey
				for o, k := range current {
					if k == j.PixKey {
						orig = o
					}
				}
				nd := *d
				nd.firstUse = time.Time{}
				j.PixKey = uuidFrom(r)
				dict[j.PixKey] = &nd
				current[orig] = j.PixKey
				d = &nd
			}
			if d.firstUse.IsZero() {
				d.firstUse = j.SimulatedAt
				d.lifetime = time.Duration(7+r.IntN(24)) * 24 * time.Hour
				// A chave nasce pouco antes do primeiro uso (1 h a 10 dias), como numa
				// execução ao vivo logo depois de gerar as contas; a antiga tem meses.
				if d.aged {
					d.keyCreated = j.SimulatedAt.Add(-time.Duration(60+r.IntN(4*365)) * 24 * time.Hour)
				} else {
					d.keyCreated = j.SimulatedAt.Add(-time.Duration(1+r.IntN(10*24)) * time.Hour)
				}
			}
		}
		label := 0
		if j.Label == "fraud" {
			label = 1
			stats.Fraud++
		}
		row := DatasetRow{
			TransferID: uuidFrom(r), CustomerID: j.Account.CustomerID, AccountID: j.Account.AccountID,
			Segment: j.Account.Segment, AmountCents: j.AmountCents, AccountCreatedAt: accountCreated[j.Account.AccountID],
			Destination: map[string]any{"pix_key": j.PixKey, "key_type": "evp", "ispb": d.ispb,
				"holder_type": d.holderType, "key_created_at": d.keyCreated.UTC(), "flagged": d.flagged},
			Device:      map[string]any{"id": j.DeviceID},
			Geo:         map[string]any{"lat": j.Geo[0], "lon": j.Geo[1]},
			RequestedAt: j.SimulatedAt.UTC(), Label: label, ScenarioID: j.ScenarioID, InstanceID: j.InstanceID,
			StepUpResponse: j.StepUpResponse,
		}
		if sc := scenarios[j.ScenarioID]; sc != nil {
			row.Typology = sc.Typology
		}
		if err := enc.Encode(row); err != nil {
			return stats, err
		}
		stats.Rows++
		stats.ByScenario[j.ScenarioID]++
	}
	return stats, nil
}
