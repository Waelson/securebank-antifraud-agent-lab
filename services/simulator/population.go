package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"math/rand/v2"
	"net/http"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// Gerador de contas sintéticas: clientes por segmento, vítimas (clientes mais expostos a
// golpe), recebedores habituais e laranjas. Tudo determinístico pela seed. Nenhum dado
// real: nomes de listas fixas, chaves aleatórias (EVP) e telefones fora do plano real.

var (
	firstNames = []string{"Ana", "Bruno", "Carla", "Diego", "Elisa", "Fabio", "Gabi", "Hugo", "Iris", "Joao", "Karina",
		"Lucas", "Marina", "Nuno", "Olivia", "Paulo", "Quezia", "Rafael", "Sofia", "Tiago", "Ursula", "Vitor", "Wanda", "Yara"}
	lastNames = []string{"Almeida", "Barros", "Cardoso", "Duarte", "Esteves", "Freitas", "Gomes", "Holanda", "Igarashi",
		"Jardim", "Klein", "Lacerda", "Macedo", "Nogueira", "Oliveira", "Prado", "Queiroz", "Ramos", "Siqueira", "Teles"}
	shopNames = []string{"Padaria", "Mercado", "Farmacia", "Academia", "Pet Shop", "Livraria", "Oficina", "Restaurante",
		"Escola", "Condominio", "Clinica", "Papelaria"}
	cities = [][2]float64{{-23.55, -46.63}, {-22.91, -43.17}, {-19.92, -43.94}, {-30.03, -51.23}, {-8.05, -34.88},
		{-25.43, -49.27}, {-12.97, -38.50}, {-3.73, -38.52}, {-15.79, -47.88}, {-3.10, -60.02}}
	// ISPBs simulados de outras instituições (não são os reais).
	otherISPBs = []string{"10000001", "10000002", "10000003", "10000004", "10000005"}
)

// segmentProfile define valores típicos por segmento (centavos).
var segmentProfile = map[string]struct {
	avgMedian, dailyLimit int64
}{
	"varejo":     {15_000, 1_000_000},
	"alta_renda": {150_000, 5_000_000},
	"pj":         {400_000, 20_000_000},
}

// GenerateRequest é o corpo do POST /accounts/generate.
type GenerateRequest struct {
	Customers   int                `json:"customers"`
	Mules       int                `json:"mules"`
	VictimRatio float64            `json:"victim_ratio"`
	Mix         map[string]float64 `json:"mix"`
	Seed        int64              `json:"seed"`
}

func (g *GenerateRequest) defaults() {
	if g.Customers <= 0 {
		g.Customers = 300
	}
	if g.Mules <= 0 {
		g.Mules = max(10, g.Customers/10)
	}
	if g.VictimRatio <= 0 {
		g.VictimRatio = 0.2
	}
	if len(g.Mix) == 0 {
		g.Mix = map[string]float64{"varejo": 0.75, "alta_renda": 0.15, "pj": 0.10}
	}
	if g.Seed == 0 {
		g.Seed = time.Now().UnixNano()
	}
}

// SimAccount é o perfil de uma conta sintética guardado no simulador.
type SimAccount struct {
	AccountID      string   `json:"account_id"`
	CustomerID     string   `json:"customer_id"`
	DisplayName    string   `json:"display_name"`
	Segment        string   `json:"segment"`
	Role           string   `json:"role"`
	AvgAmountCents int64    `json:"avg_amount_cents"`
	DeviceID       string   `json:"-"`
	HomeLat        float64  `json:"-"`
	HomeLon        float64  `json:"-"`
	UsualPayees    []string `json:"-"`
}

// SimPayee é um recebedor (outra instituição, no DICT simulado).
type SimPayee struct {
	PixKey       string    `json:"pix_key"`
	Kind         string    `json:"kind"`
	HolderName   string    `json:"holder_name"`
	KeyCreatedAt time.Time `json:"key_created_at"`
	Flagged      bool      `json:"flagged"`
}

func uuidFrom(r *rand.Rand) string {
	var b [16]byte
	for i := range b {
		b[i] = byte(r.UintN(256))
	}
	u, _ := uuid.FromBytes(b[:])
	u[6] = (u[6] & 0x0f) | 0x40
	u[8] = (u[8] & 0x3f) | 0x80
	return u.String()
}

func pick[T any](r *rand.Rand, s []T) T { return s[r.IntN(len(s))] }

// Generate monta a população de forma determinística.
func Generate(g GenerateRequest, now time.Time) ([]SimAccount, []SimPayee) {
	g.defaults()
	r := rand.New(rand.NewPCG(uint64(g.Seed), uint64(g.Seed)^0x9e3779b97f4a7c15))
	segments := []string{"varejo", "alta_renda", "pj"}
	var total float64
	for _, s := range segments {
		total += g.Mix[s]
	}

	var payees []SimPayee
	legitPool := g.Customers * 3
	for i := 0; i < legitPool; i++ {
		name := pick(r, shopNames) + " " + pick(r, lastNames)
		if r.Float64() < 0.5 {
			name = pick(r, firstNames) + " " + pick(r, lastNames)
		}
		// Ruído (fase 2): 10% dos recebedores legítimos criaram a chave há pouco (até 60
		// dias), senão a idade da chave sozinha separaria fraude de legítimo.
		age := time.Duration(365+r.IntN(4*365)) * 24 * time.Hour
		if r.Float64() < 0.10 {
			age = time.Duration(r.IntN(60*24)) * time.Hour
		}
		payees = append(payees, SimPayee{PixKey: uuidFrom(r), Kind: "legit", HolderName: name, KeyCreatedAt: now.Add(-age)})
	}
	// Cauda longa (fase 2): recebedores legítimos que quase ninguém da base paga (o
	// eletricista, a loja de um site). Sem ela, todo recebedor legítimo "novo" já teria
	// sido visto por outro cliente e só as laranjas pareceriam desconhecidas.
	for i := 0; i < g.Customers*12; i++ {
		age := time.Duration(30+r.IntN(5*365)) * 24 * time.Hour
		if r.Float64() < 0.15 {
			age = time.Duration(r.IntN(30*24)) * time.Hour
		}
		payees = append(payees, SimPayee{PixKey: uuidFrom(r), Kind: "legit",
			HolderName: pick(r, shopNames) + " " + pick(r, lastNames), KeyCreatedAt: now.Add(-age)})
	}
	for i := 0; i < g.Mules; i++ {
		// Laranja nova: chave criada há 1 h a 10 dias. Ruído (fase 2): 35% são contas
		// antigas (alugadas ou compradas), com a chave criada há 2 meses a 4 anos.
		age := time.Duration(1+r.IntN(10*24)) * time.Hour
		if r.Float64() < 0.35 {
			age = time.Duration(60+r.IntN(4*365)) * 24 * time.Hour
		}
		payees = append(payees, SimPayee{PixKey: uuidFrom(r), Kind: "mule",
			HolderName:   pick(r, firstNames) + " " + pick(r, lastNames),
			KeyCreatedAt: now.Add(-age),
			Flagged:      r.Float64() < 0.05})
	}

	accounts := make([]SimAccount, 0, g.Customers)
	for i := 0; i < g.Customers; i++ {
		x, seg := r.Float64()*total, "varejo"
		for _, s := range segments {
			if x < g.Mix[s] {
				seg = s
				break
			}
			x -= g.Mix[s]
		}
		p := segmentProfile[seg]
		avg := int64(float64(p.avgMedian) * math.Exp(r.NormFloat64()*0.5))
		role := "cliente"
		if r.Float64() < g.VictimRatio {
			role = "vitima"
		}
		name := pick(r, firstNames) + " " + pick(r, lastNames)
		if seg == "pj" {
			name = pick(r, shopNames) + " " + pick(r, lastNames) + " Ltda"
		}
		city := pick(r, cities)
		usual := make([]string, 0, 8)
		for range 4 + r.IntN(5) {
			usual = append(usual, payees[r.IntN(legitPool)].PixKey)
		}
		accounts = append(accounts, SimAccount{AccountID: uuidFrom(r), CustomerID: uuidFrom(r), DisplayName: name,
			Segment: seg, Role: role, AvgAmountCents: max(avg, 500), DeviceID: fmt.Sprintf("dev-%08x", r.Uint32()),
			HomeLat: city[0] + r.NormFloat64()*0.05, HomeLon: city[1] + r.NormFloat64()*0.05, UsualPayees: usual})
	}
	return accounts, payees
}

// CoreLab chama as rotas de laboratório do core.
type CoreLab struct {
	URL  string
	HTTP *http.Client
}

func (c *CoreLab) post(ctx context.Context, path string, body any, out any) error {
	raw, _ := json.Marshal(body)
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, c.URL+path, bytes.NewReader(raw))
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	if resp.StatusCode >= 300 {
		return fmt.Errorf("core %s: %d %s", path, resp.StatusCode, b)
	}
	if out != nil {
		return json.Unmarshal(b, out)
	}
	return nil
}

func (c *CoreLab) get(ctx context.Context, path string, out any) error {
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, c.URL+path, nil)
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	if resp.StatusCode >= 300 {
		return fmt.Errorf("core %s: %d %s", path, resp.StatusCode, b)
	}
	return json.Unmarshal(b, out)
}

// CreatePopulation grava a população no core (pela API de laboratório) e os perfis aqui.
func CreatePopulation(ctx context.Context, db *pgxpool.Pool, core *CoreLab, accounts []SimAccount, payees []SimPayee) error {
	type cust struct {
		CustomerID         string    `json:"customer_id"`
		AccountID          string    `json:"account_id"`
		Segment            string    `json:"segment"`
		DisplayName        string    `json:"display_name"`
		BalanceCents       int64     `json:"balance_cents"`
		DailyPixLimitCents int64     `json:"daily_pix_limit_cents"`
		PixKey             string    `json:"pix_key"`
		CreatedAt          time.Time `json:"created_at"`
	}
	type dir struct {
		PixKey       string    `json:"pix_key"`
		KeyType      string    `json:"key_type"`
		HolderName   string    `json:"holder_name"`
		HolderType   string    `json:"holder_type"`
		ISPB         string    `json:"ispb"`
		KeyCreatedAt time.Time `json:"key_created_at"`
		Flagged      bool      `json:"flagged"`
	}
	r := rand.New(rand.NewPCG(uint64(len(accounts)), 7))
	now := time.Now().UTC()
	for start := 0; start < max(len(accounts), len(payees)); start += 2000 {
		var cs []cust
		for _, a := range accounts[min(start, len(accounts)):min(start+2000, len(accounts))] {
			p := segmentProfile[a.Segment]
			cs = append(cs, cust{CustomerID: a.CustomerID, AccountID: a.AccountID, Segment: a.Segment, DisplayName: a.DisplayName,
				// Saldo folgado: o laboratório quer ver o antifraude, não falta de saldo.
				BalanceCents: max(a.AvgAmountCents*2000, p.dailyLimit*10), DailyPixLimitCents: p.dailyLimit,
				PixKey: uuidFrom(r), CreatedAt: now.Add(-time.Duration(60+r.IntN(3000)) * 24 * time.Hour)})
		}
		var ds []dir
		for _, p := range payees[min(start, len(payees)):min(start+2000, len(payees))] {
			ht := "pf"
			if x := r.Float64(); (p.Kind == "legit" && x < 0.4) || (p.Kind == "mule" && x < 0.15) {
				ht = "pj" // laranjas também podem ser PJ (empresas de fachada)
			}
			ds = append(ds, dir{PixKey: p.PixKey, KeyType: "evp", HolderName: p.HolderName, HolderType: ht,
				ISPB: pick(r, otherISPBs), KeyCreatedAt: p.KeyCreatedAt, Flagged: p.Flagged})
		}
		if cs == nil {
			cs = []cust{}
		}
		if ds == nil {
			ds = []dir{}
		}
		if err := core.post(ctx, "/lab/population", map[string]any{"customers": cs, "directory": ds}, nil); err != nil {
			return err
		}
	}
	return pgx.BeginFunc(ctx, db, func(tx pgx.Tx) error {
		b := &pgx.Batch{}
		for _, a := range accounts {
			b.Queue(`INSERT INTO sim_accounts (account_id, customer_id, display_name, segment, role, avg_amount_cents,
				device_id, home_lat, home_lon, usual_payees) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10) ON CONFLICT DO NOTHING`,
				a.AccountID, a.CustomerID, a.DisplayName, a.Segment, a.Role, a.AvgAmountCents, a.DeviceID, a.HomeLat,
				a.HomeLon, a.UsualPayees)
		}
		for _, p := range payees {
			b.Queue(`INSERT INTO sim_payees (pix_key, kind, holder_name, key_created_at, flagged) VALUES ($1,$2,$3,$4,$5)
				ON CONFLICT DO NOTHING`, p.PixKey, p.Kind, p.HolderName, p.KeyCreatedAt, p.Flagged)
		}
		return tx.SendBatch(ctx, b).Close()
	})
}

// Population é a população carregada do banco do simulador.
type Population struct {
	Accounts []SimAccount
	Legit    []SimPayee
	Mules    []SimPayee
	Flagged  []SimPayee
}

func LoadPopulation(ctx context.Context, db *pgxpool.Pool) (*Population, error) {
	p := &Population{}
	rows, err := db.Query(ctx, `SELECT account_id::text, customer_id::text, display_name, segment, role, avg_amount_cents,
		device_id, home_lat, home_lon, usual_payees FROM sim_accounts ORDER BY created_at, account_id`)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var a SimAccount
		if err := rows.Scan(&a.AccountID, &a.CustomerID, &a.DisplayName, &a.Segment, &a.Role, &a.AvgAmountCents,
			&a.DeviceID, &a.HomeLat, &a.HomeLon, &a.UsualPayees); err != nil {
			rows.Close()
			return nil, err
		}
		p.Accounts = append(p.Accounts, a)
	}
	rows.Close()
	rows, err = db.Query(ctx, `SELECT pix_key, kind, holder_name, key_created_at, flagged FROM sim_payees ORDER BY pix_key`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var s SimPayee
		if err := rows.Scan(&s.PixKey, &s.Kind, &s.HolderName, &s.KeyCreatedAt, &s.Flagged); err != nil {
			return nil, err
		}
		switch {
		case s.Kind == "legit":
			p.Legit = append(p.Legit, s)
		case s.Flagged:
			p.Flagged = append(p.Flagged, s)
		default:
			p.Mules = append(p.Mules, s)
		}
	}
	return p, rows.Err()
}
