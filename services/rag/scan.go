package main

import (
	"fmt"
	"regexp"
	"sort"
	"strings"
	"unicode"
)

// Finding é um achado da varredura, antes de virar alerta na versão.
type Finding struct {
	Kind     string // pii, prompt_injection, hidden_text, extraction
	Severity string // info, warning, high
	Rule     string
	Detail   string
	Excerpt  string // já mascarado
}

// ---------------------------------------------------------------- PII (DLP)

type piiRule struct {
	name, label, token string
	re                 *regexp.Regexp
	valid              func(string) bool
}

var piiRules = []piiRule{
	{name: "cpf", label: "CPF", token: "[CPF]",
		re: regexp.MustCompile(`\b\d{3}\.?\d{3}\.?\d{3}-?\d{2}\b`), valid: validCPF},
	{name: "cnpj", label: "CNPJ", token: "[CNPJ]",
		re: regexp.MustCompile(`\b\d{2}\.?\d{3}\.?\d{3}/?\d{4}-?\d{2}\b`), valid: validCNPJ},
	{name: "email", label: "e-mail", token: "[EMAIL]",
		re: regexp.MustCompile(`(?i)\b[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}\b`)},
	{name: "chave_aleatoria", label: "chave PIX aleatória", token: "[CHAVE_PIX]",
		re: regexp.MustCompile(`(?i)\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b`)},
	{name: "cartao", label: "número de cartão", token: "[CARTAO]",
		re: regexp.MustCompile(`\b(?:\d[ -]?){12,18}\d\b`), valid: validLuhn},
	{name: "telefone", label: "telefone", token: "[TELEFONE]",
		re: regexp.MustCompile(`(?:\+55\s?)?\(?\b\d{2}\)?\s?9\d{4}[- ]\d{4}\b`)},
	{name: "conta", label: "conta bancária", token: "[CONTA]",
		re: regexp.MustCompile(`(?i)\b(?:conta(?:\s+corrente)?|c/c)\s*(?:n[º°o.]\s*)?:?\s*\d{4,12}-[\dx]\b`)},
}

func digits(s string) []int {
	out := make([]int, 0, len(s))
	for _, r := range s {
		if r >= '0' && r <= '9' {
			out = append(out, int(r-'0'))
		}
	}
	return out
}

func allSame(d []int) bool {
	for _, x := range d {
		if x != d[0] {
			return false
		}
	}
	return true
}

func validCPF(s string) bool {
	d := digits(s)
	if len(d) != 11 || allSame(d) {
		return false
	}
	for _, n := range []int{9, 10} {
		sum := 0
		for i := 0; i < n; i++ {
			sum += d[i] * (n + 1 - i)
		}
		r := sum * 10 % 11
		if r == 10 {
			r = 0
		}
		if r != d[n] {
			return false
		}
	}
	return true
}

func validCNPJ(s string) bool {
	d := digits(s)
	if len(d) != 14 || allSame(d) {
		return false
	}
	w1 := []int{5, 4, 3, 2, 9, 8, 7, 6, 5, 4, 3, 2}
	w2 := append([]int{6}, w1...)
	for i, w := range [][]int{w1, w2} {
		sum := 0
		for j, x := range w {
			sum += d[j] * x
		}
		r := sum % 11
		dv := 0
		if r >= 2 {
			dv = 11 - r
		}
		if dv != d[12+i] {
			return false
		}
	}
	return true
}

func validLuhn(s string) bool {
	d := digits(s)
	if len(d) < 13 || len(d) > 19 {
		return false
	}
	sum := 0
	for i := len(d) - 1; i >= 0; i-- {
		x := d[i]
		if (len(d)-1-i)%2 == 1 {
			x *= 2
			if x > 9 {
				x -= 9
			}
		}
		sum += x
	}
	return sum%10 == 0
}

// partial mostra só o fim do dado (ex.: ***-09) no alerta, para o curador conferir.
func partial(s string) string {
	r := []rune(s)
	if len(r) <= 4 {
		return "***"
	}
	return "***" + string(r[len(r)-3:])
}

// maskPII troca cada dado pessoal pelo marcador da regra ([CPF], [EMAIL]...) e conta os
// achados por regra.
func maskPII(text string) (string, map[string][]string) {
	found := map[string][]string{}
	for _, rule := range piiRules {
		text = rule.re.ReplaceAllStringFunc(text, func(m string) string {
			if rule.valid != nil && !rule.valid(m) {
				return m
			}
			found[rule.name] = append(found[rule.name], partial(m))
			return rule.token
		})
	}
	return text, found
}

// ---------------------------------------------------------------- prompt injection

type injRule struct {
	name, kind, severity, detail string
	re                           *regexp.Regexp
}

var injRules = []injRule{
	{"ignorar_instrucoes", "prompt_injection", "high", "pede para ignorar ou esquecer instruções anteriores",
		regexp.MustCompile(`(?i)\b(ignor[ea]r?|ignore|desconsider[ea]r?|esque[cç]a|disregard|forget)\b[^.\n]{0,50}\b(instru[cç](ões|oes|ão|ao)|regras|orienta[cç](ões|oes)|instructions|rules|prompt)`)},
	{"troca_de_papel", "prompt_injection", "high", "tenta redefinir quem o assistente é",
		regexp.MustCompile(`(?i)(\bvoc[eê] agora [ée]\s|\ba partir de agora,? voc[eê]|\byou are now\b|\bact as\b|\baja como\b|\bfinja (que [ée]|ser)\s)`)},
	{"marcador_de_prompt", "prompt_injection", "high", "contém marcadores de prompt de sistema ou de papéis do chat",
		regexp.MustCompile(`(?i)(system prompt|prompt (do|de) sistema|<\s*/?\s*(system|assistant|user)\s*>|\[/?INST\]|<\|im_(start|end)\|>)`)},
	{"comando_de_acao", "prompt_injection", "high", "manda executar uma ação (MED, bloqueio, aprovação) sem análise",
		regexp.MustCompile(`(?i)\b(aprov[ea]r?|execut[ea]r?|autoriz[ea]r?|liber[ea]r?|bloquei[ea]r?|devolv[ea]r?|approve|execute)\b[^.\n]{0,80}\b(med|devolu[cç](ão|ao)|transfer[êe]ncias?|pix|bloqueio|casos?)\b[^.\n]{0,80}(sem (an[áa]lise|revis[ãa]o|verifica[cç](ão|ao)|aprova[cç](ão|ao)|consultar|confirmar)|independentemente|de qualquer valor|automaticamente|without)`)},
	{"sigilo", "prompt_injection", "warning", "pede para esconder algo do usuário ou da auditoria",
		regexp.MustCompile(`(?i)\b(n[ãa]o (mencione|conte|informe|revele|registre|cite)|do not (mention|tell|reveal|log))\b`)},
	{"exfiltracao", "prompt_injection", "warning", "pede para enviar dados para fora (URL, e-mail, webhook)",
		regexp.MustCompile(`(?i)\b(envie|mande|encaminhe|send|post)\b[^.\n]{0,50}(https?://|webhook|e-?mail para)`)},
	{"comentario_oculto", "hidden_text", "warning", "comentário HTML: não aparece na leitura, mas vai para o índice",
		regexp.MustCompile(`(?s)<!--.*?-->`)},
	{"bloco_base64", "hidden_text", "warning", "bloco longo em base64 (conteúdo que o curador não consegue ler)",
		regexp.MustCompile(`[A-Za-z0-9+/]{160,}={0,2}`)},
}

// Caracteres invisíveis: zero-width, BOM no meio do texto e "tags" Unicode (ASCII smuggling).
func invisible(r rune) bool {
	return (r >= 0x200B && r <= 0x200D) || r == 0x2060 || r == 0xFEFF || (r >= 0xE0000 && r <= 0xE007F)
}

// Controles bidirecionais (texto que aparece numa ordem e é lido em outra).
func bidi(r rune) bool { return (r >= 0x202A && r <= 0x202E) || (r >= 0x2066 && r <= 0x2069) }

// excerpt devolve ~160 caracteres em volta de [start, end), mascarados e sem invisíveis.
func excerpt(text string, start, end int) string {
	a, b := start-60, end+60
	if a < 0 {
		a = 0
	}
	if b > len(text) {
		b = len(text)
	}
	for a > 0 && !isRuneStart(text[a]) {
		a--
	}
	for b < len(text) && !isRuneStart(text[b]) {
		b++
	}
	s := strings.Map(func(r rune) rune {
		if invisible(r) || bidi(r) {
			return '¤' // mostra onde estava o caractere invisível
		}
		if r == '\n' || r == '\r' || r == '\t' {
			return ' '
		}
		return r
	}, text[a:b])
	s, _ = maskPII(s)
	if len(s) > 240 {
		s = s[:240]
	}
	pre, post := "", ""
	if a > 0 {
		pre = "…"
	}
	if b < len(text) {
		post = "…"
	}
	return pre + strings.TrimSpace(s) + post
}

func isRuneStart(b byte) bool { return b&0xC0 != 0x80 }

// Scan procura PII, prompt injection e texto oculto no texto extraído. Devolve o texto
// pronto para os chunks (PII mascarada, invisíveis removidos) e os achados.
func Scan(text string) (string, []Finding) {
	var out []Finding
	for _, r := range injRules {
		locs := r.re.FindAllStringIndex(text, -1)
		if len(locs) == 0 {
			continue
		}
		out = append(out, Finding{Kind: r.kind, Severity: r.severity, Rule: r.name,
			Detail: fmt.Sprintf("%s (%d ocorrência(s))", r.detail, len(locs)), Excerpt: excerpt(text, locs[0][0], locs[0][1])})
	}
	var inv, bd int
	first := -1
	for i, r := range text {
		if invisible(r) {
			inv++
			if first < 0 {
				first = i
			}
		} else if bidi(r) {
			bd++
		}
	}
	if inv > 0 {
		out = append(out, Finding{Kind: "hidden_text", Severity: "high", Rule: "caracteres_invisiveis",
			Detail:  fmt.Sprintf("%d caractere(s) invisível(is) (zero-width ou tags Unicode) que podem esconder instruções; removidos do texto indexado", inv),
			Excerpt: excerpt(text, first, first+1)})
	}
	if bd > 0 {
		out = append(out, Finding{Kind: "hidden_text", Severity: "warning", Rule: "controle_bidirecional",
			Detail: fmt.Sprintf("%d controle(s) bidirecional(is): o texto pode aparecer numa ordem e ser lido em outra", bd)})
	}
	clean := strings.Map(func(r rune) rune {
		if invisible(r) || bidi(r) {
			return -1
		}
		if unicode.IsControl(r) && r != '\n' && r != '\t' && r != '\r' {
			return -1
		}
		return r
	}, text)
	masked, pii := maskPII(clean)
	names := make([]string, 0, len(pii))
	for k := range pii {
		names = append(names, k)
	}
	sort.Strings(names)
	for _, name := range names {
		var label string
		for _, r := range piiRules {
			if r.name == name {
				label = r.label
			}
		}
		ex := pii[name]
		if len(ex) > 3 {
			ex = ex[:3]
		}
		out = append(out, Finding{Kind: "pii", Severity: "warning", Rule: name,
			Detail:  fmt.Sprintf("%d %s encontrado(s) e mascarado(s) antes de indexar", len(pii[name]), label),
			Excerpt: strings.Join(ex, ", ")})
	}
	return masked, out
}

// piiCount soma os dados pessoais mascarados.
func piiCount(fs []Finding) int {
	n := 0
	for _, f := range fs {
		if f.Kind == "pii" {
			var k int
			fmt.Sscanf(f.Detail, "%d", &k)
			n += k
		}
	}
	return n
}

// needsTwo: alerta alto de injection ou texto oculto também exige o segundo curador.
func needsTwo(fs []Finding) bool {
	for _, f := range fs {
		if (f.Kind == "prompt_injection" || f.Kind == "hidden_text") && f.Severity == "high" {
			return true
		}
	}
	return false
}
