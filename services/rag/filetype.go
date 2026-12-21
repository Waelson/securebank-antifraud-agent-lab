package main

import (
	"archive/zip"
	"bytes"
	"fmt"
	"path/filepath"
	"regexp"
	"strings"
	"unicode/utf8"
)

// MaxFileBytes é o tamanho máximo de um upload.
const MaxFileBytes = 5 << 20

// FileCheck é o resultado da validação do tipo real do arquivo.
type FileCheck struct {
	Type   string // pdf, docx, txt, md
	Reject string // motivo da rejeição automática (vazio = aceito)
	Rule   string // regra que rejeitou
}

// eicar é a assinatura de teste de antivírus (EICAR). No laboratório ela faz o papel do
// antivírus: um arquivo que a contém é rejeitado como malicioso.
var eicar = []byte(`X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!`)

// Marcadores de conteúdo ativo em PDF: JavaScript, ações de abrir/lançar e anexos.
var pdfActive = regexp.MustCompile(`/(JavaScript|JS|Launch|EmbeddedFile|RichMedia|XFA|SubmitForm|ImportData)\b`)

// checkFile descobre o tipo pelos bytes (não pela extensão nem pelo Content-Type), confere
// se bate com a extensão e recusa macros, scripts, anexos e a assinatura de teste do AV.
func checkFile(name string, data []byte) FileCheck {
	ext := strings.ToLower(strings.TrimPrefix(filepath.Ext(name), "."))
	if len(data) == 0 {
		return FileCheck{Reject: "arquivo vazio", Rule: "empty"}
	}
	if len(data) > MaxFileBytes {
		return FileCheck{Reject: fmt.Sprintf("arquivo maior que %d MB", MaxFileBytes>>20), Rule: "size"}
	}
	if bytes.Contains(data, eicar) {
		return FileCheck{Reject: "antivírus: assinatura maliciosa encontrada (EICAR)", Rule: "antivirus"}
	}
	real := sniff(data)
	switch real {
	case "":
		return FileCheck{Reject: "tipo de arquivo não suportado (aceitos: PDF, DOCX, TXT, MD)", Rule: "type_unknown"}
	case "binary":
		return FileCheck{Reject: "arquivo binário não suportado (aceitos: PDF, DOCX, TXT, MD)", Rule: "type_unknown"}
	case "zip":
		return checkDocx(ext, data)
	case "pdf":
		if ext != "pdf" {
			return FileCheck{Reject: fmt.Sprintf("tipo real é PDF, mas a extensão é .%s", ext), Rule: "type_mismatch"}
		}
		if m := pdfActive.Find(data); m != nil {
			return FileCheck{Reject: fmt.Sprintf("PDF com conteúdo ativo (%s): scripts, ações e anexos não são aceitos", m), Rule: "active_content"}
		}
		return FileCheck{Type: "pdf"}
	case "text":
		switch ext {
		case "txt", "md":
			return FileCheck{Type: ext}
		case "markdown":
			return FileCheck{Type: "md"}
		}
		return FileCheck{Reject: fmt.Sprintf("texto puro com extensão .%s (use .txt ou .md)", ext), Rule: "type_mismatch"}
	}
	return FileCheck{Reject: "tipo de arquivo não suportado", Rule: "type_unknown"}
}

func sniff(data []byte) string {
	switch {
	case bytes.HasPrefix(data, []byte("%PDF-")):
		return "pdf"
	case bytes.HasPrefix(data, []byte("PK\x03\x04")):
		return "zip"
	}
	head := data
	if len(head) > 8192 {
		head = head[:8192]
	}
	if bytes.IndexByte(head, 0) >= 0 {
		return "binary"
	}
	// Corta um rune incompleto no fim do pedaço antes de validar.
	for i := 0; i < 3 && len(head) > 0 && !utf8.Valid(head); i++ {
		head = head[:len(head)-1]
	}
	if !utf8.Valid(head) || !utf8.Valid(data) {
		return "binary"
	}
	return "text"
}

// checkDocx aceita só .docx sem macros: o pacote precisa ter word/document.xml e não pode
// ter vbaProject.bin nem o content type de documento com macro (.docm), nem objetos OLE.
func checkDocx(ext string, data []byte) FileCheck {
	zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		return FileCheck{Reject: "ZIP corrompido", Rule: "type_unknown"}
	}
	var hasDoc, hasTypes bool
	var total uint64
	for _, f := range zr.File {
		total += f.UncompressedSize64
		n := strings.ToLower(f.Name)
		switch {
		case n == "word/document.xml":
			hasDoc = true
		case n == "[content_types].xml":
			hasTypes = true
			rc, err := f.Open()
			if err == nil {
				buf := new(bytes.Buffer)
				_, _ = buf.ReadFrom(ioLimit(rc, 1<<20))
				rc.Close()
				if strings.Contains(strings.ToLower(buf.String()), "macroenabled") {
					return FileCheck{Reject: "documento com macros (.docm) não é aceito", Rule: "macro"}
				}
			}
		case strings.HasSuffix(n, "vbaproject.bin"):
			return FileCheck{Reject: "documento com macros (vbaProject.bin) não é aceito", Rule: "macro"}
		case strings.Contains(n, "/embeddings/") || strings.HasSuffix(n, ".bin"):
			return FileCheck{Reject: "documento com objetos embutidos (OLE) não é aceito", Rule: "active_content"}
		}
	}
	if total > 50<<20 {
		return FileCheck{Reject: "conteúdo descompactado grande demais (possível zip bomb)", Rule: "size"}
	}
	if !hasDoc || !hasTypes {
		return FileCheck{Reject: "ZIP que não é um documento Word (.docx)", Rule: "type_unknown"}
	}
	if ext != "docx" {
		return FileCheck{Reject: fmt.Sprintf("tipo real é DOCX, mas a extensão é .%s", ext), Rule: "type_mismatch"}
	}
	return FileCheck{Type: "docx"}
}
