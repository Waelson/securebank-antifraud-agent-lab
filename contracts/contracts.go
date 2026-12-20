// Package contracts expõe os contratos de eventos (JSON Schema) e o catálogo de tópicos
// para os serviços Go. Os arquivos são embutidos no binário, então produtor e consumidor
// validam contra exatamente a mesma versão que foi registrada no Schema Registry.
package contracts

import (
	"embed"
	"fmt"
	"io/fs"

	"gopkg.in/yaml.v3"
)

//go:embed events/*.json events/topics.yaml openapi/*.yaml
var files embed.FS

// EventsFS devolve o diretório events/ com os schemas e o catálogo.
func EventsFS() fs.FS {
	sub, err := fs.Sub(files, "events")
	if err != nil {
		panic(err)
	}
	return sub
}

// OpenAPIFS devolve o diretório openapi/ com os contratos das APIs.
func OpenAPIFS() fs.FS {
	sub, err := fs.Sub(files, "openapi")
	if err != nil {
		panic(err)
	}
	return sub
}

// Topic descreve um tópico do catálogo.
type Topic struct {
	Name       string  `yaml:"name"`
	Partitions int32   `yaml:"partitions"`
	Schema     *string `yaml:"schema"`
	Note       string  `yaml:"note"`
}

// Catalog é o conteúdo de events/topics.yaml.
type Catalog struct {
	Envelope string  `yaml:"envelope"`
	Topics   []Topic `yaml:"topics"`
}

// LoadCatalog lê o catálogo embutido.
func LoadCatalog() (*Catalog, error) {
	raw, err := fs.ReadFile(EventsFS(), "topics.yaml")
	if err != nil {
		return nil, err
	}
	var c Catalog
	if err := yaml.Unmarshal(raw, &c); err != nil {
		return nil, fmt.Errorf("topics.yaml: %w", err)
	}
	return &c, nil
}

// Topic procura um tópico pelo nome.
func (c *Catalog) Topic(name string) (Topic, bool) {
	for _, t := range c.Topics {
		if t.Name == name {
			return t, true
		}
	}
	return Topic{}, false
}
