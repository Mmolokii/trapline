package config

import (
	"os"
	"reflect"
	"regexp"
	"strings"
	"testing"
)

const docPath = "../../docs/configuration.md"

// yamlKeys returns every key of t's YAML form, dotted for nested structs.
func yamlKeys(t reflect.Type, prefix string) []string {
	var keys []string
	for f := range t.Fields() {
		name, _, _ := strings.Cut(f.Tag.Get("yaml"), ",")
		if name == "" || name == "-" {
			continue
		}
		keys = append(keys, prefix+name)
		if f.Type.Kind() == reflect.Struct {
			keys = append(keys, yamlKeys(f.Type, prefix+name+".")...)
		}
	}
	return keys
}

// TestEveryKeyIsDocumented keeps docs/configuration.md in step with Config:
// each key has a row in the Keys table.
func TestEveryKeyIsDocumented(t *testing.T) {
	doc, err := os.ReadFile(docPath)
	if err != nil {
		t.Fatal(err)
	}
	keys := yamlKeys(reflect.TypeFor[Config](), "")
	if len(keys) < 6 {
		t.Fatalf("found only %v; did the struct tags change?", keys)
	}
	for _, k := range keys {
		if !strings.Contains(string(doc), "\n| `"+k+"` |") {
			t.Errorf("docs/configuration.md has no row for key %q", k)
		}
	}
	for _, c := range Categories() {
		if !strings.Contains(string(doc), "\n| `"+string(c)+"` |") {
			t.Errorf("docs/configuration.md has no row for category %q", c)
		}
	}
}

// TestDocumentedExampleIsTheDefaults checks the example parses and shows the
// real defaults.
func TestDocumentedExampleIsTheDefaults(t *testing.T) {
	doc, err := os.ReadFile(docPath)
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile("(?s)```yaml\n(.*?)```").FindSubmatch(doc)
	if m == nil {
		t.Fatal("no ```yaml example in docs/configuration.md")
	}
	c, err := Parse(m[1])
	if err != nil {
		t.Fatalf("documented example doesn't parse: %v", err)
	}
	if !reflect.DeepEqual(c, Default()) {
		t.Errorf("documented example = %+v, but the defaults are %+v", c, Default())
	}
	if len(yamlKeys(reflect.TypeFor[Config](), "")) != strings.Count(string(m[1]), ":") {
		t.Error("the example should set every key exactly once")
	}
}
