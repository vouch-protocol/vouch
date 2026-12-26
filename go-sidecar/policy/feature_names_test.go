package policy_test

import (
	"encoding/json"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// exported gives the exported names of one package folder: Name, and
// Type.Method for the methods of a type.
func exported(t *testing.T, folder string) map[string]bool {
	t.Helper()
	notTests := func(file fs.FileInfo) bool { return !strings.HasSuffix(file.Name(), "_test.go") }
	packages, err := parser.ParseDir(token.NewFileSet(), folder, notTests, parser.SkipObjectResolution)
	if err != nil {
		t.Fatalf("cannot read %s: %v", folder, err)
	}
	names := map[string]bool{}
	for _, pkg := range packages {
		for _, file := range pkg.Files {
			for _, declared := range file.Decls {
				switch d := declared.(type) {
				case *ast.FuncDecl:
					names[receiver(d)+d.Name.Name] = true
				case *ast.GenDecl:
					for _, spec := range d.Specs {
						switch s := spec.(type) {
						case *ast.TypeSpec:
							names[s.Name.Name] = true
						case *ast.ValueSpec:
							for _, name := range s.Names {
								names[name.Name] = true
							}
						}
					}
				}
			}
		}
	}
	for name := range names {
		for _, part := range strings.Split(name, ".") {
			if !ast.IsExported(part) {
				delete(names, name)
			}
		}
	}
	return names
}

// receiver is "Type." for a method, and empty for a function.
func receiver(d *ast.FuncDecl) string {
	if d.Recv == nil {
		return ""
	}
	of := d.Recv.List[0].Type
	if star, ok := of.(*ast.StarExpr); ok {
		of = star.X
	}
	if name, ok := of.(*ast.Ident); ok {
		return name.Name + "."
	}
	return "?."
}

// Every Go name in sdks/features.json is an exported name of its package.
func TestEveryNameInTheFeatureListExists(t *testing.T) {
	text, err := os.ReadFile(filepath.Join("..", "..", "sdks", "features.json"))
	if err != nil {
		t.Fatal(err)
	}
	var list struct {
		Features []struct {
			ID    string                     `json:"id"`
			Names map[string]json.RawMessage `json:"names"`
		} `json:"features"`
	}
	if err := json.Unmarshal(text, &list); err != nil {
		t.Fatal(err)
	}
	packages := map[string]map[string]bool{}
	checked := 0
	for _, feature := range list.Features {
		var name string
		if json.Unmarshal(feature.Names["go"], &name) != nil {
			var cell struct {
				Today string `json:"today"`
			}
			if err := json.Unmarshal(feature.Names["go"], &cell); err != nil {
				t.Fatalf("%s: %v", feature.ID, err)
			}
			name = cell.Today
		}
		if name == "" {
			continue
		}
		folder, own, _ := strings.Cut(name, ".")
		if packages[folder] == nil {
			packages[folder] = exported(t, filepath.Join("..", folder))
		}
		if !packages[folder][own] {
			t.Errorf("%s: %s is not an exported Go name", feature.ID, name)
		}
		checked++
	}
	if checked == 0 {
		t.Error("the list has no Go names")
	}
	if packages["signer"]["Guard.GuardTwice"] {
		t.Error("found a name that is not there")
	}
}
