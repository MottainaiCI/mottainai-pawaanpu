/*
Copyright © 2026 Mottainai
See AUTHORS and LICENSE for the license details and contributors.
*/

package gateway

import (
	"regexp"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// Every route is documented, with its permission, and every reference exists.
func TestOpenAPI(t *testing.T) {
	var doc struct {
		Paths      map[string]map[string]interface{}
		Components struct{ Schemas, Responses map[string]interface{} }
	}
	if err := yaml.Unmarshal(openAPI, &doc); err != nil {
		t.Fatal(err)
	}
	documented, ids := map[string]string{}, map[string]bool{}
	for p, ops := range doc.Paths {
		for m, o := range ops {
			if m == "parameters" {
				continue
			}
			op := o.(map[string]interface{})
			documented[strings.ToUpper(m)+" "+prefix+p] = op["description"].(string)
			id := op["operationId"].(string)
			if ids[id] {
				t.Errorf("operationId %s duplicated", id)
			}
			ids[id] = true
		}
	}
	for _, r := range routes {
		d, ok := documented[r.pattern]
		if !ok {
			t.Errorf("%s not documented", r.pattern)
		} else if r.permission != "" && d != "Permission: "+string(r.permission) {
			t.Errorf("%s: documented with %q, but it uses %s", r.pattern, d, r.permission)
		}
		delete(documented, r.pattern)
	}
	for p := range documented {
		t.Errorf("%s documented but not available", p)
	}
	for _, m := range regexp.MustCompile(`#/components/(\w+)/(\w+)`).FindAllStringSubmatch(string(openAPI), -1) {
		if (m[1] == "schemas" && doc.Components.Schemas[m[2]] == nil) || (m[1] == "responses" && doc.Components.Responses[m[2]] == nil) {
			t.Errorf("reference %s not found", m[0])
		}
	}
}
