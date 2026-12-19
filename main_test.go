package main

import (
	"bytes"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"html/template"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/dustin/go-humanize"
)

func TestRoleJSON(t *testing.T) {
	for _, tc := range []struct {
		name     string
		data     string
		wantErr  bool
		wantName string
	}{
		{"valid", `{"name":"roles/test","included_permissions":["test.read"]}`, false, "roles/test"},
		{"duplicate names", `{"name":"roles/a","name":"roles/b"}`, true, ""},
		{"invalid UTF-8", "{\"name\":\"\xff\"}", true, ""},
		{"case sensitive", `{"Name":"roles/test"}`, false, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var role Role
			err := json.Unmarshal([]byte(tc.data), &role)
			if (err != nil) != tc.wantErr {
				t.Fatalf("Unmarshal error = %v, want error %v", err, tc.wantErr)
			}
			if !tc.wantErr && role.Name != tc.wantName {
				t.Fatalf("name = %q, want %q", role.Name, tc.wantName)
			}
		})
	}

	data, err := json.Marshal(Role{Name: "roles/test"}, jsontext.WithIndent("  "))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), "\n  \"included_permissions\": []") {
		t.Fatalf("unexpected role JSON: %s", data)
	}
}

func TestGenerateHTMLJSON(t *testing.T) {
	root, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	for _, name := range []string{"assets", "templates"} {
		if err := os.Symlink(filepath.Join(root, name), filepath.Join(dir, name)); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Mkdir(filepath.Join(dir, "iam"), 0755); err != nil {
		t.Fatal(err)
	}
	files := map[string]string{
		"timestamp.json": `{"last_crawled":"2026-01-01T00:00:00Z"}`,
		"role.json":      `{"name":"roles/test","title":"Test","included_permissions":["test.read"]}`,
		"invalid.json":   `{"name":"roles/bad","name":"roles/duplicate"}`,
	}
	for name, data := range files {
		if err := os.WriteFile(filepath.Join(dir, "iam", name), []byte(data), 0644); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Chdir(dir); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := os.Chdir(root); err != nil {
			t.Error(err)
		}
	})
	t.Setenv("WEBSITE", "https://example.com")
	if err := generateHTML(); err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]string{
		"roles-list.json":       `["roles/test"]`,
		"permissions-list.json": `["test.read"]`,
		"roles-metadata.json":   `{"roles/test":{"deprecated":false,"title":"Test","type":"Predefined"}}`,
	} {
		got, err := os.ReadFile(filepath.Join("html", name))
		if err != nil {
			t.Fatal(err)
		}
		if string(got) != want {
			t.Errorf("%s = %s, want %s", name, got, want)
		}
	}
}

func TestClassifyRoleType(t *testing.T) {
	cases := []struct {
		role string
		want string
	}{
		{"roles/owner", "Basic"},
		{"roles/editor", "Basic"},
		{"roles/viewer", "Basic"},
		{"roles/browser", "Basic"},
		{"roles/aiplatform.serviceAgent", "Service Agent"},
		{"roles/storage.objectAdmin", "Predefined"},
	}

	for _, tc := range cases {
		if got := classifyRoleType(tc.role); got != tc.want {
			t.Errorf("classifyRoleType(%q) = %q, want %q", tc.role, got, tc.want)
		}
	}
}

func TestIsDeprecatedRole(t *testing.T) {
	if !isDeprecatedRole(Role{Stage: "DEPRECATED"}) {
		t.Error("expected DEPRECATED stage role to be deprecated")
	}
	if !isDeprecatedRole(Role{Stage: "GA", Description: "This role is deprecated."}) {
		t.Error("expected role with deprecated description to be deprecated")
	}
	if isDeprecatedRole(Role{Stage: "GA", Description: "Active role"}) {
		t.Error("expected active GA role not to be deprecated")
	}
}

func TestTemplatesRenderWithDesignSystem(t *testing.T) {
	tmpl := template.New("base").Funcs(template.FuncMap{
		"contains": func(s string, substrs ...string) bool {
			sLower := strings.ToLower(s)
			for _, sub := range substrs {
				if strings.Contains(sLower, strings.ToLower(sub)) {
					return true
				}
			}
			return false
		},
		"formatNumber": func(n int) string {
			return humanize.Comma(int64(n))
		},
		"classifyRole": classifyRoleType,
		"displayRoleName": func(roleName string, deprecated bool) string {
			if deprecated {
				return roleName + " (Deprecated)"
			}
			return roleName
		},
	})

	tmpl, err := tmpl.ParseGlob("templates/*.html")
	if err != nil {
		t.Fatalf("failed to parse templates: %v", err)
	}

	pages := []struct {
		name string
		data any
	}{
		{
			name: "index.html",
			data: struct {
				RoleCount             int
				PermissionCount       int
				PredefinedRoleCount   int
				ServiceAgentRoleCount int
				BasicRoleCount        int
				LastCrawled           string
				LastCrawledISO        string
				PathPrefix            string
				ActiveNav             string
			}{
				RoleCount:             2437,
				PermissionCount:       14389,
				PredefinedRoleCount:   2145,
				ServiceAgentRoleCount: 288,
				BasicRoleCount:        4,
				LastCrawled:           "November 21, 2026 17:59 UTC",
				LastCrawledISO:        "2026-11-21T17:59:28Z",
				PathPrefix:            "",
				ActiveNav:             "home",
			},
		},
		{
			name: "roles.html",
			data: struct {
				Items          []Role
				LastCrawled    string
				LastCrawledISO string
				PathPrefix     string
				ActiveNav      string
			}{
				Items: []Role{
					{Name: "roles/storage.objectAdmin", Title: "Storage Object Admin", Stage: "GA"},
					{Name: "roles/servicebroker.admin", Title: "Service Broker Admin", Stage: "DEPRECATED", Deprecated: true},
				},
				LastCrawledISO: "2026-11-21T17:59:28Z",
				PathPrefix:     "",
				ActiveNav:      "roles",
			},
		},
		{
			name: "role.html",
			data: Role{
				Name:                "roles/storage.objectAdmin",
				Title:               "Storage Object Admin",
				Description:         "Grants full control over objects.",
				IncludedPermissions: []string{"storage.objects.get", "storage.objects.delete"},
				Stage:               "GA",
				PermissionCount:     2,
				LastCrawledISO:      "2026-11-21T17:59:28Z",
				PathPrefix:          "../",
				ActiveNav:           "roles",
			},
		},
		{
			name: "permissions.html",
			data: struct {
				Items []struct {
					Permission string
				}
				LastCrawled    string
				LastCrawledISO string
				PathPrefix     string
				ActiveNav      string
			}{
				Items: []struct {
					Permission string
				}{
					{Permission: "storage.objects.get"},
				},
				LastCrawledISO: "2026-11-21T17:59:28Z",
				PathPrefix:     "",
				ActiveNav:      "permissions",
			},
		},
		{
			name: "permission.html",
			data: struct {
				RoleCount  int
				Permission string
				Roles      []struct {
					Name       string
					Title      string
					Deprecated bool
				}
				LastCrawled    string
				LastCrawledISO string
				PathPrefix     string
				ActiveNav      string
			}{
				RoleCount:  1,
				Permission: "iam.googleapis.com/roles.get",
				Roles: []struct {
					Name       string
					Title      string
					Deprecated bool
				}{
					{Name: "roles/iam.roleViewer", Title: "Role Viewer"},
				},
				LastCrawledISO: "2026-11-21T17:59:28Z",
				PathPrefix:     "../../",
				ActiveNav:      "permissions",
			},
		},
		{
			name: "search.html",
			data: struct {
				LastCrawled    string
				LastCrawledISO string
				PathPrefix     string
				ActiveNav      string
			}{
				LastCrawledISO: "2026-11-21T17:59:28Z",
				PathPrefix:     "",
				ActiveNav:      "search",
			},
		},
	}

	for _, page := range pages {
		var buf bytes.Buffer
		if err := tmpl.ExecuteTemplate(&buf, page.name, page.data); err != nil {
			t.Fatalf("ExecuteTemplate(%q) failed: %v", page.name, err)
		}
		html := buf.String()
		for _, mustHave := range []string{
			"uvy.css",
			"uvy.js",
			"uvy-standalone-mark-light.svg",
			"uvy-standalone-mark-dark.svg",
			`class="site-header"`,
			`class="uvy-mark"`,
			`id="theme"`,
			`class="site-footer"`,
			"UnitVectorY-Labs",
			"MIT License",
			"<strong>gcp-iam-catalog</strong>",
			`datetime="2026-11-21T17:59:28Z"`,
			"#tabler-shield-check",
			"#tabler-key",
			"#tabler-search",
			"<span>Role finder</span>",
		} {
			if !strings.Contains(html, mustHave) {
				t.Errorf("%s output missing %q", page.name, mustHave)
			}
		}
	}
}
