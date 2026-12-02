package catalog

import (
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/J466Y/WhiteTower/internal/tooling"
)

func TestTheRedactionRulesFollowTheirRules(t *testing.T) {
	many := func(format string, n int) string {
		items := make([]string, n)
		for i := range items {
			items[i] = fmt.Sprintf(format, i)
		}
		return strings.Join(items, ",")
	}
	for _, tt := range []struct {
		name, value string
		ok          bool
	}{
		{"no rules", `{"url_prefixes": [], "flags": []}`, true},
		{"a prefix and a flag", `{"url_prefixes": ["https://mcp.example.net/s/"], "flags": ["pat", "API_key-2"]}`, true},
		{"a hundred prefixes", `{"url_prefixes": [` + many(`"https://h%d.example/s/"`, 100) + `], "flags": []}`, true},
		{"a hundred and one prefixes", `{"url_prefixes": [` + many(`"https://h%d.example/s/"`, 101) + `], "flags": []}`, false},
		{"a hundred and one flags", `{"url_prefixes": [], "flags": [` + many(`"f%d"`, 101) + `]}`, false},
		{"a member missing", `{"url_prefixes": []}`, false},
		{"another member", `{"url_prefixes": [], "flags": [], "paths": []}`, false},
		{"a member in another case", `{"URL_prefixes": [], "flags": []}`, false},
		{"a list that is null", `{"url_prefixes": null, "flags": []}`, false},
		{"a list that is a string", `{"url_prefixes": [], "flags": "pat"}`, false},
		{"a prefix that is not a string", `{"url_prefixes": [1], "flags": []}`, false},
		{"a prefix not normalized", `{"url_prefixes": ["https://MCP.example.net/s/"], "flags": []}`, false},
		{"a prefix with the default port", `{"url_prefixes": ["https://mcp.example.net:443/s/"], "flags": []}`, false},
		{"a prefix with a query", `{"url_prefixes": ["https://mcp.example.net/s/?a=1/"], "flags": []}`, false},
		{"a prefix without its final slash", `{"url_prefixes": ["https://mcp.example.net/s"], "flags": []}`, false},
		{"a prefix of another scheme", `{"url_prefixes": ["ftp://mcp.example.net/s/"], "flags": []}`, false},
		{"a prefix that is no URL", `{"url_prefixes": ["/s/"], "flags": []}`, false},
		{"a prefix twice", `{"url_prefixes": ["https://a.example/s/", "https://a.example/s/"], "flags": []}`, false},
		{"a flag with its dashes", `{"url_prefixes": [], "flags": ["--pat"]}`, false},
		{"a flag with a space", `{"url_prefixes": [], "flags": ["my pat"]}`, false},
		{"a flag with an equals sign", `{"url_prefixes": [], "flags": ["pat="]}`, false},
		{"an empty flag", `{"url_prefixes": [], "flags": [""]}`, false},
		{"a flag of 129 characters", `{"url_prefixes": [], "flags": ["` + strings.Repeat("a", 129) + `"]}`, false},
		{"a flag twice", `{"url_prefixes": [], "flags": ["pat", "pat"]}`, false},
		{"not an object", `[]`, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			_, err := parseRedactionRules([]byte(tt.value))
			if tt.ok != (err == nil) || err != nil && !errors.Is(err, errRedactionSetting) {
				t.Fatalf("got %v, want accepted %v", err, tt.ok)
			}
		})
	}
}

// The setting is read at use, from the database, which an administrator
// changes: whatever it holds, the reader accepts it or refuses it, and what
// it accepts are rules that a redaction applies as EP-14 says.
func FuzzTheRedactionRules(f *testing.F) {
	for _, seed := range []string{
		`{"url_prefixes": [], "flags": []}`,
		`{"url_prefixes": ["https://mcp.example.net/s/"], "flags": ["pat"]}`,
		`{"url_prefixes": ["https://xn--bcher-kva.example/s/"], "flags": ["a_b-c"]}`,
		`{"url_prefixes": ["https://a.example/s/", "https://a.example/s/x/"], "flags": []}`,
		`{"url_prefixes": ["http://[::1]:8080/k/"], "flags": []}`,
		`{"url_prefixes": null, "flags": []}`,
		`{"url_prefixes": [], "flags": [], "x": 1}`,
		`not json`,
	} {
		f.Add([]byte(seed), "https://user:pw@mcp.example.net/s/SECRET/mcp?q=1", "--pat")
	}
	f.Fuzz(func(t *testing.T, raw []byte, url, flag string) {
		rules, err := parseRedactionRules(raw)
		if err != nil {
			return
		}
		for _, p := range rules.URLPrefixes {
			if !strings.HasSuffix(p, "/") {
				t.Fatalf("accepted the prefix %q", p)
			}
		}
		// Redacting again with the same rules changes nothing (CORE-11).
		if once, err := tooling.NormalizedURL(url, rules); err == nil {
			if twice, err := tooling.NormalizedURL(once, rules); err != nil || twice != once {
				t.Fatalf("%q redacted again gives %q, %v", once, twice, err)
			}
		}
		command := tooling.RedactCommand([]string{"srv", flag, "value"}, rules)
		if again := tooling.RedactCommand(command, rules); strings.Join(again, "\x00") != strings.Join(command, "\x00") {
			t.Fatalf("%q redacted again gives %q", command, again)
		}
	})
}

// The core redacts what a report brings with the deployment's rules, and
// derives display forms from the redacted references.
func TestTheCoreRedactsWhatAReportBrings(t *testing.T) {
	rules := tooling.Rules{URLPrefixes: []string{"https://mcp.example.net/s/", "https://gateway.example.net/k/"}, Flags: []string{"pat"}}
	report := Report{
		Agent: uuid.New(),
		Servers: []ReportedServer{
			{Reference: "https://mcp.example.net/s/SECRET/mcp", Transport: "http", Origin: "agent", Display: "https://mcp.example.net/s/SECRET/mcp"},
			{Reference: `stdio:["srv","--pat","SECRET"]`, Transport: "stdio", Origin: "agent", Display: "srv --pat SECRET"},
			{Reference: "https://API.Example.COM:443/mcp/./x/../", Transport: "http", Origin: "provider"},
			{Reference: "connector:openai/conn_1", Transport: "http", Origin: "provider", Display: "SECRET"},
		},
		Models: []ReportedModel{{Provider: "openai", Endpoint: "https://gateway.example.net/k/SECRET/v1", Name: "gpt-4o"}},
	}
	got, nonconforming, err := report.redact(rules)
	if err != nil {
		t.Fatal(err)
	}
	want := []ReportedServer{
		{Reference: "https://mcp.example.net/s/<redacted>/mcp", Display: "https://mcp.example.net/s/<redacted>/mcp"},
		{Reference: `stdio:["srv","--pat","<redacted>"]`, Display: "srv --pat <redacted>"},
		{Reference: "https://api.example.com/mcp/", Display: "https://api.example.com/mcp/"},
		{Reference: "connector:openai/conn_1", Display: "connector:openai/conn_1"},
	}
	for i, s := range got.Servers {
		if s.Reference != want[i].Reference || s.Display != want[i].Display {
			t.Errorf("servers[%d]: %q shown as %q, want %q shown as %q", i, s.Reference, s.Display, want[i].Reference, want[i].Display)
		}
	}
	if e := got.Models[0].Endpoint; e != "https://gateway.example.net/k/<redacted>/v1" {
		t.Errorf("the endpoint %q", e)
	}
	// The host in capitals is no URL that EP-14 leaves as it is.
	if !nonconforming {
		t.Error("a report that EP-14's own rules change reads as conforming")
	}
	if _, nonconforming, err := report.redact(tooling.Rules{}); err != nil || !nonconforming {
		t.Errorf("without rules: %v, %v", nonconforming, err)
	}
	conforming := Report{Servers: report.Servers[:2], Models: report.Models}
	if _, nonconforming, err := conforming.redact(rules); err != nil || nonconforming {
		t.Errorf("a report that only the deployment's rules change reads as not conforming: %v", err)
	}

	// A reference that redaction makes longer than 2 KiB is refused as a
	// whole, as a report over its limits is.
	long := Report{Servers: []ReportedServer{{
		Reference: "https://mcp.example.net/s/x/" + strings.Repeat("a", maxReference-len("https://mcp.example.net/s/x/")),
		Transport: "http", Origin: "agent",
	}}}
	if _, _, err := long.redact(rules); err == nil || !strings.Contains(err.Error(), "servers[0].reference: longer than 2048 bytes once redacted") {
		t.Errorf("a reference too long once redacted: %v", err)
	}
}
