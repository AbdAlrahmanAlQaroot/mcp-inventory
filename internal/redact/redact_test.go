package redact

import (
	"strings"
	"testing"
)

func TestReferencesAreNotSecrets(t *testing.T) {
	for _, v := range []string{"${TOKEN}", "$TOKEN", "%TOKEN%", "${env:TOKEN}", "${input:id}"} {
		if !IsReference(v) {
			t.Errorf("%q should be a reference", v)
		}
		if LiteralSecret("API_KEY", v) {
			t.Errorf("%q flagged as literal secret", v)
		}
	}
}

func TestLiteralSecretDetected(t *testing.T) {
	if !LiteralSecret("API_KEY", "abcdef1234567890abcdef") {
		t.Fatal("literal not detected")
	}
	if LiteralSecret("LOG_LEVEL", "debug") {
		t.Fatal("false positive")
	}
}

func TestURLRedaction(t *testing.T) {
	out, changed := URL("https://user:pass@example.com/mcp?api_key=SENTINEL123&x=1")
	if !changed || strings.Contains(out, "SENTINEL123") || strings.Contains(out, "pass@") {
		t.Fatalf("got %q changed=%v", out, changed)
	}
	out, changed = URL("https://example.com/mcp")
	if changed || out != "https://example.com/mcp" {
		t.Fatalf("got %q changed=%v", out, changed)
	}
}

func TestArgsRedaction(t *testing.T) {
	out, n := Args([]string{"--token", "SENTINEL123SENTINEL", "--port", "80"})
	if n == 0 {
		t.Fatal("no redaction counted")
	}
	for _, a := range out {
		if strings.Contains(a, "SENTINEL") {
			t.Fatalf("leaked: %v", out)
		}
	}
}
