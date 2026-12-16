package waf

import (
	"bytes"
	"strings"
	"testing"
)

func TestPreparedPagesMatchHTMLTemplate(t *testing.T) {
	for _, page := range []*preparedPage{&blockPage, &captchaPage} {
		t.Run(page.tmpl.Name(), func(t *testing.T) {
			t.Parallel()
			for _, value := range []string{"", "builtin-xss-query", "A.b-C_d0123456789", "中文", `"'&<>\`, "</script>\n", "a+b=c", strings.Repeat("aB-90_", 96) + ".signature"} {
				var want, got bytes.Buffer
				if err := page.render(&want, value); err != nil {
					t.Fatal(err)
				}
				if err := page.writeTo(&got, value); err != nil {
					t.Fatal(err)
				}
				if !bytes.Equal(got.Bytes(), want.Bytes()) {
					t.Fatalf("output differs for %q", value)
				}
			}
		})
	}
}

func TestRepeatedPageFieldFallsBackToTemplate(t *testing.T) {
	page := preparePage("repeat", `<b>{{.RuleID}}</b><span>{{.RuleID}}</span>`, "")
	var got bytes.Buffer
	if err := page.writeTo(&got, "one"); err != nil {
		t.Fatal(err)
	}
	if got.String() != "<b>one</b><span>one</span>" {
		t.Fatal(got.String())
	}
}

func BenchmarkWAFPages(b *testing.B) {
	token := strings.Repeat("aB-90_", 96) + ".signature"
	for _, tc := range []struct {
		page  *preparedPage
		value string
	}{
		{&blockPage, "builtin-xss-query"}, {&captchaPage, token},
	} {
		b.Run(tc.page.tmpl.Name(), func(b *testing.B) {
			// Reuse the destination to isolate renderer allocations while still
			// copying the complete response into a writable buffer.
			var dst bytes.Buffer
			dst.Grow(len(tc.page.prefix) + len(tc.value) + len(tc.page.suffix))
			b.Run("buffered", func(b *testing.B) {
				b.ReportAllocs()
				for b.Loop() {
					dst.Reset()
					var buf bytes.Buffer
					if err := tc.page.render(&buf, tc.value); err != nil {
						b.Fatal(err)
					}
					dst.WriteString(buf.String())
				}
			})
			b.Run("prepared", func(b *testing.B) {
				b.ReportAllocs()
				for b.Loop() {
					dst.Reset()
					if err := tc.page.writeTo(&dst, tc.value); err != nil {
						b.Fatal(err)
					}
				}
			})
		})
	}
}
