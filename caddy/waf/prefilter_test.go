package waf

import (
	"regexp"
	"testing"

	"goveto-edge/internal/policy"
)

func TestRegexPrefilterSoundness(t *testing.T) {
	p := policy.DefaultClusterWAFPolicy()
	if err := p.NormalizeAndValidate(); err != nil {
		t.Fatal(err)
	}
	inputs := []string{
		"",
		"/",
		"/bytes/1024",
		"/assets/app.js",
		"clean",
		"<script>alert(1)</script>",
		"<SCRIPT >",
		"javascript:alert(1)",
		"JAVASCRIPT :void(0)",
		"onerror=alert(1)",
		"onload =x",
		"<svg/onload=alert(1)>",
		"../../etc/passwd",
		"/.env",
		"/.GIT/config",
		"1 union select 1",
		"1 UNION/*x*/SELECT 2",
		"select * from users",
		"1 or 1=1",
		"admin'-- ",
		"1#",
		"1/*",
		"sleep(5)",
		"benchmark(1000,md5(1))",
		// Unicode case-folding edge cases: long s (U+017F) and Kelvin sign (U+212A).
		"<\u017fcript>",
		"1 union \u017felect 1",
		"onclic\u212a=1",
	}

	for _, set := range p.RuleSets {
		for _, rule := range set.Rules {
			for _, group := range rule.Conditions.Groups {
				for _, cond := range group.Conditions {
					if cond.Operator != "REGEX" {
						continue
					}
					pattern := cond.Value
					if !cond.CaseSensitive {
						pattern = "(?i)" + pattern
					}
					re := regexp.MustCompile(pattern)
					pf := buildRegexPrefilter(pattern)
					if !pf.enabled {
						t.Fatalf("expected prefilter to be enabled for builtin rule %s pattern %q", rule.ID, pattern)
					}
					for _, in := range inputs {
						if re.MatchString(in) && !pf.mightMatch(in) {
							t.Fatalf("UNSOUND prefilter for rule %s: regex matched %q but prefilter rejected it", rule.ID, in)
						}
					}
				}
			}
		}
	}
}
