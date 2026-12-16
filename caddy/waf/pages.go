package waf

import (
	"bytes"
	_ "embed"
	"html/template"
	"io"
	"strconv"
)

var (
	//go:embed templates/block.html
	blockHTML string
	//go:embed templates/captcha.html
	captchaHTML string
	//go:embed templates/pow-worker.js
	workerJS string

	blockPage   = preparePage("block", blockHTML, "")
	captchaPage = preparePage("captcha", captchaHTML, template.JS(strconv.Quote(workerJS)))
)

type pageData struct {
	RuleID       string
	Token        string
	WorkerSource template.JS
}

type preparedPage struct {
	tmpl           *template.Template
	worker         template.JS
	prefix, suffix []byte
}

// Each built-in page has one dynamic field. Execute html/template at startup
// so the static markup and embedded worker are shared by all requests.
func preparePage(name, source string, worker template.JS) preparedPage {
	const marker = "GovetoPageField8c40ed92"
	page := preparedPage{tmpl: template.Must(template.New(name).Parse(source)), worker: worker}
	var buf bytes.Buffer
	if err := page.render(&buf, marker); err != nil {
		panic(err)
	}
	var found bool
	page.prefix, page.suffix, found = bytes.Cut(buf.Bytes(), []byte(marker))
	if !found || bytes.Contains(page.suffix, []byte(marker)) {
		// Keep future layouts with multiple fields on the template path.
		page.prefix, page.suffix = nil, nil
	}
	return page
}

func (p *preparedPage) render(w io.Writer, value string) error {
	return p.tmpl.Execute(w, pageData{RuleID: value, Token: value, WorkerSource: p.worker})
}

func (p *preparedPage) writeTo(w io.Writer, value string) error {
	if p.prefix == nil && p.suffix == nil {
		return p.render(w, value)
	}
	// Signed tokens use base64url and a dot. This subset is unchanged in
	// both the quoted HTML attribute and the JS string in our templates.
	for i := 0; i < len(value); i++ {
		c := value[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_' || c == '.') {
			return p.render(w, value)
		}
	}
	if _, err := w.Write(p.prefix); err != nil {
		return err
	}
	if _, err := io.WriteString(w, value); err != nil {
		return err
	}
	_, err := w.Write(p.suffix)
	return err
}
