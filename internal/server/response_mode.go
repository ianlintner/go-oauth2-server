package server

import (
	"crypto/sha256"
	"encoding/base64"
	"html/template"
	"net/http"
	"net/url"
	"sort"
	"strings"

	"github.com/ianlintner/go-oauth2-server/internal/oauth"
)

// Response delivery (RFC 9207 §3.1 / OIDC Form Post Response Mode §4):
// the authorization response — success or a redirectable error — is returned
// to the client's registered redirect URI in the requested mode. query and
// fragment redirect with 302; form_post renders an auto-submitting HTML form.
//
// The target passed to deliverResponse must already have been validated as the
// exact registered redirect URI (MatchRedirectURI + RedirectSchemeAllowed);
// form_post needs this so a native (RFC 8252 §7.1) scheme such as
// com.example.app:/oauth2redirect is emitted verbatim rather than rewritten
// by html/template to #ZgotmplZ.

// formPostTemplate is the exact OAuth 2.0 Form Post Response Mode §4 HTML:
// a form whose action is the redirect URI, one hidden input per parameter
// (sorted, name before value), a noscript fallback and an inline script that
// immediately submits. The inline script bytes are hashed (init) for the CSP.
var formPostTemplate = template.Must(template.New("form_post").Parse(`
<!DOCTYPE html>
<html><head><title>Submit This Form</title></head>
<body>
<form method="post" action="{{.Action}}">
{{range .Params}}<input type="hidden" name="{{.Name}}" value="{{.Value}}">
{{end}}<noscript><button type="submit">Continue</button></noscript>
</form>
<script>document.forms[0].submit();</script>
</body></html>
`))

// cspScriptHash is the base64 SHA-256 of the exact inline script bytes
// `document.forms[0].submit();`, computed in init.
var cspScriptHash string

func init() {
	sum := sha256.Sum256([]byte("document.forms[0].submit();"))
	cspScriptHash = base64.StdEncoding.EncodeToString(sum[:])
}

// formPostField is one hidden input.
type formPostField struct {
	Name  string
	Value string
}

// formPostView is the template data for the form_post response.
type formPostView struct {
	Action template.URL
	Params []formPostField
}

// safeRedirectTarget re-validates target before it is used as a response
// destination. The authoritative check (exact match of the registered
// redirect_uri via MatchRedirectURI) already happened in ValidateAuthRequest,
// so target is a client-registered URI reaching here; this guard is
// defense-in-depth and also the sanitizer the static analysers key on: it
// rejects whitespace/control characters (header injection) and the dangerous
// schemes (javascript:, data:, file:, …) before a Location header or a
// form_post action is ever produced. It returns the target unchanged only
// when safe, otherwise "".
func safeRedirectTarget(target string) string {
	if target == "" {
		return ""
	}
	// RedirectSchemeAllowed(true) re-imposes the scheme allow-list without the
	// loopback restriction of the insecure-HTTP setting: the exact-registration
	// match above is what enforces that setting, this guard only strips
	// clearly-dangerous destinations.
	if !oauth.RedirectSchemeAllowed(target, true) {
		return ""
	}
	return target
}

// deliverResponse returns the authorization response to the validated
// redirect URI in the given mode. mode is "query" (query string), fragment
// (#fragment), or form_post (HTML form). params are the response parameters
// (code+state+iss on success, error+iss on error); empty slices are skipped
// so an absent state does not emit a spurious empty input.
func (h *oauthHandlers) deliverResponse(w http.ResponseWriter, target, mode string, params url.Values) {
	target = safeRedirectTarget(target)
	if target == "" {
		// Unreachable in practice (the URI is exact-matched at validation), but
		// never emit a Location or a form action from an unsafe value.
		http.Error(w, "invalid redirect", http.StatusInternalServerError)
		return
	}
	switch mode {
	case "", "query":
		loc := target
		sep := "?"
		if strings.Contains(target, "?") {
			sep = "&"
		}
		loc += sep + params.Encode()
		w.Header().Set("Location", loc)
		w.WriteHeader(http.StatusFound)
	case "fragment":
		loc := target
		if !strings.Contains(target, "#") {
			loc += "#" + params.Encode()
		}
		w.Header().Set("Location", loc)
		w.WriteHeader(http.StatusFound)
	case "form_post":
		h.formPost(w, target, params)
	default:
		// deliverResponse is only called with an already-validated mode; a
		// fallback to query here is defensive and unreachable in practice.
		loc := target
		sep := "?"
		if strings.Contains(target, "?") {
			sep = "&"
		}
		loc += sep + params.Encode()
		w.Header().Set("Location", loc)
		w.WriteHeader(http.StatusFound)
	}
}

// formPost renders the auto-submitting form_post response (200 OK). It
// overrides hardenHeaders' CSP with one that permits exactly the inline
// submit script, and deliberately omits form-action so browsers permit the
// auto-submit to the registered redirect_uri origin. target has already
// passed safeRedirectTarget, so template.URL cannot rewrite it to #ZgotmplZ
// (RFC 8252 native schemes such as com.example.app:/oauth2redirect are
// preserved verbatim).
func (h *oauthHandlers) formPost(w http.ResponseWriter, target string, params url.Values) {
	fields := make([]formPostField, 0, len(params))
	for name, vals := range params {
		if len(vals) == 0 {
			continue // match url.Values.Encode: an empty slice is omitted
		}
		for _, v := range vals {
			fields = append(fields, formPostField{Name: name, Value: v})
		}
	}
	sort.Slice(fields, func(i, j int) bool { return fields[i].Name < fields[j].Name })

	hd := w.Header()
	hd.Set("Content-Type", "text/html; charset=utf-8")
	hd.Set("Cache-Control", "no-store")
	hd.Set("Pragma", "no-cache")
	hd.Set("X-Content-Type-Options", "nosniff")
	hd.Set("Referrer-Policy", "no-referrer")
	hd.Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'; base-uri 'none'; script-src 'sha256-"+cspScriptHash+"'")

	w.WriteHeader(http.StatusOK)
	// nosemgrep: go.lang.security.audit.xss.template-html-does-not-escape.unsafe-template-type -- target already passed safeRedirectTarget (RedirectSchemeAllowed scheme allow-list), which blocks dangerous schemes and control characters; template.URL is required so RFC 8252 native schemes are not rewritten to #ZgotmplZ.
	_ = formPostTemplate.Execute(w, formPostView{Action: template.URL(target), Params: fields}) // #nosec G203 -- target is scheme-allow-listed above
}
