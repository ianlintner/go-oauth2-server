package server

import (
	"context"
	"encoding/json"
	"fmt"
	"html"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/ianlintner/go-oauth2-server/internal/oauth"
)

// logoutHTTPTimeout bounds back-channel delivery so a slow RP cannot delay
// the user's logout. Redirects are never followed: only the registered URI
// may be contacted.
const logoutHTTPTimeout = time.Second

// LogoutBroadcaster implements Front-Channel Logout 1.0 and Back-Channel
// Logout 1.0 for the clients that actually received tokens in the ending
// session. It is fail-open by design: delivery failures are logged, never
// returned to the browser and never block the logout.
type LogoutBroadcaster struct {
	Clients oauth.ClientRepository
	Tokens  oauth.LogoutTokenIssuer
	Issuer  string
	Logger  *slog.Logger

	// HTTPClient is optional; the default has a bounded timeout and refuses
	// redirects. Tests may inject one to observe requests.
	HTTPClient *http.Client

	// RedirectDelay is the delay before the browser follows a validated
	// post_logout_redirect_uri after the iframes load. Defaults to 2s.
	RedirectDelay time.Duration
}

// clientLogoutMeta is the registered metadata relevant to notifications.
type clientLogoutMeta struct {
	ID                   string
	FrontURI             string
	FrontSessionRequired bool
	BackURI              string
	BackSessionRequired  bool
}

// NotifyLogout resolves every notified client from the registry (never from
// request input), sends back-channel tokens and renders the front-channel
// iframe page. It sets info.Handled when it wrote a response.
func (b *LogoutBroadcaster) NotifyLogout(w http.ResponseWriter, r *http.Request, info *LogoutInfo) {
	if b.Clients == nil || b.Tokens == nil || len(info.ClientIDs) == 0 {
		return
	}
	metas := make([]clientLogoutMeta, 0, len(info.ClientIDs))
	seen := make(map[string]bool, len(info.ClientIDs))
	for _, id := range info.ClientIDs {
		if id == "" || seen[id] {
			continue
		}
		seen[id] = true
		c, err := b.Clients.Get(r.Context(), id)
		if err != nil {
			b.log().WarnContext(r.Context(), "logout: cannot resolve notified client", "client_id", id, "error", err)
			continue
		}
		metas = append(metas, clientLogoutMeta{c.ID, c.FrontchannelLogoutURI,
			c.FrontchannelLogoutSessionRequired, c.BackchannelLogoutURI, c.BackchannelLogoutSessionRequired})
	}
	if len(metas) == 0 {
		return
	}

	page := b.frontChannelPage(info, metas)
	if page == "" {
		return
	}
	info.Handled = true
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	// The page embeds RP-provided URIs as iframe sources and a validated
	// redirect as a JS string. Restrict what those frames may load and keep
	// the document out of any parent frame.
	w.Header().Set("Content-Security-Policy",
		"default-src 'none'; script-src 'unsafe-inline'; frame-src https: http:; frame-ancestors 'none'; base-uri 'none'; form-action 'none'")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Referrer-Policy", "no-referrer")
	_, _ = io.WriteString(w, page)
}

// frontChannelPage renders one hidden iframe per notified client that
// registered a frontchannel_logout_uri, and sends the back-channel tokens.
// It returns the empty string when there is nothing to render.
func (b *LogoutBroadcaster) frontChannelPage(info *LogoutInfo, metas []clientLogoutMeta) string {
	var frames strings.Builder
	ctx := context.Background() // the session has ended; no request-scoped data is needed
	for _, c := range metas {
		if c.BackURI != "" && info.Subject != "" {
			sid := ""
			if c.BackSessionRequired {
				sid = info.PublicSID
			}
			token, err := b.Tokens.IssueLogoutToken(ctx, oauth.LogoutTokenParams{ClientID: c.ID, Subject: info.Subject, SessionID: sid})
			if err != nil {
				b.log().WarnContext(ctx, "logout: cannot sign back-channel logout token", "client_id", c.ID, "error", err)
			} else if err := b.postLogoutToken(ctx, c.BackURI, token); err != nil {
				b.log().WarnContext(ctx, "logout: back-channel delivery failed", "client_id", c.ID, "error", err)
			}
		}
		if c.FrontURI == "" {
			continue
		}
		u, err := url.Parse(c.FrontURI)
		if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
			continue
		}
		q := u.Query()
		q.Set("iss", b.Issuer)
		if c.FrontSessionRequired && info.PublicSID != "" {
			q.Set("sid", info.PublicSID)
		}
		u.RawQuery = q.Encode()
		// html/template escaping would be enough for the attribute, but use
		// html.EscapeString explicitly so quotes/< cannot break out.
		frames.WriteString(`<iframe src="` + html.EscapeString(u.String()) + `" style="display:none" sandbox="allow-scripts allow-same-origin"></iframe>` + "\n")
	}
	if frames.Len() == 0 {
		return ""
	}
	delay := b.RedirectDelay
	if delay <= 0 {
		delay = 2 * time.Second
	}
	var redirect string
	if info.PostLogoutRedirect != "" {
		// JSON-encode the validated URL, then neutralize '<' and '/' so a
		// registered URI containing </script> cannot close the script element.
		encoded, err := json.Marshal(info.PostLogoutRedirect)
		if err != nil {
			encoded = []byte(`""`)
		}
		js := strings.ReplaceAll(strings.ReplaceAll(string(encoded), "<", `\u003C`), "/", `\/`)
		redirect = `<script>setTimeout(function(){ window.location.href = ` + js + `; }, ` +
			jsonNumber(delay.Milliseconds()) + `);</script>` + "\n"
	}
	return `<!DOCTYPE html>` + "\n" +
		`<html lang="en"><head><meta charset="utf-8"><title>Logging out...</title></head>` + "\n" +
		`<body><p>Logging out...</p>` + "\n" + frames.String() + redirect +
		`</body></html>` + "\n"
}

func (b *LogoutBroadcaster) postLogoutToken(ctx context.Context, target, token string) error {
	client := b.HTTPClient
	if client == nil {
		client = &http.Client{
			Timeout: logoutHTTPTimeout,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, target,
		strings.NewReader(url.Values{"logout_token": {token}}.Encode()))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<16))
	if resp.StatusCode >= 300 {
		return fmt.Errorf("backchannel logout endpoint returned %d", resp.StatusCode)
	}
	return nil
}

func (b *LogoutBroadcaster) log() *slog.Logger {
	if b.Logger == nil {
		return slog.Default()
	}
	return b.Logger
}

func jsonNumber(n int64) string {
	b, _ := json.Marshal(n)
	return string(b)
}
