package server

import (
	"context"
	"fmt"
	"html/template"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/ianlintner/go-oauth2-server/internal/netutil"
	"github.com/ianlintner/go-oauth2-server/internal/oauth"
)

// logoutHTTPTimeout bounds each back-channel delivery; logoutHTTPBudget bounds
// all deliveries together so N slow RPs cannot delay logout by N seconds.
// Redirects are never followed: only the registered URI may be contacted.
const (
	logoutHTTPTimeout = time.Second
	logoutHTTPBudget  = 1500 * time.Millisecond
)

// logoutPageTemplate renders the front-channel logout document. html/template
// performs context-aware escaping: iframe sources are URL-escaped and the
// post-logout redirect is escaped as a JavaScript string literal, so neither
// can break out of its context. No untrusted value is interpolated raw.
const logoutPageTemplate = `<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><title>Logging out...</title></head>
<body><p>Logging out...</p>
{{range .Frames}}<iframe src="{{.}}" style="display:none" sandbox="allow-scripts allow-same-origin"></iframe>
{{end}}{{if .Redirect}}<script>setTimeout(function(){ window.location.href = {{.Redirect}}; }, {{.Delay}});</script>
{{end}}</body></html>
`

var parsedLogoutPage = template.Must(template.New("logout").Parse(logoutPageTemplate))

// logoutPageData is the view model for logoutPageTemplate. Frames holds only
// validated absolute http(s) URLs resolved from the client registry.
type logoutPageData struct {
	Frames   []string
	Redirect string
	Delay    int64
}

// LogoutBroadcaster implements Front-Channel Logout 1.0 and Back-Channel
// Logout 1.0 for the clients that actually received tokens in the ending
// session. It is fail-open by design: delivery failures are logged, never
// returned to the browser and never block the logout.
type LogoutBroadcaster struct {
	Clients oauth.ClientRepository
	Tokens  oauth.LogoutTokenIssuer
	Issuer  string
	Logger  *slog.Logger

	// HTTPClient is optional; the default has a bounded timeout, refuses
	// redirects and only dials public addresses (no request- or
	// registration-supplied target may reach loopback/RFC1918/metadata IPs).
	// Tests may inject one to observe requests.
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

	page, ok := b.frontChannelData(info, metas)
	if !ok {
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
	if err := parsedLogoutPage.Execute(w, page); err != nil {
		// Execution can only fail if the response writer itself fails; there
		// is nothing left to write at that point.
		b.log().WarnContext(r.Context(), "logout: cannot render front-channel page", "error", err)
	}
}

// frontChannelData renders one hidden iframe per notified client that
// registered a frontchannel_logout_uri, and sends the back-channel tokens.
// It returns ok=false when there is nothing to render.
func (b *LogoutBroadcaster) frontChannelData(info *LogoutInfo, metas []clientLogoutMeta) (logoutPageData, bool) {
	data := logoutPageData{}
	ctx, cancel := context.WithTimeout(context.Background(), logoutHTTPBudget)
	defer cancel() // the session has ended; no request-scoped data is needed
	b.sendBackChannel(ctx, info, metas)
	for _, c := range metas {
		u, err := url.Parse(c.FrontURI)
		if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
			continue
		}
		q := u.Query()
		q.Set("iss", b.Issuer)
		if c.FrontSessionRequired && info.PublicSID == "" {
			b.log().WarnContext(ctx, "logout: frontchannel session required but no public sid is available", "client_id", c.ID)
		}
		if c.FrontSessionRequired && info.PublicSID != "" {
			q.Set("sid", info.PublicSID)
		}
		u.RawQuery = q.Encode()
		data.Frames = append(data.Frames, u.String())
	}
	if len(data.Frames) == 0 {
		return data, false
	}
	delay := b.RedirectDelay
	if delay <= 0 {
		delay = 2 * time.Second
	}
	data.Delay = delay.Milliseconds()
	data.Redirect = info.PostLogoutRedirect // html/template escapes it as a JS string
	return data, true
}

// sendBackChannel signs and POSTs one logout token per notified client with a
// back-channel URI. Sends run concurrently under a single overall deadline:
// a slow RP must not add its timeout to every other RP's.
func (b *LogoutBroadcaster) sendBackChannel(ctx context.Context, info *LogoutInfo, metas []clientLogoutMeta) {
	if info.Subject == "" {
		b.log().WarnContext(ctx, "logout: no session subject, skipping back-channel delivery")
		return
	}
	var wg sync.WaitGroup
	for _, c := range metas {
		if c.BackURI == "" {
			continue
		}
		sid := ""
		if c.BackSessionRequired {
			sid = info.PublicSID
			if sid == "" {
				b.log().WarnContext(ctx, "logout: backchannel session required but no public sid is available", "client_id", c.ID)
			}
		}
		wg.Add(1)
		go func(c clientLogoutMeta, sid string) {
			defer wg.Done()
			token, err := b.Tokens.IssueLogoutToken(ctx, oauth.LogoutTokenParams{ClientID: c.ID, Subject: info.Subject, SessionID: sid})
			if err != nil {
				b.log().WarnContext(ctx, "logout: cannot sign back-channel logout token", "client_id", c.ID, "error", err)
				return
			}
			if err := b.postLogoutToken(ctx, c.BackURI, token); err != nil {
				b.log().WarnContext(ctx, "logout: back-channel delivery failed", "client_id", c.ID, "error", err)
			}
		}(c, sid)
	}
	wg.Wait()
}

func (b *LogoutBroadcaster) postLogoutToken(ctx context.Context, target, token string) error {
	client := b.HTTPClient
	if client == nil {
		// The target comes from client registration. Resolve and pin the IP,
		// rejecting loopback, RFC1918, link-local/multicast and unspecified
		// addresses so a registrant cannot turn logout into an SSRF probe.
		client = &http.Client{
			Timeout: logoutHTTPTimeout,
			Transport: &http.Transport{
				DialContext: netutil.PublicDialContext(false),
			},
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
