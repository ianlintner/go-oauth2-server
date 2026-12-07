package oauth

import (
	"net/url"
	"strings"
)

// Bounds on OIDC logout registration metadata. They keep the values that will
// later be rendered into iframe URLs and redirect Location headers bounded;
// they are applied identically by the seed loader and RFC 7591 registration.
const (
	MaxPostLogoutRedirectURIs   = 10
	MaxLogoutURILen             = 2048
	MaxPostLogoutRedirectURLLen = 2048
)

// ValidateLogoutURI mirrors the reference's
// validate_post_logout_redirect_uri_shape: an absolute http(s) URI without a
// fragment. The reference additionally bounds count and length (the card's
// registration rules), which is done here so seed and registration agree.
func ValidateLogoutURI(raw, field string) error {
	if raw == "" {
		return InvalidClientMetadata(field + " must not be empty")
	}
	if len(raw) > MaxLogoutURILen {
		return InvalidClientMetadata(field + " is too long")
	}
	if strings.ContainsAny(raw, "#\x00\r\n \t") {
		if field == "post_logout_redirect_uris" {
			return InvalidRedirectURI(field + " must not contain a fragment or whitespace")
		}
		return InvalidClientMetadata(field + " must not contain a fragment or whitespace")
	}
	u, err := url.Parse(raw)
	// u.Host includes an authority with an empty hostname (e.g. "https://:443"),
	// which would leave the logout destination without a server address.
	if err != nil || !u.IsAbs() || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" || u.User != nil {
		if field == "post_logout_redirect_uris" {
			return InvalidRedirectURI(field + " must be an absolute http(s) URI without userinfo")
		}
		return InvalidClientMetadata(field + " must be an absolute http(s) URI without userinfo")
	}
	return nil
}

// ValidateLogoutMetadata validates all OIDC logout registration metadata on a
// client record. Empty metadata is valid: logout fields are optional.
func ValidateLogoutMetadata(c Client) error {
	if len(c.PostLogoutRedirectURIs) > MaxPostLogoutRedirectURIs {
		return InvalidRedirectURI("too many post_logout_redirect_uris")
	}
	for _, u := range c.PostLogoutRedirectURIs {
		if err := ValidateLogoutURI(u, "post_logout_redirect_uris"); err != nil {
			return err
		}
	}
	if c.FrontchannelLogoutURI != "" {
		if err := ValidateLogoutURI(c.FrontchannelLogoutURI, "frontchannel_logout_uri"); err != nil {
			return err
		}
	}
	if c.FrontchannelLogoutSessionRequired && c.FrontchannelLogoutURI == "" {
		return InvalidClientMetadata("frontchannel_logout_session_required requires frontchannel_logout_uri")
	}
	if c.BackchannelLogoutURI != "" {
		if err := ValidateLogoutURI(c.BackchannelLogoutURI, "backchannel_logout_uri"); err != nil {
			return err
		}
	}
	if c.BackchannelLogoutSessionRequired && c.BackchannelLogoutURI == "" {
		return InvalidClientMetadata("backchannel_logout_session_required requires backchannel_logout_uri")
	}
	return nil
}
