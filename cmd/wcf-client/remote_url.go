package main

import (
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"path"
	"strings"
	"time"
)

var errInsecureRemoteGateway = errors.New("remote gateway must use HTTPS")

// normalizeRemoteGatewayURL accepts HTTPS origins and loopback HTTP origins.
// Client credentials must never be sent to an arbitrary cleartext host.
func normalizeRemoteGatewayURL(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	u, err := url.ParseRequestURI(raw)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return "", errors.New("invalid gateway URL")
	}
	if u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return "", errors.New("gateway URL must not contain credentials, query, or fragment")
	}
	if u.Path != "" && u.Path != "/" {
		return "", errors.New("gateway URL must be an origin without a path")
	}

	loopback := isLoopbackHostname(u.Hostname())
	switch strings.ToLower(u.Scheme) {
	case "https":
	case "http":
		if !loopback {
			return "", errInsecureRemoteGateway
		}
	default:
		return "", fmt.Errorf("unsupported gateway URL scheme %q", u.Scheme)
	}

	u.Scheme = strings.ToLower(u.Scheme)
	u.Path = ""
	return strings.TrimRight(u.String(), "/"), nil
}

// normalizeRemoteDownloadBase validates the release directory used by the
// notify-only updater. Unlike a gateway origin, a fixed path such as /latest is
// allowed, but credentials, query strings, fragments, and remote HTTP are not.
func normalizeRemoteDownloadBase(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	u, err := url.ParseRequestURI(raw)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return "", errors.New("invalid download base URL")
	}
	if u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return "", errors.New("download base URL must not contain credentials, query, or fragment")
	}
	switch strings.ToLower(u.Scheme) {
	case "https":
	case "http":
		if !isLoopbackHostname(u.Hostname()) {
			return "", errors.New("remote download base must use HTTPS")
		}
	default:
		return "", fmt.Errorf("unsupported download base URL scheme %q", u.Scheme)
	}
	decodedPath, err := url.PathUnescape(u.EscapedPath())
	if err != nil || strings.Contains(decodedPath, "\\") {
		return "", errors.New("invalid download base URL path")
	}
	cleanPath := path.Clean("/" + strings.TrimPrefix(decodedPath, "/"))
	if cleanPath == "/." {
		cleanPath = "/"
	}
	u.Scheme = strings.ToLower(u.Scheme)
	u.Path = strings.TrimRight(cleanPath, "/")
	u.RawPath = ""
	return strings.TrimRight(u.String(), "/"), nil
}

func isLoopbackHostname(raw string) bool {
	host := strings.TrimSuffix(strings.ToLower(raw), ".")
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func remoteGatewayEndpoint(baseURL, path string) (string, error) {
	base, err := normalizeRemoteGatewayURL(baseURL)
	if err != nil {
		return "", err
	}
	if !strings.HasPrefix(path, "/") {
		return "", errors.New("gateway endpoint path must be absolute")
	}
	return base + path, nil
}

func remoteGatewayHTTPClient(timeout time.Duration) *http.Client {
	return &http.Client{
		Timeout:   timeout,
		Transport: directTransport,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}
