//go:build darwin

package main

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"strconv"
	"strings"
)

const (
	darwinRoutingBrokerProtocolSchema  = 1
	darwinRoutingBrokerFrameMaxBytes   = 1024
	darwinManagedDefaultsFrameMaxBytes = 4096
	darwinRoutingBrokerSessionBytes    = 16
)

type darwinRoutingBrokerOperation string

const (
	darwinRoutingBrokerAcquire             darwinRoutingBrokerOperation = "acquire"
	darwinRoutingBrokerPing                darwinRoutingBrokerOperation = "ping"
	darwinRoutingBrokerRelease             darwinRoutingBrokerOperation = "release"
	darwinRoutingBrokerProbe               darwinRoutingBrokerOperation = "probe"
	darwinRoutingBrokerRecover             darwinRoutingBrokerOperation = "recover"
	darwinRoutingBrokerReadManagedDefaults darwinRoutingBrokerOperation = "managed_defaults"
)

type darwinRoutingBrokerRequest struct {
	SchemaVersion int                          `json:"schema_version"`
	Operation     darwinRoutingBrokerOperation `json:"operation"`
	SessionID     string                       `json:"session_id"`
	PACURL        string                       `json:"pac_url,omitempty"`
}

type darwinRoutingBrokerResponse struct {
	SchemaVersion int    `json:"schema_version"`
	Status        string `json:"status"`
	Code          string `json:"code,omitempty"`
}

type darwinManagedUpdateCheck string

const (
	darwinManagedUpdateCheckUnspecified darwinManagedUpdateCheck = "unspecified"
	darwinManagedUpdateCheckAllow       darwinManagedUpdateCheck = "allow"
	darwinManagedUpdateCheckDisable     darwinManagedUpdateCheck = "disable"
)

type darwinRoutingBrokerManagedDefaults struct {
	TenantURL   string                   `json:"tenant_url,omitempty"`
	AppID       string                   `json:"app_id,omitempty"`
	UpdateCheck darwinManagedUpdateCheck `json:"update_check"`
}

type darwinRoutingBrokerManagedDefaultsResponse struct {
	SchemaVersion int                                 `json:"schema_version"`
	Status        string                              `json:"status"`
	Code          string                              `json:"code,omitempty"`
	Defaults      *darwinRoutingBrokerManagedDefaults `json:"defaults,omitempty"`
}

func newDarwinRoutingBrokerSessionID() (string, error) {
	buffer := make([]byte, darwinRoutingBrokerSessionBytes)
	if _, err := rand.Read(buffer); err != nil {
		return "", fmt.Errorf("generate routing broker session: %w", err)
	}
	return hex.EncodeToString(buffer), nil
}

func validateDarwinRoutingBrokerSessionID(sessionID string) error {
	if len(sessionID) != darwinRoutingBrokerSessionBytes*2 || strings.ToLower(sessionID) != sessionID {
		return errors.New("routing broker session identifier is not canonical")
	}
	decoded, err := hex.DecodeString(sessionID)
	if err != nil || len(decoded) != darwinRoutingBrokerSessionBytes {
		return errors.New("routing broker session identifier is invalid")
	}
	return nil
}

func canonicalDarwinRoutingBrokerPACURL(raw string) (string, error) {
	if raw == "" || raw != strings.TrimSpace(raw) || containsDarwinControlCharacter(raw) {
		return "", errors.New("routing broker PAC URL is empty or non-canonical")
	}
	parsed, err := url.Parse(raw)
	if err != nil || parsed.Scheme != "http" || parsed.Opaque != "" || parsed.User != nil ||
		parsed.Path != "/proxy.pac" || parsed.RawPath != "" || parsed.ForceQuery ||
		parsed.Fragment != "" || parsed.Port() == "" {
		return "", errors.New("routing broker accepts only an exact loopback HTTP PAC URL")
	}
	if _, valid := pacRevisionQuery(parsed.RawQuery); !valid {
		return "", errors.New("routing broker PAC revision is invalid")
	}
	hostname := parsed.Hostname()
	switch hostname {
	case "127.0.0.1", "localhost", "::1":
	default:
		return "", errors.New("routing broker PAC URL is not loopback")
	}
	if hostname == "localhost" && !strings.HasPrefix(raw, "http://localhost:") {
		return "", errors.New("routing broker PAC hostname is not canonical")
	}
	port, err := strconv.Atoi(parsed.Port())
	if err != nil || port < 1 || port > 65535 || strconv.Itoa(port) != parsed.Port() {
		return "", errors.New("routing broker PAC port is invalid or non-canonical")
	}
	hostPort := net.JoinHostPort(hostname, strconv.Itoa(port))
	if hostname != "::1" {
		hostPort = hostname + ":" + strconv.Itoa(port)
	}
	canonical := "http://" + hostPort + "/proxy.pac"
	if parsed.RawQuery != "" {
		canonical += "?" + parsed.RawQuery
	}
	if canonical != raw {
		return "", errors.New("routing broker PAC URL is not canonical")
	}
	return canonical, nil
}

// A disabled earlier revision of this exact endpoint can be preserved as the
// prior snapshot. Different hosts, ports, paths, and noncanonical queries never
// count as the same endpoint; enabled prior PACs are rejected separately.
func sameDarwinRoutingBrokerPACEndpoint(left, right string) bool {
	first, firstErr := canonicalDarwinRoutingBrokerPACURL(left)
	second, secondErr := canonicalDarwinRoutingBrokerPACURL(right)
	return firstErr == nil && secondErr == nil &&
		strings.SplitN(first, "?", 2)[0] == strings.SplitN(second, "?", 2)[0]
}

func validateDarwinRoutingBrokerRequest(request darwinRoutingBrokerRequest) error {
	if request.SchemaVersion != darwinRoutingBrokerProtocolSchema {
		return errors.New("routing broker request schema is unsupported")
	}
	if err := validateDarwinRoutingBrokerSessionID(request.SessionID); err != nil {
		return err
	}
	switch request.Operation {
	case darwinRoutingBrokerAcquire:
		canonical, err := canonicalDarwinRoutingBrokerPACURL(request.PACURL)
		if err != nil {
			return err
		}
		if request.PACURL != canonical {
			return errors.New("routing broker PAC URL is not canonical")
		}
	case darwinRoutingBrokerPing, darwinRoutingBrokerRelease,
		darwinRoutingBrokerProbe, darwinRoutingBrokerRecover,
		darwinRoutingBrokerReadManagedDefaults:
		if request.PACURL != "" {
			return errors.New("routing broker keepalive request carries forbidden PAC data")
		}
	default:
		return errors.New("routing broker operation is unsupported")
	}
	return nil
}

func validateDarwinRoutingBrokerManagedDefaultsResponse(
	response darwinRoutingBrokerManagedDefaultsResponse,
) error {
	if response.SchemaVersion != darwinRoutingBrokerProtocolSchema {
		return errors.New("managed defaults response schema is unsupported")
	}
	switch response.Status {
	case "available":
		if response.Code != "" || response.Defaults == nil {
			return errors.New("available managed defaults response is incomplete")
		}
		defaults := response.Defaults
		if err := validateDarwinManagedPreferences(darwinManagedPreferences{
			tenantURL: defaults.TenantURL, appID: defaults.AppID,
			updateCheck: defaults.UpdateCheck,
		}); err != nil {
			return errors.New("managed defaults response contains invalid values")
		}
	case "absent":
		if response.Code != "" || response.Defaults != nil {
			return errors.New("absent managed defaults response contains forbidden data")
		}
	case "error":
		if !validDarwinManagedDefaultsErrorCode(response.Code) || response.Defaults != nil {
			return errors.New("managed defaults error response is invalid")
		}
	default:
		return errors.New("managed defaults response status is unsupported")
	}
	return nil
}

func validDarwinManagedDefaultsErrorCode(code string) bool {
	switch code {
	case "protocol_invalid", "peer_unauthorized", "managed_preferences_unavailable",
		"managed_preferences_invalid":
		return true
	default:
		return false
	}
}

func validateDarwinRoutingBrokerResponse(response darwinRoutingBrokerResponse) error {
	if response.SchemaVersion != darwinRoutingBrokerProtocolSchema {
		return errors.New("routing broker response schema is unsupported")
	}
	switch response.Status {
	case "active", "alive", "released", "ready", "recovered":
		if response.Code != "" {
			return errors.New("successful routing broker response contains an error code")
		}
	case "error":
		if !validDarwinRoutingBrokerErrorCode(response.Code) {
			return errors.New("routing broker response contains an invalid error code")
		}
	default:
		return errors.New("routing broker response status is unsupported")
	}
	return nil
}

func validDarwinRoutingBrokerErrorCode(code string) bool {
	if code == "" || len(code) > 64 {
		return false
	}
	for index, character := range code {
		if (character >= 'a' && character <= 'z') || (index > 0 && character >= '0' && character <= '9') ||
			(index > 0 && character == '_') {
			continue
		}
		return false
	}
	return true
}

func writeCanonicalDarwinRoutingBrokerFrame(writer io.Writer, value any) error {
	return writeCanonicalDarwinRoutingBrokerFrameBounded(
		writer, value, darwinRoutingBrokerFrameMaxBytes,
	)
}

func writeCanonicalDarwinRoutingBrokerManagedDefaultsFrame(writer io.Writer, value any) error {
	return writeCanonicalDarwinRoutingBrokerFrameBounded(
		writer, value, darwinManagedDefaultsFrameMaxBytes,
	)
}

func writeCanonicalDarwinRoutingBrokerFrameBounded(writer io.Writer, value any, maxBytes int) error {
	if maxBytes <= 0 {
		return errors.New("routing broker frame bound is invalid")
	}
	payload, err := json.Marshal(value)
	if err != nil {
		return fmt.Errorf("encode routing broker frame: %w", err)
	}
	if len(payload) == 0 || len(payload) > maxBytes {
		return errors.New("routing broker frame exceeds the bounded size")
	}
	var header [4]byte
	binary.BigEndian.PutUint32(header[:], uint32(len(payload)))
	if err := writeAllDarwinRoutingBroker(writer, header[:]); err != nil {
		return err
	}
	return writeAllDarwinRoutingBroker(writer, payload)
}

func writeAllDarwinRoutingBroker(writer io.Writer, payload []byte) error {
	for len(payload) > 0 {
		written, err := writer.Write(payload)
		if err != nil {
			return fmt.Errorf("write routing broker frame: %w", err)
		}
		if written <= 0 || written > len(payload) {
			return io.ErrShortWrite
		}
		payload = payload[written:]
	}
	return nil
}

func readCanonicalDarwinRoutingBrokerRequest(reader io.Reader) (darwinRoutingBrokerRequest, error) {
	var request darwinRoutingBrokerRequest
	payload, err := readDarwinRoutingBrokerFrame(reader)
	if err != nil {
		return request, err
	}
	if err := decodeCanonicalDarwinRoutingBrokerJSON(payload, &request); err != nil {
		return request, err
	}
	if err := validateDarwinRoutingBrokerRequest(request); err != nil {
		return request, err
	}
	return request, nil
}

func readCanonicalDarwinRoutingBrokerManagedDefaultsResponse(
	reader io.Reader,
) (darwinRoutingBrokerManagedDefaultsResponse, error) {
	var response darwinRoutingBrokerManagedDefaultsResponse
	payload, err := readDarwinRoutingBrokerFrameBounded(reader, darwinManagedDefaultsFrameMaxBytes)
	if err != nil {
		return response, err
	}
	if err := decodeCanonicalDarwinRoutingBrokerJSONBounded(
		payload, &response, darwinManagedDefaultsFrameMaxBytes,
	); err != nil {
		return response, err
	}
	if err := validateDarwinRoutingBrokerManagedDefaultsResponse(response); err != nil {
		return response, err
	}
	return response, nil
}

func readCanonicalDarwinRoutingBrokerResponse(reader io.Reader) (darwinRoutingBrokerResponse, error) {
	var response darwinRoutingBrokerResponse
	payload, err := readDarwinRoutingBrokerFrame(reader)
	if err != nil {
		return response, err
	}
	if err := decodeCanonicalDarwinRoutingBrokerJSON(payload, &response); err != nil {
		return response, err
	}
	if err := validateDarwinRoutingBrokerResponse(response); err != nil {
		return response, err
	}
	return response, nil
}

func readDarwinRoutingBrokerFrame(reader io.Reader) ([]byte, error) {
	return readDarwinRoutingBrokerFrameBounded(reader, darwinRoutingBrokerFrameMaxBytes)
}

func readDarwinRoutingBrokerFrameBounded(reader io.Reader, maxBytes uint32) ([]byte, error) {
	if maxBytes == 0 {
		return nil, errors.New("routing broker frame bound is invalid")
	}
	var header [4]byte
	if _, err := io.ReadFull(reader, header[:]); err != nil {
		return nil, fmt.Errorf("read routing broker frame header: %w", err)
	}
	size := binary.BigEndian.Uint32(header[:])
	if size == 0 || size > maxBytes {
		return nil, errors.New("routing broker frame length is outside the bounded range")
	}
	payload := make([]byte, int(size))
	if _, err := io.ReadFull(reader, payload); err != nil {
		return nil, fmt.Errorf("read routing broker frame payload: %w", err)
	}
	return payload, nil
}

func decodeCanonicalDarwinRoutingBrokerJSON(payload []byte, destination any) error {
	return decodeCanonicalDarwinRoutingBrokerJSONBounded(
		payload, destination, darwinRoutingBrokerFrameMaxBytes,
	)
}

func decodeCanonicalDarwinRoutingBrokerJSONBounded(payload []byte, destination any, maxBytes int) error {
	if maxBytes <= 0 || len(payload) == 0 || len(payload) > maxBytes {
		return errors.New("routing broker JSON is outside the bounded range")
	}
	decoder := json.NewDecoder(bytes.NewReader(payload))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(destination); err != nil {
		return fmt.Errorf("decode routing broker JSON: %w", err)
	}
	if err := ensureJSONEOF(decoder); err != nil {
		return fmt.Errorf("decode routing broker JSON: %w", err)
	}
	canonical, err := json.Marshal(destination)
	if err != nil {
		return fmt.Errorf("re-encode routing broker JSON: %w", err)
	}
	if !bytes.Equal(payload, canonical) {
		return errors.New("routing broker JSON is not in canonical struct form")
	}
	return nil
}
