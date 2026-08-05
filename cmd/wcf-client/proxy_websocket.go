package main

import (
	"bytes"
	"crypto/rand"
	"crypto/sha1"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	neturl "net/url"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
)

const (
	webSocketVersion             = "13"
	webSocketHandshakeGUID       = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
	maxWebSocketMessageBytes     = 4 * 1024 * 1024
	maxWebSocketMessageFragments = 1024

	webSocketCloseNormal        = 1000
	webSocketCloseProtocolError = 1002
	webSocketClosePolicy        = 1008
	webSocketCloseTooLarge      = 1009
)

type webSocketHandshakeError struct {
	Status  int
	Reason  string
	Model   string
	Verdict *BlockVerdict
}

func (e *webSocketHandshakeError) Error() string { return e.Reason }

// prepareEnforcedWebSocketUpgrade recognizes protocol-upgrade attempts made by
// an enrolled client. Only enrolled, policy-scope traffic is frame-inspected;
// unmanaged local development keeps the generic bidirectional relay.
//
// Compression is deliberately not transparent to content inspection. Removing
// the offer before dispatch means a conforming server returns uncompressed
// frames; an upstream that nevertheless negotiates an extension is rejected
// before its 101 response reaches the browser.
func (p *Proxy) prepareEnforcedWebSocketUpgrade(req *http.Request, inPolicyScope bool, snapshot *policyEvaluationSnapshot) (bool, error) {
	if req == nil || !webSocketUpgradeAttempt(req) || !inPolicyScope || p == nil || p.cfg == nil || !p.cfg.Snapshot().Enrolled() {
		return false, nil
	}
	if snapshot == nil {
		return false, &webSocketHandshakeError{
			Status: http.StatusServiceUnavailable,
			Reason: "WebSocket policy is unavailable; the enrolled connection was denied",
		}
	}
	if err := validateWebSocketClientHandshake(req); err != nil {
		return false, &webSocketHandshakeError{Status: http.StatusBadRequest, Reason: err.Error()}
	}
	req.Header.Del("Sec-WebSocket-Extensions")
	return true, nil
}

func webSocketUpgradeAttempt(req *http.Request) bool {
	if req == nil {
		return false
	}
	return strings.EqualFold(strings.TrimSpace(req.Header.Get("Upgrade")), "websocket") ||
		strings.TrimSpace(req.Header.Get("Sec-WebSocket-Key")) != "" ||
		strings.TrimSpace(req.Header.Get("Sec-WebSocket-Version")) != ""
}

func validateWebSocketClientHandshake(req *http.Request) error {
	if req.Method != http.MethodGet {
		return errors.New("invalid WebSocket handshake method")
	}
	if req.ProtoMajor != 1 || req.ProtoMinor < 1 {
		return errors.New("WebSocket requires HTTP/1.1")
	}
	upgradeValues := req.Header.Values("Upgrade")
	if !headerValuesContainToken(req.Header.Values("Connection"), "upgrade") ||
		len(upgradeValues) != 1 || !strings.EqualFold(strings.TrimSpace(upgradeValues[0]), "websocket") {
		return errors.New("incomplete WebSocket upgrade headers")
	}
	versions := req.Header.Values("Sec-WebSocket-Version")
	if len(versions) != 1 || strings.TrimSpace(versions[0]) != webSocketVersion {
		return errors.New("unsupported WebSocket version")
	}
	keys := req.Header.Values("Sec-WebSocket-Key")
	if len(keys) != 1 {
		return errors.New("invalid WebSocket key")
	}
	decoded, err := base64.StdEncoding.DecodeString(strings.TrimSpace(keys[0]))
	if err != nil || len(decoded) != 16 {
		return errors.New("invalid WebSocket key")
	}
	if req.ContentLength > 0 || len(req.TransferEncoding) > 0 {
		return errors.New("WebSocket handshake body is not supported")
	}
	if _, err := webSocketSubprotocolOffers(req.Header.Values("Sec-WebSocket-Protocol")); err != nil {
		return err
	}
	return nil
}

func validateWebSocketServerHandshake(resp *http.Response, req *http.Request) error {
	if resp == nil || req == nil {
		return errors.New("missing WebSocket handshake")
	}
	upgradeValues := resp.Header.Values("Upgrade")
	if resp.StatusCode != http.StatusSwitchingProtocols ||
		!headerValuesContainToken(resp.Header.Values("Connection"), "upgrade") ||
		len(upgradeValues) != 1 || !strings.EqualFold(strings.TrimSpace(upgradeValues[0]), "websocket") {
		return errors.New("upstream returned an incomplete WebSocket handshake")
	}
	if httpHeaderFieldPresent(resp.Header, "Sec-WebSocket-Extensions") {
		return errors.New("upstream negotiated an unsupported WebSocket extension")
	}
	wantAccept := webSocketAcceptValue(strings.TrimSpace(req.Header.Get("Sec-WebSocket-Key")))
	acceptValues := resp.Header.Values("Sec-WebSocket-Accept")
	if len(acceptValues) != 1 || strings.TrimSpace(acceptValues[0]) != wantAccept {
		return errors.New("upstream returned an invalid WebSocket accept value")
	}
	selectedValues := resp.Header.Values("Sec-WebSocket-Protocol")
	if len(selectedValues) > 1 {
		return errors.New("upstream selected multiple WebSocket subprotocols")
	}
	if len(selectedValues) == 1 {
		selected := strings.TrimSpace(selectedValues[0])
		if selected == "" || strings.Contains(selected, ",") || !validWebSocketToken(selected) {
			return errors.New("upstream selected an invalid WebSocket subprotocol")
		}
		offers, err := webSocketSubprotocolOffers(req.Header.Values("Sec-WebSocket-Protocol"))
		if err != nil {
			return err
		}
		if _, offered := offers[selected]; !offered {
			return errors.New("upstream selected an unoffered WebSocket subprotocol")
		}
	}
	return nil
}

func httpHeaderFieldPresent(header http.Header, name string) bool {
	for key := range header {
		if strings.EqualFold(key, name) {
			return true
		}
	}
	return false
}

func webSocketSubprotocolOffers(values []string) (map[string]struct{}, error) {
	offers := make(map[string]struct{})
	for _, value := range values {
		for _, candidate := range strings.Split(value, ",") {
			candidate = strings.TrimSpace(candidate)
			if !validWebSocketToken(candidate) {
				return nil, errors.New("invalid WebSocket subprotocol offer")
			}
			if _, duplicate := offers[candidate]; duplicate {
				return nil, errors.New("duplicate WebSocket subprotocol offer")
			}
			offers[candidate] = struct{}{}
		}
	}
	return offers, nil
}

func validWebSocketToken(value string) bool {
	if value == "" {
		return false
	}
	for index := 0; index < len(value); index++ {
		character := value[index]
		if character >= 'a' && character <= 'z' || character >= 'A' && character <= 'Z' ||
			character >= '0' && character <= '9' || strings.ContainsRune("!#$%&'*+-.^_`|~", rune(character)) {
			continue
		}
		return false
	}
	return true
}

func webSocketAcceptValue(key string) string {
	sum := sha1.Sum([]byte(key + webSocketHandshakeGUID))
	return base64.StdEncoding.EncodeToString(sum[:])
}

func (p *Proxy) recordWebSocketHandshakeFailure(host, provider, method, path string, failure error, snapshot *policyEvaluationSnapshot) RequestEntry {
	status := http.StatusBadRequest
	reason := "WebSocket handshake denied"
	var handshakeErr *webSocketHandshakeError
	if errors.As(failure, &handshakeErr) {
		status = handshakeErr.Status
		reason = handshakeErr.Reason
	} else if failure != nil {
		reason = failure.Error()
	}
	entry := RequestEntry{
		Timestamp: time.Now(), Host: host, Method: method, Path: path,
		Action: "blocked", Provider: provider, StatusCode: status, Verdict: "block",
		Detection: reason, RequestID: uuid.NewString(), Streaming: true,
	}
	if handshakeErr != nil {
		entry.Model = handshakeErr.Model
		if verdict := handshakeErr.Verdict; verdict != nil {
			entry.Detection = verdict.Label
			appendMatchedRule(&entry.MatchedRules, verdict.Rule)
			entry.PolicyVersion = verdict.PolicyVersion
			entry.BundleVersion = verdict.BundleVersion
			if verdict.EvidenceProof != nil {
				proof := *verdict.EvidenceProof
				entry.EvidenceProof = &proof
			}
		}
	}
	if snapshot != nil {
		verdict, policyVersion, bundleVersion := snapshot.EvaluateApplicationWithIdentity(host)
		if policyVersion == "" {
			policyVersion = snapshot.policyVersion
		}
		if bundleVersion == "" {
			bundleVersion = snapshot.bundleVersion
		}
		applyApplicationEvidence(&entry, applicationEvidenceWithIdentity(verdict, policyVersion, bundleVersion, snapshot.EvidenceProof(), snapshot.assignedRole))
	}
	p.stats.Blocked.Add(1)
	if provider != "" {
		p.providers.Track(host, provider, false)
		p.timeline.Record()
	}
	p.recordDashboardRequest(entry)
	p.reportUsageAsync(entry)
	return entry
}

type webSocketPolicySession struct {
	proxy          *Proxy
	host           string
	provider       string
	path           string
	fullURL        string
	requestHeaders map[string]string
	httpVersion    string
	tlsVersion     string
	tlsCipher      string
	remoteAddr     string
	model          string
	modelRequired  bool
}

func webSocketHandshakeModel(req *http.Request) (webSocketModelSelection, bool) {
	if req == nil || req.URL == nil {
		return webSocketModelSelection{}, false
	}
	required := strings.Contains(strings.ToLower(req.URL.Path), "/realtime")
	// Parse only a small query envelope and retain only the exact model key.
	// Arbitrary query parameters can contain credentials and are never copied to
	// Activity by the WebSocket path.
	if len(req.URL.RawQuery) == 0 {
		return webSocketModelSelection{valid: true}, required
	}
	if len(req.URL.RawQuery) > 4096 {
		return webSocketModelSelection{present: true, valid: false}, required
	}
	values, err := neturl.ParseQuery(req.URL.RawQuery)
	if err != nil {
		return webSocketModelSelection{present: true, valid: false}, required
	}
	models, present := values["model"]
	if !present {
		return webSocketModelSelection{valid: true}, required
	}
	if len(models) != 1 {
		return webSocketModelSelection{present: true, valid: false}, required
	}
	model := boundedWebSocketModel(models[0])
	return webSocketModelSelection{value: model, present: true, valid: model != ""}, required
}

func boundedWebSocketModel(value string) string {
	value = strings.TrimSpace(value)
	if value == "" || len(value) > 256 || !utf8.ValidString(value) {
		return ""
	}
	for _, character := range value {
		if character < 0x20 || character == 0x7f {
			return ""
		}
	}
	return value
}

type webSocketModelSelection struct {
	value   string
	present bool
	valid   bool
	commit  bool
}

func webSocketMessageModelSelection(payload []byte) webSocketModelSelection {
	object, valid, duplicate := decodeWebSocketObjectFields(payload, "model", "type", "session")
	if !valid {
		return webSocketModelSelection{}
	}
	if duplicate {
		return webSocketModelSelection{present: true, valid: false}
	}
	selection := webSocketModelSelection{valid: true}
	if raw, exists := object["model"]; exists {
		selection.present = true
		selection.value, selection.valid = decodeWebSocketModel(raw)
	}
	var eventType string
	if raw, exists := object["type"]; exists {
		if json.Unmarshal(raw, &eventType) != nil {
			return webSocketModelSelection{present: true, valid: false}
		}
	}
	if eventType != "session.update" {
		return selection
	}
	rawSession, exists := object["session"]
	if !exists {
		return selection
	}
	session, valid, duplicate := decodeWebSocketObjectFields(rawSession, "model")
	if !valid || duplicate {
		return webSocketModelSelection{present: true, valid: false}
	}
	rawModel, exists := session["model"]
	if !exists {
		return selection
	}
	nestedModel, nestedValid := decodeWebSocketModel(rawModel)
	if selection.present && (!selection.valid || !nestedValid || selection.value != nestedModel) {
		return webSocketModelSelection{present: true, valid: false}
	}
	return webSocketModelSelection{value: nestedModel, present: true, valid: nestedValid, commit: nestedValid}
}

// decodeWebSocketObjectFields parses an object without map last-write-wins
// semantics. Duplicate policy-relevant fields are rejected so the proxy and
// upstream cannot disagree about which selector or event type is authoritative.
func decodeWebSocketObjectFields(payload []byte, relevantFields ...string) (map[string]json.RawMessage, bool, bool) {
	relevant := make(map[string]struct{}, len(relevantFields))
	for _, field := range relevantFields {
		relevant[field] = struct{}{}
	}
	fields := make(map[string]json.RawMessage, len(relevantFields))
	decoder := json.NewDecoder(bytes.NewReader(payload))
	token, err := decoder.Token()
	if err != nil {
		return nil, false, false
	}
	delimiter, ok := token.(json.Delim)
	if !ok || delimiter != '{' {
		return nil, false, false
	}
	duplicate := false
	for decoder.More() {
		token, err = decoder.Token()
		if err != nil {
			return nil, false, duplicate
		}
		name, ok := token.(string)
		if !ok {
			return nil, false, duplicate
		}
		var value json.RawMessage
		if err := decoder.Decode(&value); err != nil {
			return nil, false, duplicate
		}
		if _, retain := relevant[name]; !retain {
			continue
		}
		if _, exists := fields[name]; exists {
			duplicate = true
			continue
		}
		fields[name] = append(json.RawMessage(nil), value...)
	}
	if token, err = decoder.Token(); err != nil || token != json.Delim('}') {
		return nil, false, duplicate
	}
	if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return nil, false, duplicate
	}
	return fields, true, duplicate
}

func decodeWebSocketModel(raw json.RawMessage) (string, bool) {
	var model string
	if json.Unmarshal(raw, &model) != nil {
		return "", false
	}
	model = boundedWebSocketModel(model)
	return model, model != ""
}

type webSocketContentInspection uint8

const (
	webSocketContentSkip webSocketContentInspection = iota
	webSocketContentInspect
	webSocketContentUnavailable
)

func classifyWebSocketContentInspection(path string, payload []byte) webSocketContentInspection {
	lowerPath := strings.ToLower(strings.TrimSpace(path))
	var event struct {
		Type string `json:"type"`
	}
	_ = json.Unmarshal(payload, &event)
	if strings.Contains(lowerPath, "/realtime") {
		if event.Type == "response.create" {
			return webSocketContentInspect
		}
		return webSocketContentSkip
	}
	switch event.Type {
	case "session.update", "input_audio_buffer.append", "input_audio_buffer.commit", "input_audio_buffer.clear",
		"conversation.item.create", "conversation.item.delete", "conversation.item.truncate",
		"response.cancel", "heartbeat", "ping", "pong":
		return webSocketContentSkip
	}
	if extractUserPrompt(payload) != "" || extractQuotaPrompt(payload) != "" {
		return webSocketContentInspect
	}
	if isRoleQuotaRequest(http.MethodPost, path, payload) {
		return webSocketContentInspect
	}
	// Grok carries conversation traffic on this upgraded endpoint. Known
	// control events are excluded above, but malformed or otherwise unknown
	// data frames cannot be silently treated as telemetry: doing so would let
	// an uninspectable generation bypass managed rules. Surface explicit
	// unavailable-inspection evidence and honor the signed fail-open posture.
	if strings.Contains(lowerPath, "/ws/mgw") {
		return webSocketContentUnavailable
	}
	return webSocketContentSkip
}

func safeWebSocketActivityURL(req *http.Request, fallbackScheme, host string) string {
	if req == nil || req.URL == nil {
		return fallbackScheme + "://" + host + "/"
	}
	scheme := req.URL.Scheme
	if scheme == "" {
		scheme = fallbackScheme
	}
	path := req.URL.EscapedPath()
	if path == "" {
		path = "/"
	}
	return scheme + "://" + host + path
}

func safeWebSocketActivityHeaders(headers map[string]string) map[string]string {
	if len(headers) == 0 {
		return headers
	}
	for key := range headers {
		if strings.EqualFold(key, "Sec-WebSocket-Protocol") {
			delete(headers, key)
		}
	}
	return headers
}

type lockedWebSocketWriter struct {
	mu sync.Mutex
	w  io.Writer
}

type deferredWebSocketCloseWriter struct {
	mu    sync.Mutex
	frame []byte
}

func (w *deferredWebSocketCloseWriter) Write(frame []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if len(w.frame) == 0 {
		w.frame = append([]byte(nil), frame...)
	}
	return len(frame), nil
}

func (w *deferredWebSocketCloseWriter) Frame() []byte {
	w.mu.Lock()
	defer w.mu.Unlock()
	return append([]byte(nil), w.frame...)
}

func (w *lockedWebSocketWriter) Write(payload []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.w.Write(payload)
}

type webSocketFrame struct {
	fin     bool
	opcode  byte
	payload []byte
}

type webSocketFrameError struct {
	Code   uint16
	Reason string
}

func (e *webSocketFrameError) Error() string { return e.Reason }

type webSocketMessageDecision struct {
	entry        RequestEntry
	payload      []byte
	blocked      bool
	quotaLease   *roleQuotaLease
	quotaActive  bool
	sessionModel string
	commitModel  bool
}

// relayEnforcedWebSocket is full duplex, but only the server-to-client half is
// opaque. Client data is parsed into complete messages and held until policy
// permits it. Thus no fragment from a later-blocked message can leak upstream.
func relayEnforcedWebSocket(client io.ReadWriteCloser, clientReader io.Reader, upstream io.ReadWriteCloser, session *webSocketPolicySession) protocolSwitchRelayResult {
	clientWriter := &lockedWebSocketWriter{w: client}
	deferredClose := &deferredWebSocketCloseWriter{}
	results := make(chan protocolSwitchCopyResult, 2)
	go func() {
		written, err := relayWebSocketClientFrames(clientReader, upstream, deferredClose, session)
		results <- protocolSwitchCopyResult{direction: "client_to_upstream", written: written, err: err}
	}()
	go func() {
		written, err := relayWebSocketServerFrames(upstream, clientWriter)
		results <- protocolSwitchCopyResult{direction: "upstream_to_client", written: written, err: err}
	}()

	first := <-results
	var second protocolSwitchCopyResult
	if first.direction == "client_to_upstream" && len(deferredClose.Frame()) > 0 {
		// Stop the only normal client writer first. Server frames are buffered
		// whole before their single write, so the policy/protocol close below
		// cannot be inserted into the middle of an upstream frame.
		_ = upstream.Close()
		second = <-results
		_, _ = clientWriter.Write(deferredClose.Frame())
		_ = client.Close()
	} else {
		_ = client.Close()
		_ = upstream.Close()
		second = <-results
	}

	result := protocolSwitchRelayResult{}
	for _, copied := range []protocolSwitchCopyResult{first, second} {
		switch copied.direction {
		case "client_to_upstream":
			result.ClientToUpstream = copied.written
		case "upstream_to_client":
			result.UpstreamToClient = copied.written
		}
	}
	if !expectedProtocolSwitchEnd(first.err) {
		result.Err = fmt.Errorf("%s relay: %w", first.direction, first.err)
	}
	return result
}

func relayWebSocketServerFrames(reader io.Reader, client io.Writer) (int64, error) {
	var (
		messageOpcode byte
		messageBytes  int
		fragments     int
		textPayload   []byte
		written       int64
	)
	for {
		frame, err := readWebSocketServerFrame(reader)
		if err != nil {
			var frameErr *webSocketFrameError
			if errors.As(err, &frameErr) {
				if closeFrame, closeErr := encodeWebSocketFrame(true, 0x8, webSocketClosePayload(frameErr.Code, frameErr.Reason), false); closeErr == nil {
					n, _ := client.Write(closeFrame)
					written += int64(n)
				}
			}
			return written, err
		}

		switch frame.opcode {
		case 0x8, 0x9, 0xA:
			// Control frames may be interleaved with a fragmented data message.
		case 0x1, 0x2:
			if messageOpcode != 0 {
				return webSocketServerProtocolFailure(client, written, webSocketCloseProtocolError, "upstream started a new WebSocket message before completing the fragmented message")
			}
			messageOpcode = frame.opcode
			messageBytes = len(frame.payload)
			fragments = 1
			if frame.opcode == 0x1 {
				textPayload = append(textPayload[:0], frame.payload...)
			}
			if frame.fin {
				if frame.opcode == 0x1 && !utf8.Valid(textPayload) {
					return webSocketServerProtocolFailure(client, written, webSocketCloseProtocolError, "upstream WebSocket text message is not valid UTF-8")
				}
				messageOpcode, messageBytes, fragments, textPayload = 0, 0, 0, nil
			}
		case 0x0:
			if messageOpcode == 0 {
				return webSocketServerProtocolFailure(client, written, webSocketCloseProtocolError, "upstream sent an unexpected WebSocket continuation frame")
			}
			fragments++
			if fragments > maxWebSocketMessageFragments {
				return webSocketServerProtocolFailure(client, written, webSocketCloseTooLarge, "upstream WebSocket message has too many fragments")
			}
			if len(frame.payload) > maxWebSocketMessageBytes-messageBytes {
				return webSocketServerProtocolFailure(client, written, webSocketCloseTooLarge, "upstream WebSocket message exceeds 4 MiB")
			}
			messageBytes += len(frame.payload)
			if messageOpcode == 0x1 {
				textPayload = append(textPayload, frame.payload...)
			}
			if frame.fin {
				if messageOpcode == 0x1 && !utf8.Valid(textPayload) {
					return webSocketServerProtocolFailure(client, written, webSocketCloseProtocolError, "upstream WebSocket text message is not valid UTF-8")
				}
				messageOpcode, messageBytes, fragments, textPayload = 0, 0, 0, nil
			}
		}

		encoded, err := encodeWebSocketFrame(frame.fin, frame.opcode, frame.payload, false)
		if err != nil {
			return written, err
		}
		n, err := client.Write(encoded)
		written += int64(n)
		if err != nil {
			return written, err
		}
		if n != len(encoded) {
			return written, io.ErrShortWrite
		}
		if frame.opcode == 0x8 {
			return written, nil
		}
	}
}

func webSocketServerProtocolFailure(client io.Writer, written int64, code uint16, reason string) (int64, error) {
	frameErr := &webSocketFrameError{Code: code, Reason: reason}
	closeFrame, err := encodeWebSocketFrame(true, 0x8, webSocketClosePayload(code, reason), false)
	if err == nil {
		n, _ := client.Write(closeFrame)
		written += int64(n)
	}
	return written, frameErr
}

func webSocketClosePayload(code uint16, reason string) []byte {
	reason = closeReason(reason)
	payload := make([]byte, 2, 2+len(reason))
	binary.BigEndian.PutUint16(payload, code)
	return append(payload, reason...)
}

func readWebSocketServerFrame(reader io.Reader) (webSocketFrame, error) {
	var header [2]byte
	if _, err := io.ReadFull(reader, header[:]); err != nil {
		return webSocketFrame{}, err
	}
	if header[0]&0x70 != 0 {
		return webSocketFrame{}, &webSocketFrameError{Code: webSocketCloseProtocolError, Reason: "upstream WebSocket RSV bits require an unsupported extension"}
	}
	opcode := header[0] & 0x0f
	if opcode != 0x0 && opcode != 0x1 && opcode != 0x2 && opcode != 0x8 && opcode != 0x9 && opcode != 0xA {
		return webSocketFrame{}, &webSocketFrameError{Code: webSocketCloseProtocolError, Reason: "unsupported upstream WebSocket opcode"}
	}
	if header[1]&0x80 != 0 {
		return webSocketFrame{}, &webSocketFrameError{Code: webSocketCloseProtocolError, Reason: "upstream WebSocket frame is masked"}
	}
	lengthCode := header[1] & 0x7f
	length := uint64(lengthCode)
	switch lengthCode {
	case 126:
		var extended [2]byte
		if _, err := io.ReadFull(reader, extended[:]); err != nil {
			return webSocketFrame{}, err
		}
		length = uint64(binary.BigEndian.Uint16(extended[:]))
		if length < 126 {
			return webSocketFrame{}, &webSocketFrameError{Code: webSocketCloseProtocolError, Reason: "non-minimal upstream WebSocket frame length"}
		}
	case 127:
		var extended [8]byte
		if _, err := io.ReadFull(reader, extended[:]); err != nil {
			return webSocketFrame{}, err
		}
		length = binary.BigEndian.Uint64(extended[:])
		if extended[0]&0x80 != 0 || length <= 65535 {
			return webSocketFrame{}, &webSocketFrameError{Code: webSocketCloseProtocolError, Reason: "invalid upstream WebSocket frame length"}
		}
	}
	control := opcode&0x08 != 0
	if control && (header[0]&0x80 == 0 || length > 125) {
		return webSocketFrame{}, &webSocketFrameError{Code: webSocketCloseProtocolError, Reason: "invalid upstream WebSocket control frame"}
	}
	if length > maxWebSocketMessageBytes {
		return webSocketFrame{}, &webSocketFrameError{Code: webSocketCloseTooLarge, Reason: "upstream WebSocket frame exceeds 4 MiB"}
	}
	payload := make([]byte, int(length))
	if _, err := io.ReadFull(reader, payload); err != nil {
		return webSocketFrame{}, err
	}
	if opcode == 0x8 {
		if err := validateWebSocketClosePayload(payload); err != nil {
			return webSocketFrame{}, err
		}
	}
	return webSocketFrame{fin: header[0]&0x80 != 0, opcode: opcode, payload: payload}, nil
}

func relayHTTPEnforcedWebSocketResponse(w http.ResponseWriter, resp *http.Response, session *webSocketPolicySession) protocolSwitchRelayResult {
	upstream, ok := resp.Body.(io.ReadWriteCloser)
	if !ok {
		_ = resp.Body.Close()
		return protocolSwitchRelayResult{Err: errors.New("WebSocket response body is not writable")}
	}
	hijacker, ok := w.(http.Hijacker)
	if !ok {
		_ = upstream.Close()
		return protocolSwitchRelayResult{Err: errors.New("WebSocket client does not support hijacking")}
	}
	client, buffered, err := hijacker.Hijack()
	if err != nil {
		_ = upstream.Close()
		return protocolSwitchRelayResult{Err: fmt.Errorf("hijack WebSocket client: %w", err)}
	}
	if err := writeProtocolSwitchResponse(buffered, resp); err != nil {
		_ = client.Close()
		_ = upstream.Close()
		return protocolSwitchRelayResult{Err: fmt.Errorf("write WebSocket response: %w", err)}
	}
	if err := buffered.Flush(); err != nil {
		_ = client.Close()
		_ = upstream.Close()
		return protocolSwitchRelayResult{Err: fmt.Errorf("flush WebSocket response: %w", err)}
	}
	return relayEnforcedWebSocket(client, buffered.Reader, upstream, session)
}

func relayMITMEnforcedWebSocketResponse(client io.ReadWriteCloser, clientReader io.Reader, resp *http.Response, session *webSocketPolicySession) protocolSwitchRelayResult {
	upstream, ok := resp.Body.(io.ReadWriteCloser)
	if !ok {
		_ = resp.Body.Close()
		return protocolSwitchRelayResult{Err: errors.New("WebSocket response body is not writable")}
	}
	if err := writeProtocolSwitchResponse(client, resp); err != nil {
		_ = upstream.Close()
		return protocolSwitchRelayResult{Err: fmt.Errorf("write WebSocket response: %w", err)}
	}
	return relayEnforcedWebSocket(client, clientReader, upstream, session)
}

func relayWebSocketClientFrames(reader io.Reader, upstream io.Writer, client io.Writer, session *webSocketPolicySession) (int64, error) {
	var (
		messageOpcode byte
		message       []byte
		fragments     int
		written       int64
		closing       bool
	)
	for {
		frame, err := readWebSocketClientFrame(reader)
		if err != nil {
			if errors.Is(err, io.EOF) || errors.Is(err, io.ErrClosedPipe) {
				return written, err
			}
			var frameErr *webSocketFrameError
			if errors.As(err, &frameErr) {
				session.recordProtocolFailure(frameErr.Code, frameErr.Reason)
				_ = writeWebSocketClose(client, frameErr.Code, frameErr.Reason, false)
				return written, nil
			}
			return written, err
		}

		if closing {
			if frame.opcode != 0x8 {
				reason := "data received after WebSocket close"
				session.recordProtocolFailure(webSocketCloseProtocolError, reason)
				_ = writeWebSocketClose(client, webSocketCloseProtocolError, reason, false)
			}
			return written, nil
		}

		switch frame.opcode {
		case 0x8: // close
			encoded, encodeErr := encodeWebSocketFrame(true, 0x8, frame.payload, true)
			if encodeErr != nil {
				return written, encodeErr
			}
			n, writeErr := upstream.Write(encoded)
			written += int64(n)
			if writeErr != nil {
				return written, writeErr
			}
			if n != len(encoded) {
				return written, io.ErrShortWrite
			}
			closing = true
		case 0x9, 0xA: // ping, pong
			encoded, encodeErr := encodeWebSocketFrame(true, frame.opcode, frame.payload, true)
			if encodeErr != nil {
				return written, encodeErr
			}
			n, writeErr := upstream.Write(encoded)
			written += int64(n)
			if writeErr != nil {
				return written, writeErr
			}
			if n != len(encoded) {
				return written, io.ErrShortWrite
			}
		case 0x1, 0x2:
			if messageOpcode != 0 {
				reason := "new WebSocket message before fragmented message completed"
				session.recordProtocolFailure(webSocketCloseProtocolError, reason)
				_ = writeWebSocketClose(client, webSocketCloseProtocolError, reason, false)
				return written, nil
			}
			messageOpcode = frame.opcode
			message = append(message[:0], frame.payload...)
			fragments = 1
			if frame.fin {
				messageWritten, stop, relayErr := relayApprovedWebSocketMessage(upstream, client, session, messageOpcode, message)
				written += messageWritten
				messageOpcode, message, fragments = 0, nil, 0
				if relayErr != nil || stop {
					return written, relayErr
				}
			}
		case 0x0:
			if messageOpcode == 0 {
				reason := "unexpected WebSocket continuation frame"
				session.recordProtocolFailure(webSocketCloseProtocolError, reason)
				_ = writeWebSocketClose(client, webSocketCloseProtocolError, reason, false)
				return written, nil
			}
			fragments++
			if fragments > maxWebSocketMessageFragments {
				reason := "WebSocket message has too many fragments"
				session.recordProtocolFailure(webSocketCloseTooLarge, reason)
				_ = writeWebSocketClose(client, webSocketCloseTooLarge, reason, false)
				return written, nil
			}
			if len(frame.payload) > maxWebSocketMessageBytes-len(message) {
				reason := "WebSocket message exceeds 4 MiB"
				session.recordProtocolFailure(webSocketCloseTooLarge, reason)
				_ = writeWebSocketClose(client, webSocketCloseTooLarge, reason, false)
				return written, nil
			}
			message = append(message, frame.payload...)
			if frame.fin {
				messageWritten, stop, relayErr := relayApprovedWebSocketMessage(upstream, client, session, messageOpcode, message)
				written += messageWritten
				messageOpcode, message, fragments = 0, nil, 0
				if relayErr != nil || stop {
					return written, relayErr
				}
			}
		}
	}
}

func relayApprovedWebSocketMessage(upstream io.Writer, client io.Writer, session *webSocketPolicySession, opcode byte, payload []byte) (int64, bool, error) {
	if opcode == 0x1 && !utf8.Valid(payload) {
		reason := "WebSocket text message is not valid UTF-8"
		session.recordProtocolFailure(webSocketCloseProtocolError, reason)
		_ = writeWebSocketClose(client, webSocketCloseProtocolError, reason, false)
		return 0, true, nil
	}
	decision := session.evaluateMessage(opcode, payload)
	if decision.blocked {
		session.finishMessage(decision, false, nil)
		_ = writeWebSocketClose(client, webSocketClosePolicy, closeReason(decision.entry.Detection), false)
		return 0, true, nil
	}
	forwardPayload := payload
	if decision.payload != nil {
		forwardPayload = decision.payload
	}
	encoded, err := encodeWebSocketFrame(true, opcode, forwardPayload, true)
	if err != nil {
		session.finishMessage(decision, false, err)
		return 0, true, err
	}
	n, writeErr := upstream.Write(encoded)
	if writeErr == nil && n != len(encoded) {
		writeErr = io.ErrShortWrite
	}
	session.finishMessage(decision, n == len(encoded), writeErr)
	if writeErr == nil && n == len(encoded) && decision.commitModel {
		session.model = decision.sessionModel
	}
	if writeErr != nil {
		return int64(n), true, writeErr
	}
	return int64(n), false, nil
}

func readWebSocketClientFrame(reader io.Reader) (webSocketFrame, error) {
	var header [2]byte
	if _, err := io.ReadFull(reader, header[:]); err != nil {
		return webSocketFrame{}, err
	}
	fin := header[0]&0x80 != 0
	if header[0]&0x70 != 0 {
		return webSocketFrame{}, &webSocketFrameError{Code: webSocketCloseProtocolError, Reason: "WebSocket RSV bits require an unsupported extension"}
	}
	opcode := header[0] & 0x0f
	if opcode != 0x0 && opcode != 0x1 && opcode != 0x2 && opcode != 0x8 && opcode != 0x9 && opcode != 0xA {
		return webSocketFrame{}, &webSocketFrameError{Code: webSocketCloseProtocolError, Reason: "unsupported WebSocket opcode"}
	}
	if header[1]&0x80 == 0 {
		return webSocketFrame{}, &webSocketFrameError{Code: webSocketCloseProtocolError, Reason: "client WebSocket frame is not masked"}
	}
	lengthCode := header[1] & 0x7f
	length := uint64(lengthCode)
	switch lengthCode {
	case 126:
		var extended [2]byte
		if _, err := io.ReadFull(reader, extended[:]); err != nil {
			return webSocketFrame{}, err
		}
		length = uint64(binary.BigEndian.Uint16(extended[:]))
		if length < 126 {
			return webSocketFrame{}, &webSocketFrameError{Code: webSocketCloseProtocolError, Reason: "non-minimal WebSocket frame length"}
		}
	case 127:
		var extended [8]byte
		if _, err := io.ReadFull(reader, extended[:]); err != nil {
			return webSocketFrame{}, err
		}
		length = binary.BigEndian.Uint64(extended[:])
		if extended[0]&0x80 != 0 || length <= 65535 {
			return webSocketFrame{}, &webSocketFrameError{Code: webSocketCloseProtocolError, Reason: "invalid WebSocket frame length"}
		}
	}
	control := opcode&0x08 != 0
	if control && (!fin || length > 125) {
		return webSocketFrame{}, &webSocketFrameError{Code: webSocketCloseProtocolError, Reason: "invalid fragmented or oversized WebSocket control frame"}
	}
	if !control && length > maxWebSocketMessageBytes {
		return webSocketFrame{}, &webSocketFrameError{Code: webSocketCloseTooLarge, Reason: "WebSocket message exceeds 4 MiB"}
	}
	var mask [4]byte
	if _, err := io.ReadFull(reader, mask[:]); err != nil {
		return webSocketFrame{}, err
	}
	payload := make([]byte, int(length))
	if _, err := io.ReadFull(reader, payload); err != nil {
		return webSocketFrame{}, err
	}
	for index := range payload {
		payload[index] ^= mask[index%len(mask)]
	}
	if opcode == 0x8 {
		if err := validateWebSocketClosePayload(payload); err != nil {
			return webSocketFrame{}, err
		}
	}
	return webSocketFrame{fin: fin, opcode: opcode, payload: payload}, nil
}

func validateWebSocketClosePayload(payload []byte) error {
	if len(payload) == 1 {
		return &webSocketFrameError{Code: webSocketCloseProtocolError, Reason: "invalid WebSocket close payload"}
	}
	if len(payload) == 0 {
		return nil
	}
	code := binary.BigEndian.Uint16(payload[:2])
	if !validWebSocketCloseCode(code) {
		return &webSocketFrameError{Code: webSocketCloseProtocolError, Reason: "invalid WebSocket close code"}
	}
	if !utf8.Valid(payload[2:]) {
		return &webSocketFrameError{Code: webSocketCloseProtocolError, Reason: "invalid WebSocket close reason"}
	}
	return nil
}

func validWebSocketCloseCode(code uint16) bool {
	if code >= 3000 && code <= 4999 {
		return true
	}
	switch code {
	case 1000, 1001, 1002, 1003, 1007, 1008, 1009, 1010, 1011, 1012, 1013, 1014:
		return true
	default:
		return false
	}
}

func encodeWebSocketFrame(fin bool, opcode byte, payload []byte, masked bool) ([]byte, error) {
	if len(payload) > maxWebSocketMessageBytes {
		return nil, errors.New("WebSocket frame payload exceeds 4 MiB")
	}
	first := opcode
	if fin {
		first |= 0x80
	}
	frame := make([]byte, 0, len(payload)+14)
	frame = append(frame, first)
	maskBit := byte(0)
	if masked {
		maskBit = 0x80
	}
	switch {
	case len(payload) < 126:
		frame = append(frame, maskBit|byte(len(payload)))
	case len(payload) <= 65535:
		frame = append(frame, maskBit|126, 0, 0)
		binary.BigEndian.PutUint16(frame[len(frame)-2:], uint16(len(payload)))
	default:
		frame = append(frame, maskBit|127, 0, 0, 0, 0, 0, 0, 0, 0)
		binary.BigEndian.PutUint64(frame[len(frame)-8:], uint64(len(payload)))
	}
	if !masked {
		return append(frame, payload...), nil
	}
	var mask [4]byte
	if _, err := io.ReadFull(rand.Reader, mask[:]); err != nil {
		return nil, fmt.Errorf("generate WebSocket mask: %w", err)
	}
	frame = append(frame, mask[:]...)
	for index, value := range payload {
		frame = append(frame, value^mask[index%len(mask)])
	}
	return frame, nil
}

func writeWebSocketClose(writer io.Writer, code uint16, reason string, masked bool) error {
	reason = closeReason(reason)
	payload := make([]byte, 2, 2+len(reason))
	binary.BigEndian.PutUint16(payload, code)
	payload = append(payload, reason...)
	frame, err := encodeWebSocketFrame(true, 0x8, payload, masked)
	if err != nil {
		return err
	}
	n, err := writer.Write(frame)
	if err != nil {
		return err
	}
	if n != len(frame) {
		return io.ErrShortWrite
	}
	return nil
}

func closeReason(reason string) string {
	reason = strings.TrimSpace(reason)
	if reason == "" {
		return "connection denied by policy"
	}
	const maxReasonBytes = 123
	if len(reason) <= maxReasonBytes {
		return reason
	}
	reason = reason[:maxReasonBytes]
	for !utf8.ValidString(reason) {
		reason = reason[:len(reason)-1]
	}
	return reason
}

func (session *webSocketPolicySession) evaluateMessage(opcode byte, payload []byte) webSocketMessageDecision {
	start := time.Now()
	modelSelection := webSocketMessageModelSelection(payload)
	messageModel := modelSelection.value
	if !modelSelection.present {
		messageModel = session.model
	}
	entry := RequestEntry{
		Timestamp: start, Host: session.host, Method: "WEBSOCKET", Path: session.path,
		Action: "pending", Provider: session.provider, StatusCode: http.StatusSwitchingProtocols,
		RequestID: uuid.NewString(), Model: messageModel, RequestBody: capturedBodyString(payload),
		Streaming: true, UserPrompt: extractUserPrompt(payload), FullURL: session.fullURL,
		RequestHeaders: session.requestHeaders, HTTPVersion: session.httpVersion,
		TLSVersion: session.tlsVersion, TLSCipher: session.tlsCipher, RemoteAddr: session.remoteAddr,
		ReqBodySize: int64(len(payload)),
	}
	entry.IsConversation = isConversationPath(session.path) && entry.UserPrompt != ""
	snapshot := session.proxy.currentPolicyEvaluation(true)
	if snapshot == nil {
		entry.Action = "blocked"
		entry.StatusCode = http.StatusServiceUnavailable
		entry.Verdict = "block"
		entry.Detection = "WebSocket policy became unavailable"
		return webSocketMessageDecision{entry: entry, blocked: true}
	}

	applicationVerdict, policyVersion, bundleVersion := snapshot.EvaluateApplicationWithIdentity(session.host)
	if policyVersion == "" {
		policyVersion = snapshot.policyVersion
	}
	if bundleVersion == "" {
		bundleVersion = snapshot.bundleVersion
	}
	appEvidence := applicationEvidenceWithIdentity(applicationVerdict, policyVersion, bundleVersion, snapshot.EvidenceProof(), snapshot.assignedRole)
	entry.PolicyVersion = policyVersion
	entry.BundleVersion = bundleVersion
	entry.EvidenceProof = snapshot.EvidenceProof()
	applyApplicationEvidence(&entry, appEvidence)
	if applicationVerdict != nil {
		if applicationVerdict.Blocked {
			appendMatchedRule(&entry.MatchedRules, applicationVerdict.Rule)
			entry.Action = "blocked"
			entry.StatusCode = http.StatusForbidden
			entry.Verdict = "block"
			entry.Detection = applicationVerdict.Label
			return webSocketMessageDecision{entry: entry, blocked: true}
		}
		recordObservedPolicy(applicationVerdict, &entry.Verdict, &entry.Detection, &entry.MatchedRules)
	}
	if modelSelection.present && !modelSelection.valid {
		entry.Action = "blocked"
		entry.StatusCode = http.StatusForbidden
		entry.Verdict = "block"
		entry.Detection = "Invalid or unsupported WebSocket model selector"
		entry.Model = ""
		return webSocketMessageDecision{entry: entry, blocked: true}
	}

	providerPath := session.path
	contentInspection := classifyWebSocketContentInspection(session.path, payload)
	inspectPromptContent := contentInspection == webSocketContentInspect
	if session.modelRequired && inspectPromptContent {
		// Realtime sessions are generation sessions even though their endpoint
		// does not use the conventional /responses suffix. Treat only generation
		// events as such so setup/control events can precede model selection while
		// a model-less generation still fails closed.
		providerPath = "/v1/responses"
	}
	if verdict := snapshot.EvaluateProvider(session.host, session.provider, entry.Model, providerPath); verdict != nil {
		if verdict.Blocked {
			appendMatchedRule(&entry.MatchedRules, verdict.Rule)
			entry.Action = "blocked"
			entry.StatusCode = http.StatusForbidden
			entry.Verdict = "block"
			entry.Detection = verdict.Label
			return webSocketMessageDecision{entry: entry, blocked: true}
		}
		recordObservedPolicy(verdict, &entry.Verdict, &entry.Detection, &entry.MatchedRules)
	}

	if inspectPromptContent {
		if verdict := recordRuntimeRuleVerdicts(
			snapshot.EvaluateRuntimeRules(session.host, string(payload)),
			&entry.Verdict, &entry.Detection, &entry.MatchedRules, &entry.RuleOutcomes, &entry.PolicyVersion,
		); verdict != nil {
			entry.Action = "blocked"
			entry.StatusCode = http.StatusForbidden
			entry.Verdict = "block"
			if entry.Detection == "" {
				entry.Detection = verdict.Label
			}
			return webSocketMessageDecision{entry: entry, blocked: true}
		}
		// A signed managed PII outcome is authoritative for this frame.
		// Legacy role DLP must not escalate its Monitor action to Block.
		if !hasManagedPIIRuleOutcome(entry.RuleOutcomes) {
			if verdict := snapshot.EvaluateRequestContent(session.host, string(payload)); verdict != nil {
				if verdict.Blocked {
					appendMatchedRule(&entry.MatchedRules, verdict.Rule)
					entry.Action = "blocked"
					entry.StatusCode = http.StatusForbidden
					entry.Verdict = "block"
					entry.Detection = verdict.Label
					if verdict.Redact != "" {
						entry.Detection += " (" + verdict.Redact + ")"
					}
					return webSocketMessageDecision{entry: entry, blocked: true}
				}
				recordObservedPolicy(verdict, &entry.Verdict, &entry.Detection, &entry.MatchedRules)
			}
		}
		redaction, err := snapshot.RedactRequestContent(session.host, payload)
		if err != nil {
			entry.Action = "blocked"
			entry.StatusCode = http.StatusForbidden
			entry.Verdict = "block"
			entry.Detection = "Sensitive content could not be safely redacted"
			return webSocketMessageDecision{entry: entry, blocked: true}
		}
		if redaction != nil {
			payload = redaction.Body
			entry.RequestBody = capturedBodyString(payload)
			entry.UserPrompt = extractUserPrompt(payload)
			entry.ReqBodySize = int64(len(payload))
			entry.IsConversation = isConversationPath(session.path) && entry.UserPrompt != ""
			appendMatchedRule(&entry.MatchedRules, redaction.Rule)
			applyClientRedaction(&entry, redaction)
		}
	} else if contentInspection == webSocketContentUnavailable {
		if verdict := recordRuntimeRuleVerdicts(
			runtimeRuleInspectionUnavailable(snapshot.failOpen, snapshot.policyVersion, snapshot.bundleVersion),
			&entry.Verdict, &entry.Detection, &entry.MatchedRules, &entry.RuleOutcomes, &entry.PolicyVersion,
		); verdict != nil {
			entry.Action = "blocked"
			entry.StatusCode = http.StatusServiceUnavailable
			entry.Verdict = "block"
			if entry.Detection == "" {
				entry.Detection = verdict.Label
			}
			return webSocketMessageDecision{entry: entry, blocked: true}
		}
	}

	decision := webSocketMessageDecision{
		entry: entry, payload: payload, sessionModel: modelSelection.value, commitModel: modelSelection.commit,
	}
	if session.proxy.isRoleQuotaDestination(session.host) && inspectPromptContent {
		quota := snapshot.EffectiveRoleQuota()
		if quota.active() {
			decision.quotaActive = true
			decision.entry.QuotaRole = quota.Role
			lease, block := session.proxy.quota.AdmitRequest(session.proxy.cfg.Snapshot(), quota, time.Now(), decision.payload)
			if block != nil {
				verdict := block.Verdict
				decision.entry.Action = "blocked"
				decision.entry.StatusCode = block.StatusCode
				decision.entry.Verdict = "block"
				decision.entry.Detection = verdict.Reason
				applyRoleQuotaBlockEvidence(&decision.entry, quota, block)
				decision.blocked = true
				return decision
			}
			decision.quotaLease = lease
		}
	}
	return decision
}

func (session *webSocketPolicySession) finishMessage(decision webSocketMessageDecision, forwarded bool, relayErr error) {
	entry := decision.entry
	entry.DurationMs = time.Since(entry.Timestamp).Milliseconds()
	if decision.blocked {
		entry.Action = "blocked"
		session.proxy.stats.Blocked.Add(1)
	} else if relayErr != nil || !forwarded {
		entry.Action = "error"
		entry.StatusCode = http.StatusBadGateway
		if entry.Detection == "" {
			entry.Detection = "WebSocket message relay failed"
		}
		session.proxy.stats.Errors.Add(1)
	} else {
		entry.Action = "direct"
		entry.StatusCode = http.StatusSwitchingProtocols
		session.proxy.stats.Direct.Add(1)
	}
	if decision.quotaLease != nil && !decision.blocked {
		charge := decision.quotaLease.CompleteUncertain()
		entry.QuotaTokensCharged = charge.Tokens
		entry.QuotaTokensEstimated = charge.Estimated
		entry.TotalTokens = charge.Tokens
		if charge.Tokens > 0 {
			entry.QuotaReason = "WebSocket response usage cannot be safely correlated; the reserved daily budget was retained."
		}
	}
	if session.provider != "" {
		session.proxy.providers.Track(session.host, session.provider, entry.Action == "error")
		session.proxy.timeline.Record()
	}
	session.proxy.recordDashboardRequest(entry)
	session.proxy.reportUsageAsync(entry)
}

func (session *webSocketPolicySession) recordProtocolFailure(code uint16, reason string) {
	entry := RequestEntry{
		Timestamp: time.Now(), Host: session.host, Method: "WEBSOCKET", Path: session.path,
		Action: "error", Provider: session.provider, StatusCode: http.StatusBadRequest,
		Verdict: "block", Detection: reason, RequestID: uuid.NewString(), Streaming: true,
		FullURL: session.fullURL, RequestHeaders: session.requestHeaders, HTTPVersion: session.httpVersion,
		TLSVersion: session.tlsVersion, TLSCipher: session.tlsCipher, RemoteAddr: session.remoteAddr,
	}
	if code == webSocketCloseTooLarge {
		entry.StatusCode = http.StatusRequestEntityTooLarge
	}
	if snapshot := session.proxy.currentPolicyEvaluation(true); snapshot != nil {
		verdict, policyVersion, bundleVersion := snapshot.EvaluateApplicationWithIdentity(session.host)
		if policyVersion == "" {
			policyVersion = snapshot.policyVersion
		}
		if bundleVersion == "" {
			bundleVersion = snapshot.bundleVersion
		}
		applyApplicationEvidence(&entry, applicationEvidenceWithIdentity(verdict, policyVersion, bundleVersion, snapshot.EvidenceProof(), snapshot.assignedRole))
	}
	session.proxy.stats.Errors.Add(1)
	if session.provider != "" {
		session.proxy.providers.Track(session.host, session.provider, true)
		session.proxy.timeline.Record()
	}
	session.proxy.recordDashboardRequest(entry)
	session.proxy.reportUsageAsync(entry)
}
