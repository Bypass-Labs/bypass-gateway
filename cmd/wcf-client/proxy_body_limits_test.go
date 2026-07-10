package main

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

type trackingReadCloser struct {
	reads  int
	closed bool
}

func (r *trackingReadCloser) Read([]byte) (int, error) {
	r.reads++
	return 0, io.EOF
}

func (r *trackingReadCloser) Close() error {
	r.closed = true
	return nil
}

func TestReadInspectedRequestBodyBoundsKnownAndUnknownLengths(t *testing.T) {
	t.Run("declared length rejected before read", func(t *testing.T) {
		body := &trackingReadCloser{}
		got, err := readInspectedRequestBody(body, maxInspectedRequestBody+1)
		if !errors.Is(err, errRequestBodyTooLarge) {
			t.Fatalf("error = %v, want %v", err, errRequestBodyTooLarge)
		}
		if got != nil {
			t.Fatalf("body = %d bytes, want nil", len(got))
		}
		if body.reads != 0 {
			t.Fatalf("oversized declared body was read %d times", body.reads)
		}
		if !body.closed {
			t.Fatal("oversized declared body was not closed")
		}
	})

	t.Run("unknown length cannot exceed bound", func(t *testing.T) {
		body := io.NopCloser(bytes.NewReader(make([]byte, maxInspectedRequestBody+1)))
		got, err := readInspectedRequestBody(body, -1)
		if !errors.Is(err, errRequestBodyTooLarge) {
			t.Fatalf("error = %v, want %v", err, errRequestBodyTooLarge)
		}
		if got != nil {
			t.Fatalf("body = %d bytes, want nil", len(got))
		}
	})

	t.Run("exact bound is preserved", func(t *testing.T) {
		want := bytes.Repeat([]byte("x"), int(maxInspectedRequestBody))
		got, err := readInspectedRequestBody(io.NopCloser(bytes.NewReader(want)), -1)
		if err != nil {
			t.Fatalf("read body: %v", err)
		}
		if !bytes.Equal(got, want) {
			t.Fatalf("body was changed: got %d bytes, want %d", len(got), len(want))
		}
	})
}

func TestCaptureWriterCapsStorageWithoutShortWrite(t *testing.T) {
	capture := newCaptureWriter(5)

	if n, err := capture.Write([]byte("abcdefgh")); err != nil || n != 8 {
		t.Fatalf("first write = (%d, %v), want (8, nil)", n, err)
	}
	if n, err := capture.Write([]byte("ijk")); err != nil || n != 3 {
		t.Fatalf("second write = (%d, %v), want (3, nil)", n, err)
	}
	if got := string(capture.Bytes()); got != "abcde" {
		t.Fatalf("capture = %q, want %q", got, "abcde")
	}
	if got := capture.Total(); got != 11 {
		t.Fatalf("total = %d, want 11", got)
	}
}

func TestWriteCapturedHTTPResponseRelaysUnknownLengthBody(t *testing.T) {
	payload := bytes.Repeat([]byte("unbounded-upstream-response\n"),
		(maxBodyCapture/len("unbounded-upstream-response\n"))+4096)
	payload = append(payload, []byte("tail-after-capture-limit")...)

	resp := &http.Response{
		Status:        "200 OK",
		StatusCode:    http.StatusOK,
		Proto:         "HTTP/1.1",
		ProtoMajor:    1,
		ProtoMinor:    1,
		Header:        make(http.Header),
		Body:          io.NopCloser(bytes.NewReader(payload)),
		ContentLength: -1,
	}
	resp.Header.Set("Content-Type", "application/octet-stream")

	capture := newCaptureWriter(maxBodyCapture)
	var wire bytes.Buffer
	if err := writeCapturedHTTPResponse(&wire, resp, capture); err != nil {
		t.Fatalf("write response: %v", err)
	}
	if err := resp.Body.Close(); err != nil {
		t.Fatalf("close response: %v", err)
	}

	parsed, err := http.ReadResponse(bufio.NewReader(&wire), &http.Request{Method: http.MethodGet})
	if err != nil {
		t.Fatalf("parse relayed response: %v", err)
	}
	defer parsed.Body.Close()
	got, err := io.ReadAll(parsed.Body)
	if err != nil {
		t.Fatalf("read relayed response: %v", err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("relayed body = %d bytes, want %d", len(got), len(payload))
	}
	if len(parsed.TransferEncoding) != 1 || parsed.TransferEncoding[0] != "chunked" {
		t.Fatalf("transfer encoding = %v, want [chunked]", parsed.TransferEncoding)
	}
	if capture.Total() != int64(len(payload)) {
		t.Fatalf("captured total = %d, want %d", capture.Total(), len(payload))
	}
	if !bytes.Equal(capture.Bytes(), payload[:maxBodyCapture]) {
		t.Fatalf("captured prefix = %d bytes, want first %d", len(capture.Bytes()), maxBodyCapture)
	}
}

func TestHandleHTTPRelaysLargeUnknownLengthStream(t *testing.T) {
	var payload bytes.Buffer
	for payload.Len() <= maxBodyCapture+64*1024 {
		fmt.Fprintf(&payload, "data: {\"choices\":[{\"delta\":{\"content\":\"chunk-%06d\"}}]}\n\n", payload.Len())
	}
	payload.WriteString("data: {\"choices\":[{\"delta\":{\"content\":\"tail-after-limit\"}}]}\n\n")
	payload.WriteString("data: [DONE]\n\n")
	want := append([]byte(nil), payload.Bytes()...)

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		flusher, ok := w.(http.Flusher)
		if !ok {
			t.Error("upstream response writer does not support flushing")
			return
		}
		w.WriteHeader(http.StatusOK)
		flusher.Flush()
		for offset := 0; offset < len(want); offset += 32 * 1024 {
			end := offset + 32*1024
			if end > len(want) {
				end = len(want)
			}
			if _, err := w.Write(want[offset:end]); err != nil {
				return
			}
			flusher.Flush()
		}
	}))
	defer upstream.Close()

	p := NewProxy(&Config{ProxyAddr: "127.0.0.1:0"}, nil)
	req := httptest.NewRequest(http.MethodGet, upstream.URL+"/v1/chat/completions", nil)
	req.Host = "api.openai.com"
	recorder := httptest.NewRecorder()

	p.handleHTTP(recorder, req)

	result := recorder.Result()
	defer result.Body.Close()
	got, err := io.ReadAll(result.Body)
	if err != nil {
		t.Fatalf("read proxy response: %v", err)
	}
	if result.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200; body=%q", result.StatusCode, got)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("proxied stream = %d bytes, want %d", len(got), len(want))
	}
	if !bytes.Contains(got[maxBodyCapture:], []byte("tail-after-limit")) {
		t.Fatal("response bytes after the capture limit were not relayed")
	}

	entries := p.RecentRequests(1)
	if len(entries) != 1 {
		t.Fatalf("request log entries = %d, want 1", len(entries))
	}
	entry := entries[0]
	if !entry.Streaming {
		t.Fatal("streaming response was not marked as streaming")
	}
	if entry.BytesIn != int64(len(want)) {
		t.Fatalf("BytesIn = %d, want %d", entry.BytesIn, len(want))
	}
	if entry.RespBodySize != int64(len(want)) {
		t.Fatalf("RespBodySize = %d, want %d", entry.RespBodySize, len(want))
	}
	if strings.Contains(entry.ResponseBody, "tail-after-limit") {
		t.Fatal("dashboard capture retained response data past its limit")
	}
}

func TestHandleHTTPRejectsOversizedUnknownLengthRequest(t *testing.T) {
	p := NewProxy(&Config{ProxyAddr: "127.0.0.1:0"}, nil)
	body := bytes.NewReader(make([]byte, maxInspectedRequestBody+1))
	req := httptest.NewRequest(http.MethodPost, "http://example.invalid/v1/chat/completions", body)
	req.Host = "api.openai.com"
	req.ContentLength = -1
	req.TransferEncoding = []string{"chunked"}
	recorder := httptest.NewRecorder()

	p.handleHTTP(recorder, req)

	result := recorder.Result()
	defer result.Body.Close()
	got, err := io.ReadAll(result.Body)
	if err != nil {
		t.Fatalf("read rejection response: %v", err)
	}
	if result.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("status = %d, want 413; body=%q", result.StatusCode, got)
	}
	if !strings.Contains(string(got), errRequestBodyTooLarge.Error()) {
		t.Fatalf("body = %q, want request-size error", got)
	}
}
