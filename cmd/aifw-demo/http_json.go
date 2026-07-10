package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
)

// decodeRequestJSON accepts exactly one JSON object and rejects fields the
// endpoint does not understand. This keeps misspelled security settings from
// being silently accepted with a zero value.
func decodeRequestJSON(r *http.Request, dst any) error {
	if r == nil || r.Body == nil || r.Body == http.NoBody {
		return io.EOF
	}
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	if err := dec.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		if err == nil {
			return fmt.Errorf("request body must contain exactly one JSON object")
		}
		return err
	}
	return nil
}
