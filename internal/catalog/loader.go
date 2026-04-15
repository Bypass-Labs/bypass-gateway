package catalog

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"gopkg.in/yaml.v3"
)

// Load parses and validates a catalog YAML document. Unknown fields are
// rejected (strict decoding). On success, the returned *Catalog is immutable
// and safe for concurrent reads.
func Load(ctx context.Context, r io.Reader) (*Catalog, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if r == nil {
		return nil, fmt.Errorf("%w: nil reader", ErrInvalidCatalog)
	}
	dec := yaml.NewDecoder(r)
	dec.KnownFields(true)
	var c Catalog
	if err := dec.Decode(&c); err != nil {
		if errors.Is(err, io.EOF) {
			return nil, fmt.Errorf("%w: empty document", ErrInvalidCatalog)
		}
		// Distinguish unknown-field errors from enum errors via our sentinel
		// check; yaml.v3 reports unknown fields with message "field ... not
		// found in type ...".
		if isUnknownFieldErr(err) {
			return nil, fmt.Errorf("%w: %v", ErrUnknownField, err)
		}
		// Enum errors come through wrapped with ErrInvalidEnum already.
		if errors.Is(err, ErrInvalidEnum) {
			return nil, fmt.Errorf("%w: %w", ErrInvalidCatalog, err)
		}
		return nil, fmt.Errorf("%w: yaml decode: %v", ErrInvalidCatalog, err)
	}
	// Guard against a second document in the stream.
	var scratch yaml.Node
	if err := dec.Decode(&scratch); err == nil {
		return nil, fmt.Errorf("%w: multi-document yaml not supported", ErrInvalidCatalog)
	} else if !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("%w: %v", ErrInvalidCatalog, err)
	}

	if err := c.validate(); err != nil {
		return nil, err
	}

	// Build indices. Pointers are stable because we never reallocate the
	// underlying slices after this point.
	c.toolByName = make(map[string]*Tool, len(c.Tools))
	for i := range c.Tools {
		c.toolByName[c.Tools[i].Name] = &c.Tools[i]
	}
	c.scopeByPat = make(map[string]*DataScope, len(c.DataScopes))
	for i := range c.DataScopes {
		c.scopeByPat[c.DataScopes[i].Pattern] = &c.DataScopes[i]
	}
	c.topicByID = make(map[string]*Topic, len(c.Topics))
	for i := range c.Topics {
		c.topicByID[c.Topics[i].ID] = &c.Topics[i]
	}
	c.modelByID = make(map[string]*Model, len(c.Models))
	for i := range c.Models {
		c.modelByID[c.Models[i].ID] = &c.Models[i]
	}
	c.attrByKey = make(map[string]*IdentityAttribute, len(c.IdentityAttrs))
	for i := range c.IdentityAttrs {
		c.attrByKey[c.IdentityAttrs[i].Key] = &c.IdentityAttrs[i]
	}

	short, full, err := computeHash(&c)
	if err != nil {
		return nil, fmt.Errorf("%w: hash: %v", ErrInvalidCatalog, err)
	}
	c.version = short
	c.hashFull = full
	return &c, nil
}

// LoadFile is a convenience wrapper around Load.
func LoadFile(ctx context.Context, path string) (*Catalog, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("%w: open %s: %v", ErrInvalidCatalog, path, err)
	}
	defer f.Close()
	return Load(ctx, f)
}

func isUnknownFieldErr(err error) bool {
	if err == nil {
		return false
	}
	// yaml.v3 emits "field <x> not found in type <T>" when KnownFields is on.
	return strings.Contains(err.Error(), "not found in type")
}
