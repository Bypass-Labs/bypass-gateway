// catalog_tools.go — converts the catalog's tool definitions into
// Anthropic-shaped tool schemas for live-mode tool-use calls.
package main

import (
	"strings"

	"github.com/aifw/aifw/internal/catalog"
)

// toolNameToAnthropicName converts dots to underscores because the
// Anthropic API requires tool names to match ^[a-zA-Z0-9_-]{1,128}$.
func toolNameToAnthropicName(name string) string {
	return strings.ReplaceAll(name, ".", "_")
}

// anthropicNameToToolName reverses the mapping.
func anthropicNameToToolName(name string) string {
	return strings.ReplaceAll(name, "_", ".")
}

// buildAnthropicTools converts a Catalog into the Anthropic tools
// array shape for the Messages API. Tool names with dots are converted
// to underscores (e.g. "ticket.read" → "ticket_read") because the
// Anthropic API rejects dots. The caller must use
// anthropicNameToToolName to map back when processing tool_use blocks.
func buildAnthropicTools(cat *catalog.Catalog) []anthropicTool {
	if cat == nil {
		return nil
	}
	tools := make([]anthropicTool, 0, len(cat.Tools))
	for i := range cat.Tools {
		t := &cat.Tools[i]
		desc := t.Description
		if desc == "" {
			desc = "Tool: " + t.Name
		}
		props := buildToolProperties(t)
		schema := map[string]any{
			"type":       "object",
			"properties": props,
		}
		tools = append(tools, anthropicTool{
			Name:        toolNameToAnthropicName(t.Name),
			Description: desc,
			InputSchema: schema,
			CatalogName: t.Name,
		})
	}
	return tools
}

// buildToolProperties creates a simple JSON Schema properties map from
// the catalog tool's argument definitions. If the tool has no declared
// args, we emit a minimal schema with an optional "query" parameter.
func buildToolProperties(t *catalog.Tool) map[string]any {
	if len(t.Arguments) == 0 {
		return map[string]any{
			"query": map[string]any{
				"type":        "string",
				"description": "Free-form query or identifier",
			},
		}
	}
	props := make(map[string]any, len(t.Arguments))
	for _, arg := range t.Arguments {
		prop := map[string]any{
			"type": "string",
		}
		if len(arg.Values) > 0 {
			prop["enum"] = arg.Values
		}
		props[arg.Name] = prop
	}
	return props
}
