package main

import "github.com/aifw/aifw/internal/applicationpolicy"

// builtinApplicationDependencies contains vendor-dedicated runtime hosts and
// the exact browser resource capabilities an explicitly allowed application
// needs. Dependencies are signed into client bundles but are not application
// identities: denylisting the application must never block them. Keep shared
// third-party infrastructure out of this catalog. Source links live beside
// each application's entries so additions remain reviewable.
var builtinApplicationDependencies = map[string][]applicationpolicy.Dependency{
	// Anthropic documents this dedicated WSS bridge as a Claude in Chrome and
	// Claude Desktop endpoint. It is supporting transport, not an application
	// identity:
	// https://support.claude.com/en/articles/13065128-claude-in-chrome-admin-controls
	"claude": {
		{
			Domain: "bridge.claudeusercontent.com",
			Capabilities: []applicationpolicy.DependencyCapability{
				applicationpolicy.DependencyWebSocket,
			},
		},
	},
	// These are the vendor-owned subset of OpenAI's published network
	// recommendations:
	// https://help.openai.com/en/articles/9247338-network-recommendations-for-chatgpt-errors-on-web-and-apps
	"chatgpt": {
		{
			Domain: "api.openai.com",
			Capabilities: []applicationpolicy.DependencyCapability{
				applicationpolicy.DependencyXMLHTTPRequest,
				applicationpolicy.DependencyPing,
				applicationpolicy.DependencyWebSocket,
				applicationpolicy.DependencyWebTransport,
			},
		},
		{
			Domain: "auth.openai.com",
			Capabilities: []applicationpolicy.DependencyCapability{
				applicationpolicy.DependencyMainFrame,
				applicationpolicy.DependencySubFrame,
				applicationpolicy.DependencyScript,
				applicationpolicy.DependencyXMLHTTPRequest,
			},
		},
		{
			Domain: "auth0.openai.com",
			Capabilities: []applicationpolicy.DependencyCapability{
				applicationpolicy.DependencyMainFrame,
				applicationpolicy.DependencySubFrame,
				applicationpolicy.DependencyScript,
				applicationpolicy.DependencyXMLHTTPRequest,
			},
		},
		{
			Domain: "cdn.openaimerge.com",
			Capabilities: []applicationpolicy.DependencyCapability{
				applicationpolicy.DependencyStylesheet,
				applicationpolicy.DependencyScript,
				applicationpolicy.DependencyImage,
				applicationpolicy.DependencyFont,
				applicationpolicy.DependencyMedia,
			},
		},
		{
			Domain: "chat.openai.com",
			Capabilities: []applicationpolicy.DependencyCapability{
				applicationpolicy.DependencyMainFrame,
				applicationpolicy.DependencySubFrame,
				applicationpolicy.DependencyStylesheet,
				applicationpolicy.DependencyScript,
				applicationpolicy.DependencyImage,
				applicationpolicy.DependencyFont,
				applicationpolicy.DependencyXMLHTTPRequest,
				applicationpolicy.DependencyPing,
				applicationpolicy.DependencyMedia,
				applicationpolicy.DependencyWebSocket,
				applicationpolicy.DependencyWebTransport,
			},
		},
		{
			Domain: "oaistatic.com",
			Capabilities: []applicationpolicy.DependencyCapability{
				applicationpolicy.DependencyStylesheet,
				applicationpolicy.DependencyScript,
				applicationpolicy.DependencyImage,
				applicationpolicy.DependencyFont,
				applicationpolicy.DependencyMedia,
			},
		},
		{
			Domain: "oaiusercontent.com",
			Capabilities: []applicationpolicy.DependencyCapability{
				applicationpolicy.DependencyMainFrame,
				applicationpolicy.DependencyImage,
				applicationpolicy.DependencyXMLHTTPRequest,
				applicationpolicy.DependencyMedia,
			},
		},
	},
}
