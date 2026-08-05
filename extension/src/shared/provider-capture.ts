// provider-capture.ts — explicit capture support contract for built-in AI apps.
//
// A catalog entry is not evidence that prompt/response capture works. Keep the
// transport qualification separate so policy coverage cannot be mistaken for
// conversation coverage. Public protocol adapters are hostname-independent;
// proprietary browser transports require a current provider-shaped fixture.

export type BrowserCaptureQualification = 'fixture_verified' | 'transport_pending';

export type CaptureProtocol =
  | 'openai_chat_completions'
  | 'openai_responses'
  | 'anthropic_messages'
  | 'gemini_generate_content'
  | 'gemini_interactions'
  | 'cohere_chat'
  | 'perplexity_sonar'
  | 'chatgpt_web'
  | 'claude_web'
  | 'gemini_web';

export interface ProviderCaptureContract {
  id: string;
  name: string;
  applicationDomain: string;
  browserDomains: readonly string[];
  protocolDomains: readonly string[];
  connectorDomains?: readonly string[];
  browserQualification: BrowserCaptureQualification;
  protocols: readonly CaptureProtocol[];
}

export const PROVIDER_CAPTURE_CONTRACTS = [
  {
    id: 'chatgpt', name: 'ChatGPT', applicationDomain: 'chatgpt.com',
    browserDomains: ['chatgpt.com'], protocolDomains: ['api.openai.com'],
    browserQualification: 'fixture_verified',
    protocols: ['chatgpt_web', 'openai_chat_completions', 'openai_responses'],
  },
  {
    id: 'claude', name: 'Claude', applicationDomain: 'claude.ai',
    browserDomains: ['claude.ai', 'platform.claude.com'],
    protocolDomains: ['api.anthropic.com'], connectorDomains: ['bridge.claudeusercontent.com'],
    browserQualification: 'fixture_verified',
    protocols: ['claude_web', 'anthropic_messages'],
  },
  {
    id: 'gemini', name: 'Gemini', applicationDomain: 'gemini.google.com',
    browserDomains: ['gemini.google.com'],
    protocolDomains: ['generativelanguage.googleapis.com'],
    browserQualification: 'fixture_verified',
    protocols: ['gemini_web', 'gemini_generate_content', 'gemini_interactions',
      'openai_chat_completions'],
  },
  {
    id: 'copilot', name: 'Microsoft Copilot', applicationDomain: 'copilot.microsoft.com',
    browserDomains: ['copilot.microsoft.com'], protocolDomains: [],
    browserQualification: 'transport_pending', protocols: [],
  },
  {
    id: 'perplexity', name: 'Perplexity', applicationDomain: 'perplexity.ai',
    browserDomains: ['perplexity.ai'], protocolDomains: ['api.perplexity.ai'],
    browserQualification: 'transport_pending', protocols: ['perplexity_sonar'],
  },
  {
    id: 'deepseek', name: 'DeepSeek', applicationDomain: 'chat.deepseek.com',
    browserDomains: ['chat.deepseek.com'], protocolDomains: ['api.deepseek.com'],
    browserQualification: 'transport_pending',
    protocols: ['openai_chat_completions', 'openai_responses', 'anthropic_messages'],
  },
  {
    id: 'grok', name: 'Grok', applicationDomain: 'grok.com',
    browserDomains: ['grok.com', 'x.ai'], protocolDomains: ['api.x.ai'],
    browserQualification: 'transport_pending',
    protocols: ['openai_chat_completions', 'openai_responses'],
  },
  {
    id: 'groq', name: 'Groq', applicationDomain: 'groq.com',
    browserDomains: ['groq.com'], protocolDomains: ['api.groq.com'],
    browserQualification: 'transport_pending',
    protocols: ['openai_chat_completions', 'openai_responses'],
  },
  {
    id: 'mistral', name: 'Mistral', applicationDomain: 'chat.mistral.ai',
    browserDomains: ['chat.mistral.ai'], protocolDomains: ['api.mistral.ai'],
    browserQualification: 'transport_pending', protocols: ['openai_chat_completions'],
  },
  {
    id: 'poe', name: 'Poe', applicationDomain: 'poe.com',
    browserDomains: ['poe.com'], protocolDomains: ['api.poe.com'],
    browserQualification: 'transport_pending',
    protocols: ['openai_chat_completions', 'openai_responses', 'anthropic_messages'],
  },
  {
    id: 'you', name: 'You.com', applicationDomain: 'you.com',
    browserDomains: ['you.com'], protocolDomains: [],
    browserQualification: 'transport_pending', protocols: [],
  },
  {
    id: 'aistudio', name: 'AI Studio', applicationDomain: 'aistudio.google.com',
    browserDomains: ['aistudio.google.com'],
    protocolDomains: ['generativelanguage.googleapis.com'],
    browserQualification: 'transport_pending',
    protocols: ['gemini_generate_content', 'gemini_interactions', 'openai_chat_completions'],
  },
  {
    id: 'cohere', name: 'Cohere', applicationDomain: 'dashboard.cohere.com',
    browserDomains: ['dashboard.cohere.com'], protocolDomains: ['api.cohere.ai'],
    browserQualification: 'transport_pending', protocols: ['cohere_chat'],
  },
  {
    id: 'openrouter', name: 'OpenRouter', applicationDomain: 'openrouter.ai',
    browserDomains: ['openrouter.ai'], protocolDomains: ['openrouter.ai', 'api.openrouter.ai'],
    browserQualification: 'transport_pending',
    protocols: ['openai_chat_completions', 'openai_responses', 'anthropic_messages'],
  },
  {
    id: 'kimi', name: 'Kimi', applicationDomain: 'kimi.com',
    browserDomains: ['kimi.com'], protocolDomains: ['api.moonshot.ai'],
    browserQualification: 'transport_pending', protocols: ['openai_chat_completions'],
  },
] as const satisfies readonly ProviderCaptureContract[];

export const BUILTIN_BROWSER_DOMAINS = [...new Set(
  PROVIDER_CAPTURE_CONTRACTS.flatMap(provider => provider.browserDomains),
)].sort();

export const BUILTIN_PROTOCOL_DOMAINS = [...new Set(
  PROVIDER_CAPTURE_CONTRACTS.flatMap(provider => provider.protocolDomains),
)].sort();

export const BUILTIN_CONNECTOR_DOMAINS = [...new Set(
  PROVIDER_CAPTURE_CONTRACTS.flatMap(provider =>
    'connectorDomains' in provider ? provider.connectorDomains : []),
)].sort();
