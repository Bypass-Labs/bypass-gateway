// bootstrap.ts — content script entry point.
// Injects a fetch interceptor into the main world to capture AI API
// request/response data (model, prompt, response, tokens, etc.).

import { AI_DOMAINS } from '../shared/constants.js';

const hostname = window.location.hostname.toLowerCase();

function matchesDomain(): boolean {
  return AI_DOMAINS.some(d => hostname === d || hostname.endsWith('.' + d));
}

if (matchesDomain()) {
  // Report discovery to background.
  chrome.runtime.sendMessage({ type: 'REPORT_DISCOVERY', domain: hostname });

  // Load DLP adapters (intercept input for policy checking).
  if (hostname === 'chatgpt.com' || hostname.endsWith('.chatgpt.com')) {
    import('./adapters/chatgpt.js').then(m => m.init());
  } else {
    import('./adapters/_generic.js').then(m => m.init());
  }

  // Inject fetch interceptor into the main world to capture AI request/response bodies.
  injectFetchHook();

  // Listen for intercepted data from the main world.
  window.addEventListener('message', (e) => {
    if (e.source !== window || e.data?.type !== 'WCF_AI_REQUEST') return;
    const d = e.data;
    chrome.runtime.sendMessage({
      type: 'REPORT_USAGE',
      domain: hostname,
      url: d.url || '',
      model: d.model || '',
      user_prompt: d.prompt || '',
      ai_response: d.response || '',
      input_tokens: d.tokens?.input || 0,
      output_tokens: d.tokens?.output || 0,
      status_code: d.status || 0,
      duration_ms: d.duration || 0,
      streaming: d.streaming || false,
    });
  });
}

function injectFetchHook(): void {
  const script = document.createElement('script');
  script.textContent = FETCH_HOOK_CODE;
  document.documentElement.prepend(script);
  script.remove();
}

// Main-world code injected as a string. Monkey-patches fetch to capture
// AI API request/response bodies without breaking the page.
const FETCH_HOOK_CODE = `(function() {
  const _fetch = window.fetch;
  const AI_RE = [
    /\\/backend-api\\/conversation/i,          // ChatGPT web
    /\\/api\\/.*\\/(completion|chat|message)/i, // Claude, generic
    /\\/v1\\/chat\\/completions/i,             // OpenAI API, Groq, Mistral
    /\\/v1beta.*:generate/i,                   // Gemini
    /\\/api\\/chat/i,                          // Perplexity, generic
    /\\/v0\\/chat\\/completions/i,             // DeepSeek
    /\\/v1\\/responses/i,                      // xAI/Grok API
    /\\/rest\\/api\\/.*\\/conversation/i,      // Grok web
    /\\/api\\/search/i,                        // You.com
  ];
  function isAI(u) { return AI_RE.some(function(r){return r.test(u)}); }

  function getModel(b) {
    try { return JSON.parse(b).model || ''; } catch(e) { return ''; }
  }

  function getPrompt(b) {
    try {
      var j = JSON.parse(b);
      if (j.messages) {
        for (var i = j.messages.length - 1; i >= 0; i--) {
          if (j.messages[i].role === 'user') {
            var c = j.messages[i].content;
            if (typeof c === 'string') return c.slice(0, 500);
            // ChatGPT web: {content_type:"text", parts:["msg"]}
            if (c && c.parts && Array.isArray(c.parts)) return c.parts.join('').slice(0, 500);
            return JSON.stringify(c).slice(0, 500);
          }
        }
      }
      if (j.prompt) return String(j.prompt).slice(0, 500);
      // Gemini: {contents:[{role:"user",parts:[{text:"..."}]}]}
      if (j.contents && Array.isArray(j.contents)) {
        for (var i = j.contents.length - 1; i >= 0; i--) {
          if (j.contents[i].role === 'user' && j.contents[i].parts) {
            return j.contents[i].parts.filter(function(p){return p.text}).map(function(p){return p.text}).join('').slice(0, 500);
          }
        }
      }
      return '';
    } catch(e) { return ''; }
  }

  function getResponse(t) {
    if (t.indexOf('data: ') !== -1) {
      var parts = [];
      var lastChatGPTMsg = '';
      var lines = t.split('\\n');
      for (var i = 0; i < lines.length; i++) {
        if (lines[i].indexOf('data: ') !== 0) continue;
        var d = lines[i].slice(6);
        if (d === '[DONE]') break;
        try {
          var j = JSON.parse(d);
          // OpenAI API streaming format
          if (j.choices && j.choices[0] && j.choices[0].delta && j.choices[0].delta.content)
            parts.push(j.choices[0].delta.content);
          // Claude streaming format
          if (j.type === 'content_block_delta' && j.delta && j.delta.text)
            parts.push(j.delta.text);
          // ChatGPT web: message.content.parts contains full text (updated each chunk)
          if (j.message && j.message.content && j.message.content.parts) {
            lastChatGPTMsg = j.message.content.parts.join('');
          }
        } catch(e) {}
      }
      // For ChatGPT web, the last message contains the full response
      var streaming = parts.join('');
      return (streaming || lastChatGPTMsg).slice(0, 500);
    }
    try {
      var j = JSON.parse(t);
      if (j.choices && j.choices[0] && j.choices[0].message)
        return String(j.choices[0].message.content || '').slice(0, 500);
      // Claude non-streaming
      if (j.content && Array.isArray(j.content)) {
        return j.content.filter(function(b){return b.type==='text'}).map(function(b){return b.text}).join('').slice(0, 500);
      }
      // ChatGPT web non-streaming (rare)
      if (j.message && j.message.content && j.message.content.parts)
        return j.message.content.parts.join('').slice(0, 500);
      // Gemini: {candidates:[{content:{parts:[{text:"..."}]}}]}
      if (j.candidates && j.candidates[0] && j.candidates[0].content && j.candidates[0].content.parts)
        return j.candidates[0].content.parts.filter(function(p){return p.text}).map(function(p){return p.text}).join('').slice(0, 500);
    } catch(e) {}
    return '';
  }

  function getTokens(t) {
    var sources = [t];
    if (t.indexOf('data: ') !== -1) {
      var lines = t.split('\\n').filter(function(l){return l.indexOf('data: ')===0});
      for (var i = lines.length - 1; i >= Math.max(0, lines.length - 5); i--) {
        sources.push(lines[i].slice(6));
      }
    }
    for (var i = 0; i < sources.length; i++) {
      try {
        var j = JSON.parse(sources[i]);
        var u = j.usage || j.usageMetadata || (j.x_groq && j.x_groq.usage);
        if (u) return {
          input: u.prompt_tokens || u.input_tokens || u.promptTokenCount || 0,
          output: u.completion_tokens || u.output_tokens || u.candidatesTokenCount || 0
        };
      } catch(e) {}
    }
    return { input: 0, output: 0 };
  }

  window.fetch = function() {
    var args = arguments;
    var input = args[0];
    var init = args[1] || {};
    var url = typeof input === 'string' ? input : (input && input.url ? input.url : '');
    var method = (init.method || 'GET').toUpperCase();

    if (method !== 'POST' || !isAI(url)) return _fetch.apply(this, args);

    var body = '';
    if (init.body && typeof init.body === 'string') body = init.body;

    var t0 = Date.now();
    return _fetch.apply(this, args).then(function(resp) {
      var dur = Date.now() - t0;
      var clone = resp.clone();
      var ct = resp.headers.get('content-type') || '';
      var isStream = ct.indexOf('text/event-stream') !== -1;

      var reader = clone.body ? clone.body.getReader() : null;
      if (!reader) {
        window.postMessage({ type:'WCF_AI_REQUEST', url:url, status:resp.status, duration:dur,
          model:getModel(body), prompt:getPrompt(body), response:'', streaming:isStream, tokens:{input:0,output:0} }, '*');
        return resp;
      }

      var chunks = [], size = 0, dec = new TextDecoder();
      var deadline = Date.now() + 8000;
      function pump() {
        if (size > 32768 || Date.now() > deadline) {
          reader.cancel();
          return finish();
        }
        return reader.read().then(function(r) {
          if (r.done) return finish();
          chunks.push(dec.decode(r.value, {stream:true}));
          size += r.value.length;
          return pump();
        }).catch(function() { return finish(); });
      }
      function finish() {
        var text = chunks.join('');
        window.postMessage({ type:'WCF_AI_REQUEST', url:url, status:resp.status, duration:dur,
          model:getModel(body), prompt:getPrompt(body), response:getResponse(text),
          streaming:isStream, tokens:getTokens(text) }, '*');
      }
      pump();
      return resp;
    });
  };
})();`;
