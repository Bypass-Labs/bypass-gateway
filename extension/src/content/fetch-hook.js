// fetch-hook.js — injected into the MAIN world via web_accessible_resources.
// Monkey-patches window.fetch to capture AI API request/response bodies
// and relay them to the content script via window.postMessage.
(function() {
  const _fetch = window.fetch;
  var currentScript = document.currentScript;
  var nonce = currentScript && currentScript.dataset ? currentScript.dataset.wcfNonce || '' : '';
  var targetOrigin = window.location.origin;
  const AI_RE = [
    /\/backend-api\/(?:f\/)?conversation(?:[?#]|$)/i, // ChatGPT web
    /\/api\/.*\/(?:completion|chat|message)(?:[?#]|$)/i, // Claude, generic
    /\/v1\/messages(?:\?|$|\/(?!(count_tokens|batches)(?:\/|$)))/i, // Claude Messages API
    /\/v1\/chat\/completions/i,             // OpenAI API, Groq, Mistral
    /\/v1beta.*:generate/i,                  // Gemini public API
    /BardFrontendService\/StreamGenerate/i,  // Gemini web
    /\/api\/chat/i,                          // Perplexity, generic
    /\/v0\/chat\/completions/i,             // DeepSeek
    /\/v1\/responses/i,                      // xAI/Grok API
    /\/rest\/api\/.*\/conversation/i,      // Grok web
    /\/api\/search/i,                        // You.com
  ];
  function isAI(u) { return AI_RE.some(function(r){return r.test(u)}); }

  function getModel(b) {
    try { return JSON.parse(b).model || ''; } catch(e) { return ''; }
  }

  function contentText(content) {
    if (typeof content === 'string') return content;
    if (Array.isArray(content)) {
      return content
        .filter(function(part) {
          return part && typeof part === 'object' && part.type === 'text' && typeof part.text === 'string';
        })
        .map(function(part) { return part.text; })
        .join('');
    }
    if (content && typeof content === 'object') {
      if (typeof content.text === 'string') return content.text;
      if (Array.isArray(content.parts)) return content.parts.join('');
    }
    return '';
  }

  function promptText(prompt) {
    var text = contentText(prompt);
    if (text) return text;
    if (typeof prompt === 'string') return prompt;
    return '';
  }

  function getGeminiWebPrompt(body) {
    if (typeof body !== 'string' || body.length > 1048576 || body.indexOf('f.req=') === -1)
      return '';
    try {
      var form = new URLSearchParams(body);
      var encodedRequest = form.get('f.req');
      if (!encodedRequest) return '';
      var envelope = JSON.parse(encodedRequest);
      if (!Array.isArray(envelope) || typeof envelope[1] !== 'string') return '';
      var request = JSON.parse(envelope[1]);
      var prompt = request && request[0] && request[0][0];
      return typeof prompt === 'string' ? prompt.slice(0, 500) : '';
    } catch(e) { return ''; }
  }

  function getPrompt(b) {
    var geminiWebPrompt = getGeminiWebPrompt(b);
    if (geminiWebPrompt) return geminiWebPrompt;
    try {
      var j = JSON.parse(b);
      if (j.messages) {
        for (var i = j.messages.length - 1; i >= 0; i--) {
          var message = j.messages[i];
          var role = message && (message.role || (message.author && message.author.role));
          if (role === 'user') {
            var c = message.content;
            if (typeof c === 'string') return c.slice(0, 500);
            var plain = contentText(c);
            if (plain) return plain.slice(0, 500);
            // ChatGPT web: {content_type:"text", parts:["msg"]}
            if (c && c.parts && Array.isArray(c.parts)) return c.parts.join('').slice(0, 500);
            return JSON.stringify(c).slice(0, 500);
          }
        }
      }
      var prompt = promptText(j.prompt);
      if (prompt) return prompt.slice(0, 500);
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

  function getGeminiWebResponse(text) {
    var result = '';
    var lines = String(text || '').replace(/\r\n?/g, '\n').split('\n');
    for (var i = 0; i < lines.length; i++) {
      var line = lines[i].trim();
      if (line.indexOf('[[') !== 0) continue;
      try {
        var frames = JSON.parse(line);
        for (var j = 0; j < frames.length; j++) {
          var frame = frames[j];
          if (!Array.isArray(frame) || frame[0] !== 'wrb.fr' || typeof frame[2] !== 'string')
            continue;
          var payload = JSON.parse(frame[2]);
          var candidate = payload && payload[4] && payload[4][0] &&
            payload[4][0][1] && payload[4][0][1][0];
          if (typeof candidate === 'string' && candidate) result = candidate;
        }
      } catch(e) {}
    }
    return result.slice(0, 500);
  }

  function createChatGPTDeltaState() {
    return { active: false, text: '', path: '', operation: '' };
  }

  function applyChatGPTTextPatch(state, patch, inheritEncoding) {
    if (!patch || typeof patch !== 'object') return;
    var hasPath = Object.prototype.hasOwnProperty.call(patch, 'p');
    var hasOperation = Object.prototype.hasOwnProperty.call(patch, 'o');
    var path = hasPath ? patch.p : (inheritEncoding ? state.path : '');
    var operation = hasOperation ? patch.o : (inheritEncoding ? state.operation : '');
    if (inheritEncoding) {
      if (hasPath) state.path = path;
      if (hasOperation) state.operation = operation;
    }
    if (!state.active || path !== '/message/content/parts/0') return;
    if (typeof patch.v !== 'string') return;
    if (operation === 'append') state.text = (state.text + patch.v).slice(0, 500);
    if (operation === 'add' || operation === 'replace') state.text = patch.v.slice(0, 500);
  }

  function retainChatGPTDelta(frame, state) {
    if (!frame || typeof frame !== 'object') return;
    var message = frame.v && frame.v.message;
    if (message && message.author && message.author.role === 'assistant' &&
        message.channel === 'final' && message.content &&
        message.content.content_type === 'text') {
      state.active = true;
      state.text = contentText(message.content).slice(0, 500);
    }
    applyChatGPTTextPatch(state, frame, true);
    if (frame.o === 'patch' && Array.isArray(frame.v)) {
      for (var i = 0; i < frame.v.length; i++) applyChatGPTTextPatch(state, frame.v[i], false);
    }
  }

  function getResponse(t) {
    var ssePayloads = parseSSEPayloads(t);
    if (ssePayloads.length > 0) {
      var parts = [];
      var lastChatGPTMsg = '';
      var chatGPTDeltaState = createChatGPTDeltaState();
      for (var i = 0; i < ssePayloads.length; i++) {
        var d = ssePayloads[i];
        if (d === '[DONE]') break;
        try {
          var j = JSON.parse(d);
          retainChatGPTDelta(j, chatGPTDeltaState);
          // OpenAI API streaming format
          if (j.choices && j.choices[0] && j.choices[0].delta && j.choices[0].delta.content)
            parts.push(j.choices[0].delta.content);
          if (typeof j.completion === 'string')
            parts.push(j.completion);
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
      return (streaming || chatGPTDeltaState.text || lastChatGPTMsg).slice(0, 500);
    }
    var geminiWebResponse = getGeminiWebResponse(t);
    if (geminiWebResponse) return geminiWebResponse;
    try {
      var j = JSON.parse(t);
      if (j.choices && j.choices[0] && j.choices[0].message)
        return String(j.choices[0].message.content || '').slice(0, 500);
      // Claude non-streaming
      if (j.content && Array.isArray(j.content)) {
        return j.content.filter(function(b){return b.type==='text'}).map(function(b){return b.text}).join('').slice(0, 500);
      }
      if (typeof j.completion === 'string')
        return j.completion.slice(0, 500);
      // ChatGPT web non-streaming (rare)
      if (j.message && j.message.content && j.message.content.parts)
        return j.message.content.parts.join('').slice(0, 500);
      // Gemini: {candidates:[{content:{parts:[{text:"..."}]}}]}
      if (j.candidates && j.candidates[0] && j.candidates[0].content && j.candidates[0].content.parts)
        return j.candidates[0].content.parts.filter(function(p){return p.text}).map(function(p){return p.text}).join('').slice(0, 500);
    } catch(e) {}
    return '';
  }

  function parseSSEPayloads(t) {
    var payloads = [];
    var lines = String(t || '').replace(/\r\n?/g, '\n').split('\n');
    for (var i = 0; i < lines.length; i++) {
      var line = lines[i];
      if (!line) continue;
      if (line.charAt(0) === ':') continue;
      if (line.indexOf('data:') !== 0) continue;
      var value = line.slice(5);
      if (value.charAt(0) === ' ') value = value.slice(1);
      payloads.push(value);
    }
    return payloads;
  }

  function getTokens(t) {
    function mergeUsage(merged, usage) {
      if (!usage || typeof usage !== 'object') return false;
      merged.input = Math.max(
        merged.input,
        usage.prompt_tokens || usage.input_tokens || usage.promptTokenCount || 0
      );
      merged.output = Math.max(
        merged.output,
        usage.completion_tokens || usage.output_tokens || usage.candidatesTokenCount || 0
      );
      return merged.input > 0 || merged.output > 0;
    }

    var sources = parseSSEPayloads(t);
    if (sources.length === 0) sources = [t];
    var merged = { input: 0, output: 0 };
    var found = false;
    for (var i = 0; i < sources.length; i++) {
      try {
        var j = JSON.parse(sources[i]);
        found = mergeUsage(merged, j.usage) || found;
        found = mergeUsage(merged, j.message && j.message.usage) || found;
        found = mergeUsage(merged, j.usageMetadata) || found;
        found = mergeUsage(merged, j.x_groq && j.x_groq.usage) || found;
      } catch(e) {}
    }
    return found ? merged : { input: 0, output: 0 };
  }

  function bodyValueToText(value) {
    if (typeof value === 'string') return Promise.resolve(value);
    if (value == null) return Promise.resolve('');

    try {
      // Reading a caller-owned stream would lock or consume it. Request bodies
      // are handled from a clone below; standalone streams are not captured.
      if (typeof value.getReader === 'function') return Promise.resolve('');
      if (typeof URLSearchParams !== 'undefined' && value instanceof URLSearchParams)
        return Promise.resolve(value.toString());
      if (typeof ArrayBuffer !== 'undefined' && value instanceof ArrayBuffer)
        return Promise.resolve(new TextDecoder().decode(new Uint8Array(value)));
      if (typeof ArrayBuffer !== 'undefined' && ArrayBuffer.isView(value))
        return Promise.resolve(new TextDecoder().decode(
          new Uint8Array(value.buffer, value.byteOffset, value.byteLength)
        ));
      if (typeof Blob !== 'undefined' && value instanceof Blob)
        return value.text().catch(function() { return ''; });
    } catch(e) {}

    return Promise.resolve('');
  }

  function captureRequestBody(input, init) {
    try {
      if (init && Object.prototype.hasOwnProperty.call(init, 'body'))
        return bodyValueToText(init.body);

      // Clone before the original fetch consumes the Request body. This keeps
      // interception observational and leaves the page's Request untouched.
      if (input && typeof input.clone === 'function') {
        var clone = input.clone();
        if (clone && typeof clone.text === 'function')
          return clone.text().catch(function() { return ''; });
      }
    } catch(e) {}
    return Promise.resolve('');
  }

  function postTelemetry(data) {
    data.type = 'WCF_AI_REQUEST';
    data.nonce = nonce;
    window.postMessage(data, targetOrigin);
  }

  function readResponse(resp, duration, url, body) {
    var ct = resp.headers.get('content-type') || '';
    var isStream = ct.indexOf('text/event-stream') !== -1;
    var reader = resp.body ? resp.body.getReader() : null;
    if (!reader) {
      postTelemetry({ url:url, status:resp.status, duration:duration,
        model:getModel(body), prompt:getPrompt(body), response:'', streaming:isStream,
        tokens:{input:0,output:0} });
      return;
    }

    var chunks = [], size = 0, dec = new TextDecoder();
    var usageFrames = [], usageSize = 0, lineBuffer = '', droppingOversizedLine = false;
    var chatGPTDeltaState = createChatGPTDeltaState();
    var MAX_USAGE_LINE = 65536;
    function retainUsage(text) {
      var cursor = 0;
      while (cursor < text.length) {
        var newline = text.indexOf('\n', cursor);
        var piece = text.slice(cursor, newline === -1 ? text.length : newline);
        if (!droppingOversizedLine) {
          if (lineBuffer.length + piece.length <= MAX_USAGE_LINE) {
            lineBuffer += piece;
          } else {
            lineBuffer = '';
            droppingOversizedLine = true;
          }
        }
        if (newline === -1) break;
        var line = lineBuffer.endsWith('\r') ? lineBuffer.slice(0, -1) : lineBuffer;
        lineBuffer = '';
        if (droppingOversizedLine) {
          droppingOversizedLine = false;
          cursor = newline + 1;
          continue;
        }
        if (line.indexOf('data:') === 0) {
          var payload = line.slice(5);
          if (payload.charAt(0) === ' ') payload = payload.slice(1);
          if (payload !== '[DONE]') {
            try { retainChatGPTDelta(JSON.parse(payload), chatGPTDeltaState); } catch(e) {}
          }
        }
        if (usageSize >= 65536 || line.indexOf('data:') !== 0) {
          cursor = newline + 1;
          continue;
        }
        if (line.indexOf('"usage"') === -1 &&
            line.indexOf('"input_tokens"') === -1 &&
            line.indexOf('"output_tokens"') === -1) {
          cursor = newline + 1;
          continue;
        }
        var retained = line.slice(0, 65536 - usageSize);
        usageFrames.push(retained);
        usageSize += retained.length;
        cursor = newline + 1;
      }
    }
    function pump() {
      if (!isStream && size > 32768) {
        reader.cancel().catch(function() {});
        return finish();
      }
      return reader.read().then(function(r) {
        if (r.done) return finish();
        var decoded = dec.decode(r.value, {stream:true});
        retainUsage(decoded);
        if (size <= 32768) {
          chunks.push(decoded.slice(0, 32768 - size));
          size += Math.min(decoded.length, 32768 - size);
        }
        return pump();
      }).catch(function() { return finish(); });
    }
    function finish() {
      var tail = dec.decode();
      retainUsage(tail + '\n');
      if (size <= 32768) chunks.push(tail.slice(0, 32768 - size));
      var text = chunks.join('');
      var tokenText = usageFrames.length ? usageFrames.join('\n') : text;
      postTelemetry({ url:url, status:resp.status, duration:duration,
        model:getModel(body), prompt:getPrompt(body),
        response:chatGPTDeltaState.text || getResponse(text),
        streaming:isStream, tokens:getTokens(tokenText) });
    }
    pump();
  }

  window.fetch = function() {
    var args = arguments;
    var input = args[0];
    var init = args[1] || {};
    var url = typeof input === 'string' ? input : (input && input.url ? input.url : String(input || ''));
    var method = (init.method || (input && input.method) || 'GET').toUpperCase();

    if (method !== 'POST' || !isAI(url)) return _fetch.apply(this, args);

    var bodyPromise = captureRequestBody(input, init);
    var t0 = Date.now();
    return _fetch.apply(this, args).then(function(resp) {
      var dur = Date.now() - t0;
      var clone;
      try { clone = resp.clone(); } catch(e) { return resp; }
      bodyPromise.then(function(body) {
        readResponse(clone, dur, url, body);
      }).catch(function() {
        readResponse(clone, dur, url, '');
      });
      return resp;
    });
  };

  // Gemini's browser client currently sends StreamGenerate through XHR rather
  // than fetch. Observe completed text responses without changing page-owned
  // request bodies or response handling.
  var XMLHttpRequestImpl = window.XMLHttpRequest;
  if (XMLHttpRequestImpl && XMLHttpRequestImpl.prototype) {
    var _xhrOpen = XMLHttpRequestImpl.prototype.open;
    var _xhrSend = XMLHttpRequestImpl.prototype.send;

    XMLHttpRequestImpl.prototype.open = function(method, url) {
      this.__wcfAIRequest = {
        method: String(method || 'GET').toUpperCase(),
        url: String(url || ''),
      };
      return _xhrOpen.apply(this, arguments);
    };

    XMLHttpRequestImpl.prototype.send = function(body) {
      var context = this.__wcfAIRequest;
      if (!context || context.method !== 'POST' || !isAI(context.url))
        return _xhrSend.apply(this, arguments);

      var xhr = this;
      var args = arguments;
      var startedAt = Date.now();
      var bodyPromise = bodyValueToText(body);
      xhr.addEventListener('loadend', function() {
        var responseText = '';
        try {
          if (!xhr.responseType || xhr.responseType === 'text') responseText = xhr.responseText || '';
          else if (xhr.responseType === 'json') responseText = JSON.stringify(xhr.response || '');
        } catch(e) {}

        bodyPromise.then(function(bodyText) {
          postTelemetry({
            url: context.url,
            status: xhr.status || 0,
            duration: Date.now() - startedAt,
            model: getModel(bodyText),
            prompt: getPrompt(bodyText),
            response: getResponse(responseText),
            streaming: false,
            tokens: getTokens(responseText),
          });
        }).catch(function() {
          postTelemetry({
            url: context.url,
            status: xhr.status || 0,
            duration: Date.now() - startedAt,
            model: '',
            prompt: '',
            response: getResponse(responseText),
            streaming: false,
            tokens: getTokens(responseText),
          });
        });
      }, { once: true });

      return _xhrSend.apply(this, args);
    };
  }
})();
