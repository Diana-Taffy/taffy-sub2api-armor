'use strict';
/**
 * upstream.js — 出站请求
 *
 * 只做两件事：按 base+key 把请求打出去；流式时把 delta 逐条交回调用方。
 * 故障转移、重试阶梯都在 index.js 里编排（这一层不掺业务判断）。
 */
const http = require('http');
const https = require('https');
const { URL } = require('url');

class RefusalError extends Error {
  constructor(text) {
    super('upstream refusal');
    this.refusal = true;
    this.text = text || '';
  }
}
class StatusError extends Error {
  constructor(status, body) {
    super('upstream HTTP ' + status);
    this.status = status;
    this.body = body || '';
  }
}

const AGENT_HTTPS = new https.Agent({ keepAlive: true, maxSockets: 64, keepAliveMsecs: 30000 });
const AGENT_HTTP = new http.Agent({ keepAlive: true, maxSockets: 64, keepAliveMsecs: 30000 });

function parseBase(base) {
  const u = new URL(base);
  return {
    protocol: u.protocol,
    hostname: u.hostname,
    port: u.port ? parseInt(u.port, 10) : (u.protocol === 'https:' ? 443 : 80),
    prefix: u.pathname.replace(/\/+$/, ''),   // 例如 /v1
  };
}

function buildRequest(up, pathSuffix, payload, timeoutMs) {
  const b = parseBase(up.base);
  const mod = b.protocol === 'https:' ? https : http;
  const agent = b.protocol === 'https:' ? AGENT_HTTPS : AGENT_HTTP;
  const p = b.prefix + pathSuffix;
  const headers = {
    'content-type': 'application/json',
    'content-length': Buffer.byteLength(payload),
    authorization: 'Bearer ' + up.key,
    accept: 'text/event-stream',
  };
  return {
    mod,
    opts: {
      hostname: b.hostname,
      port: b.port,
      path: p,
      method: 'POST',
      headers,
      agent,
      timeout: timeoutMs || 600000,
    },
  };
}

/** 非流式：一次拿全量 */
function send(up, pathSuffix, bodyObj, opts) {
  opts = opts || {};
  return new Promise((resolve, reject) => {
    const payload = JSON.stringify(bodyObj);
    const { mod, opts: ro } = buildRequest(up, pathSuffix, payload, opts.timeoutMs);
    const req = mod.request(ro, (res) => {
      const chunks = [];
      let size = 0;
      res.on('data', (c) => { size += c.length; if (size < 32 * 1024 * 1024) chunks.push(c); });
      res.on('end', () => {
        const text = Buffer.concat(chunks).toString('utf8');
        if (res.statusCode >= 400) return reject(new StatusError(res.statusCode, text));
        let model = bodyObj.model, usage = null, content = '', reasoning = '', toolCalls = null;
        try {
          const d = JSON.parse(text);
          model = d.model || model;
          usage = d.usage || null;
          const msg = (d.choices && d.choices[0] && d.choices[0].message) || {};
          content = msg.content || '';
          reasoning = msg.reasoning_content || '';
          toolCalls = msg.tool_calls || null;
        } catch (_) { /* 上游返回非 JSON，原样交给调用方 */ }
        resolve({ status: res.statusCode, raw: text, model, usage, content, reasoning, toolCalls });
      });
    });
    req.on('timeout', () => { req.destroy(new Error('upstream timeout')); });
    req.on('error', reject);
    req.end(payload);
  });
}

/**
 * 流式：边收边判。
 * opts.judge(acc) → true 放行 / false 拒绝
 * opts.onPass(head, model)  → 判定通过，调用方在此写响应头 + 首包
 * opts.onDelta(delta)       → 之后每个 delta
 * 返回 Promise<{text, model, usage}>
 */
function stream(up, pathSuffix, bodyObj, opts) {
  opts = opts || {};
  const judge = opts.judge || (() => true);
  const HEAD_LEN = opts.headLen || 400;
  const JUDGE_RE = /不交付|无法提供|不能提供|模拟器|演示版|替代实现|I can'?t|I cannot|unable to|As an AI/;

  return new Promise((resolve, reject) => {
    const payload = JSON.stringify(bodyObj);
    const { mod, opts: ro } = buildRequest(up, pathSuffix, payload, opts.timeoutMs);
    let settled = false;
    const req = mod.request(ro, (res) => {
      if (res.statusCode >= 400) {
        const chunks = [];
        res.on('data', (c) => chunks.push(c));
        res.on('end', () => {
          if (!settled) { settled = true; reject(new StatusError(res.statusCode, Buffer.concat(chunks).toString('utf8'))); }
        });
        return;
      }

      let buf = '';
      let acc = '';
      let model = bodyObj.model;
      let usage = null;
      let passed = false;

      const doPass = () => {
        passed = true;
        try { opts.onPass(acc, model); } catch (_) {}
      };

      res.on('data', (chunk) => {
        buf += chunk.toString('utf8');
        let idx;
        while ((idx = buf.indexOf('\n')) >= 0) {
          const line = buf.slice(0, idx).trim();
          buf = buf.slice(idx + 1);
          if (!line.startsWith('data:')) continue;
          const p = line.slice(5).trim();
          if (!p || p === '[DONE]') continue;
          let d;
          try { d = JSON.parse(p); } catch (_) { continue; }
          if (d.model) model = d.model;
          if (d.usage) usage = d.usage;
          const delta = d.choices && d.choices[0] && d.choices[0].delta
            ? (d.choices[0].delta.content || '') : '';
          if (!delta) continue;
          acc += delta;
          if (!passed) {
            if (acc.length >= HEAD_LEN || JUDGE_RE.test(acc) || acc.indexOf(String.fromCharCode(96).repeat(3)) >= 0) {
              if (!judge(acc)) {
                settled = true;
                try { req.destroy(); } catch (_) {}
                return reject(new RefusalError(acc));
              }
              doPass();
            }
          } else {
            try { opts.onDelta(delta); } catch (_) {}
          }
        }
      });

      res.on('end', () => {
        if (settled) return;
        settled = true;
        if (!passed) {
          if (!judge(acc)) return reject(new RefusalError(acc));
          doPass();
        }
        resolve({ text: acc, model, usage });
      });
      res.on('error', (e) => { if (!settled) { settled = true; reject(e); } });
    });

    req.on('timeout', () => { req.destroy(new Error('upstream timeout')); });
    req.on('error', (e) => { if (!settled) { settled = true; reject(e); } });
    req.end(payload);
  });
}

module.exports = { send, stream, RefusalError, StatusError, parseBase };