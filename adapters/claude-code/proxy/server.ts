import { createServer, type IncomingHttpHeaders, type IncomingMessage, type ServerResponse } from "node:http";
import { homedir } from "node:os";
import { join } from "node:path";
import { Redactor } from "../../shared/src/redactor";
import { loadCore } from "../../shared/src/core";

const POLICY = process.env.PII_POLICY ?? JSON.stringify({ enabled: ["credit_card","ssn","email","phone","ipv4","ipv6","secret","iban","mac"] });
const DEFAULT_UPSTREAM_BASE_URL = "https://api.anthropic.com";
const DEFAULT_VAULT_DIR = join(homedir(), ".pii-redactor", "claude-code-proxy-vaults");
const STREAM_MARKER = Symbol("cc-proxy-stream");

type Upstream = (body: any) => Promise<any>;
type StreamResult = {
  [STREAM_MARKER]: true;
  response: Response;
};

export function createProxyHandler(redactor: Redactor, upstream: Upstream) {
  return async function handle(body: any): Promise<any> {
    const sessionId = body?.metadata?.user_id ?? "cc-default";
    for (const msg of body.messages ?? []) {
      if (msg.role !== "user") continue;
      if (typeof msg.content === "string") {
        msg.content = redactor.redactInbound(sessionId, msg.content, POLICY).text;
      } else if (Array.isArray(msg.content)) {
        for (const block of msg.content) {
          if (block.type === "text") block.text = redactor.redactInbound(sessionId, block.text, POLICY).text;
        }
      }
    }

    const resp = await upstream(body);
    for (const block of resp.content ?? []) {
      if (block.type === "text") block.text = redactor.restoreOutbound(sessionId, block.text);
    }
    return resp;
  };
}

export function startServer(port: number) {
  const redactor = new Redactor(loadCore(), process.env.PII_VAULT_DIR ?? DEFAULT_VAULT_DIR);
  redactor.sweep();

  const server = createServer(async (req, res) => {
    if (req.method !== "POST" || requestPath(req) !== "/v1/messages") {
      writeJson(res, 404, { error: "not found" });
      return;
    }

    let body: any;
    try {
      body = JSON.parse(await readBody(req));
    } catch {
      writeJson(res, 400, { error: "invalid json" });
      return;
    }

    let forwarded = false;
    let upstreamStatus = 200;
    let upstreamHeaders: Headers | undefined;
    const sessionId = body?.metadata?.user_id ?? "cc-default";
    const handler = createProxyHandler(redactor, async (redactedBody: any) => {
      forwarded = true;
      const upstreamResp = await forwardToAnthropic(req, redactedBody);
      upstreamStatus = upstreamResp.status;
      upstreamHeaders = upstreamResp.headers;

      if (redactedBody?.stream === true || isEventStream(upstreamResp.headers)) {
        return { [STREAM_MARKER]: true, response: upstreamResp } satisfies StreamResult;
      }

      return await upstreamResp.json();
    });

    try {
      const result = await handler(body);
      if (isStreamResult(result)) {
        await streamRestoredSse(result.response, res, redactor, sessionId);
        return;
      }

      writeUpstreamHeaders(res, upstreamStatus, upstreamHeaders, "application/json");
      res.end(JSON.stringify(result));
    } catch (err) {
      if (!forwarded) {
        writeJson(res, 500, { error: "redaction failed" });
      } else {
        writeJson(res, 502, { error: "upstream request failed" });
      }
    }
  });

  server.listen(port, "127.0.0.1");
  return server;
}

function requestPath(req: IncomingMessage): string {
  return new URL(req.url ?? "/", "http://127.0.0.1").pathname;
}

function readBody(req: IncomingMessage): Promise<string> {
  return new Promise((resolve, reject) => {
    let data = "";
    req.setEncoding("utf8");
    req.on("data", (chunk) => { data += chunk; });
    req.on("end", () => resolve(data));
    req.on("error", reject);
  });
}

async function forwardToAnthropic(req: IncomingMessage, body: any): Promise<Response> {
  const url = upstreamUrl(req);
  return await fetch(url, {
    method: req.method,
    headers: forwardedRequestHeaders(req.headers),
    body: JSON.stringify(body),
  });
}

function upstreamUrl(req: IncomingMessage): string {
  const base = process.env.PII_UPSTREAM_BASE_URL ?? DEFAULT_UPSTREAM_BASE_URL;
  const incoming = new URL(req.url ?? "/v1/messages", "http://127.0.0.1");
  return new URL(`${incoming.pathname}${incoming.search}`, base).toString();
}

function forwardedRequestHeaders(headers: IncomingHttpHeaders): HeadersInit {
  const out: Record<string, string> = {};
  for (const name of ["x-api-key", "authorization", "anthropic-version", "content-type"]) {
    const value = headers[name];
    if (typeof value === "string") out[name] = value;
    else if (Array.isArray(value)) out[name] = value.join(", ");
  }
  if (!out["content-type"]) out["content-type"] = "application/json";
  return out;
}

function isEventStream(headers: Headers): boolean {
  return headers.get("content-type")?.toLowerCase().includes("text/event-stream") ?? false;
}

function isStreamResult(value: any): value is StreamResult {
  return Boolean(value?.[STREAM_MARKER]);
}

function writeJson(res: ServerResponse, status: number, body: any): void {
  res.writeHead(status, { "content-type": "application/json" });
  res.end(JSON.stringify(body));
}

function writeUpstreamHeaders(res: ServerResponse, status: number, headers: Headers | undefined, fallbackContentType: string): void {
  const out: Record<string, string> = { "content-type": fallbackContentType };
  headers?.forEach((value, key) => {
    const lower = key.toLowerCase();
    if (["connection", "content-encoding", "content-length", "keep-alive", "transfer-encoding"].includes(lower)) return;
    out[lower] = value;
  });
  res.writeHead(status, out);
}

async function streamRestoredSse(response: Response, res: ServerResponse, redactor: Redactor, sessionId: string): Promise<void> {
  writeUpstreamHeaders(res, response.status, response.headers, "text/event-stream; charset=utf-8");
  const reader = response.body?.getReader();
  if (!reader) {
    res.end();
    return;
  }

  const decoder = new TextDecoder();
  const restorer = createSseRestorer(redactor, sessionId);

  while (true) {
    const { value, done } = await reader.read();
    if (done) break;
    const text = decoder.decode(value, { stream: true });
    const restored = restorer.push(text);
    if (restored) res.write(restored);
  }

  const finalDecoded = decoder.decode();
  const finalText = (finalDecoded ? restorer.push(finalDecoded) : "") + restorer.finish();
  if (finalText) res.write(finalText);
  res.end();
}

export function createTokenRestorer(restore: (text: string) => string) {
  let tokenTail = "";

  return {
    push(chunk: string): string {
      const combined = tokenTail + chunk;
      const split = splitPartialTokenTail(combined);
      tokenTail = split.tail;
      return restore(split.safe);
    },
    finish(): string {
      if (!tokenTail) return "";
      const text = restore(tokenTail);
      tokenTail = "";
      return text;
    },
  };
}

function createSseRestorer(redactor: Redactor, sessionId: string) {
  let eventBuffer = "";
  let lastTextIndex = 0;
  const tokenRestorer = createTokenRestorer((text) => redactor.restoreOutbound(sessionId, text));

  return {
    push(chunk: string): string {
      eventBuffer += chunk;
      let out = "";
      while (true) {
        const sep = /\r?\n\r?\n/.exec(eventBuffer);
        if (!sep?.index && sep?.index !== 0) break;
        const rawEvent = eventBuffer.slice(0, sep.index);
        eventBuffer = eventBuffer.slice(sep.index + sep[0].length);
        out += processSseEvent(rawEvent);
      }
      return out;
    },
    finish(): string {
      let out = "";
      if (eventBuffer) {
        out += processSseEvent(eventBuffer);
        eventBuffer = "";
      }
      out += flushTail();
      return out;
    },
  };

  function processSseEvent(rawEvent: string): string {
    const lines = rawEvent.split(/\r?\n/);
    const dataLines: string[] = [];
    const dataIndexes: number[] = [];

    for (let i = 0; i < lines.length; i++) {
      if (!lines[i].startsWith("data:")) continue;
      dataIndexes.push(i);
      dataLines.push(lines[i].slice(5).replace(/^ /, ""));
    }

    if (dataLines.length === 0) return `${rawEvent}\n\n`;

    const data = dataLines.join("\n");
    if (data.trim() === "[DONE]") return flushTail() + `${rawEvent}\n\n`;

    let parsed: any;
    try {
      parsed = JSON.parse(data);
    } catch {
      return flushTail() + `${rawEvent}\n\n`;
    }

    if (parsed?.type === "content_block_delta" && parsed?.delta?.type === "text_delta" && typeof parsed.delta.text === "string") {
      lastTextIndex = typeof parsed.index === "number" ? parsed.index : lastTextIndex;
      parsed.delta.text = restoreTextDelta(parsed.delta.text);
      return replaceData(lines, dataIndexes, JSON.stringify(parsed));
    }

    return flushTail() + `${rawEvent}\n\n`;
  }

  function restoreTextDelta(text: string): string {
    return tokenRestorer.push(text);
  }

  function flushTail(): string {
    const text = tokenRestorer.finish();
    if (!text) return "";
    return `event: content_block_delta\ndata: ${JSON.stringify({ type: "content_block_delta", index: lastTextIndex, delta: { type: "text_delta", text } })}\n\n`;
  }
}

function replaceData(lines: string[], dataIndexes: number[], data: string): string {
  const first = dataIndexes[0];
  const remove = new Set(dataIndexes.slice(1));
  const replaced = lines.filter((_, idx) => !remove.has(idx));
  replaced[first] = `data: ${data}`;
  return `${replaced.join("\n")}\n\n`;
}

function splitPartialTokenTail(text: string): { safe: string; tail: string } {
  const open = text.lastIndexOf("[");
  if (open === -1) return { safe: text, tail: "" };

  const candidate = text.slice(open);
  if (candidate.includes("]")) return { safe: text, tail: "" };
  if (!/^\[[A-Z0-9_]*$/.test(candidate)) return { safe: text, tail: "" };

  return { safe: text.slice(0, open), tail: candidate };
}
