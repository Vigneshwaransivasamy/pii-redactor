import { homedir } from "node:os"; import { join } from "node:path";
import { Redactor } from "../shared/src/redactor";
import { loadCore } from "../shared/src/core";

const POLICY = process.env.PII_POLICY ?? JSON.stringify({ enabled: ["credit_card","ssn","email","phone","ipv4","ipv6","secret","iban","mac"] });
const BASE = join(homedir(), ".pii-redactor", "vaults");

function makeCore() {
  if (process.env.PII_TEST_FAIL === "1") return { redact: () => { throw new Error("fail"); }, restore: (t: string) => t };
  return loadCore();
}

export default function (pi: any) {
  let redactor: Redactor;
  pi.on("session_start", async (_e: any, _ctx: any) => { redactor = new Redactor(makeCore(), BASE); redactor.sweep(); });
  pi.on("input", async (e: any, ctx: any) => {
    if (e.source === "extension") return { action: "continue" };
    try { const { text } = redactor.redactInbound(ctx.sessionManager.getSessionId(), e.text, POLICY); return { action: "transform", text }; }
    catch { ctx.ui?.notify?.("PII redaction failed — prompt blocked", "error"); return { action: "handled" }; }
  });
  pi.on("message_end", async (e: any, ctx: any) => {
    if (e.message?.role !== "assistant") return;
    const content = e.message.content;
    const restored = typeof content === "string"
      ? redactor.restoreOutbound(ctx.sessionManager.getSessionId(), content)
      : Array.isArray(content)
        ? content.map((block: any) => block?.type === "text" && typeof block.text === "string"
          ? { ...block, text: redactor.restoreOutbound(ctx.sessionManager.getSessionId(), block.text) }
          : block)
        : content;
    return { message: { ...e.message, content: restored } };
  });
  pi.on("session_shutdown", async (_e: any, ctx: any) => { redactor?.endSession(ctx.sessionManager.getSessionId()); });
}
