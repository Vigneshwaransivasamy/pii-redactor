import { describe, expect, it } from "vitest";
import { createTokenRestorer, restoreSseStream } from "../server";

const restoreMap: Record<string, string> = {
  "[EMAIL_1]": "a@b.com",
  "[EMAIL_2]": "c@d.com",
};

function createRestorer() {
  return createTokenRestorer((text) => {
    let restored = text;
    for (const [token, value] of Object.entries(restoreMap)) {
      restored = restored.split(token).join(value);
    }
    return restored;
  });
}

describe("restoreSseStream", () => {
  it("restores a placeholder split across text deltas separated by ping without emitting it raw", () => {
    const events = [
      "event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":\"[EMAIL_\"}}\n\n",
      "event: ping\ndata: {\"type\":\"ping\"}\n\n",
      "event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":\"1]\"}}\n\n",
      "event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n",
    ];

    const out = restoreSseStream(events, (text) => text.replaceAll("[EMAIL_1]", "a@b.com")).join("");

    expect(out).toContain("a@b.com");
    expect(out).not.toContain("[EMAIL_1]");
    expect(out).toContain("event: ping");
  });
});

describe("createTokenRestorer", () => {
  it("restores a token arriving whole in one chunk", () => {
    const restorer = createRestorer();

    expect(restorer.push("hello [EMAIL_1] tail")).toBe("hello a@b.com tail");
    expect(restorer.finish()).toBe("");
  });

  it("restores a token split across two chunks without emitting it raw", () => {
    const restorer = createRestorer();

    expect(restorer.push("[EMA")).toBe("");
    expect(restorer.push("IL_1] tail")).toBe("a@b.com tail");
    expect(restorer.finish()).toBe("");
  });

  it("restores a token split across three chunks", () => {
    const restorer = createRestorer();

    expect(restorer.push("prefix [EM")).toBe("prefix ");
    expect(restorer.push("AIL")).toBe("");
    expect(restorer.push("_2] tail")).toBe("c@d.com tail");
    expect(restorer.finish()).toBe("");
  });

  it("eventually emits a lone bracket followed by non-token text unchanged", () => {
    const restorer = createRestorer();

    expect(restorer.push("before [")).toBe("before ");
    expect(restorer.push("not a token")).toBe("[not a token");
    expect(restorer.finish()).toBe("");
  });

  it("finish flushes any held tail restored", () => {
    const restorer = createRestorer();

    expect(restorer.push("[EMAIL_1")).toBe("");
    expect(restorer.finish()).toBe("[EMAIL_1");
  });

  it("passes normal text with no tokens straight through", () => {
    const restorer = createRestorer();

    expect(restorer.push("plain text with no placeholders")).toBe("plain text with no placeholders");
    expect(restorer.finish()).toBe("");
  });
});
