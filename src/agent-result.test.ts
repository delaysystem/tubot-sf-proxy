import { describe, expect, it } from "bun:test";
import { shapeAgentResult } from "./contracts";

describe("shapeAgentResult", () => {
  it("accepts a normal reply", () => {
    const out = shapeAgentResult({ reply: "Hello there", spans: {} });
    expect(out && "reply" in out && out.reply).toBe("Hello there");
  });
  it("rejects empty replies", () => {
    expect(shapeAgentResult({ reply: "", spans: {} })).toBeNull();
  });
  it("rejects whitespace-only replies (Salesforce drops them silently)", () => {
    expect(shapeAgentResult({ reply: "   \n\t  ", spans: {} })).toBeNull();
  });
  it("rejects overlong replies", () => {
    expect(shapeAgentResult({ reply: "x".repeat(4097), spans: {} })).toBeNull();
  });
  it("passes handoff and released verdicts through", () => {
    expect(shapeAgentResult({ handoff: true, spans: {} })).toEqual({ handoff: true, spans: {} });
    expect(shapeAgentResult({ released: true, spans: {} })).toEqual({ released: true, spans: {} });
  });
});
