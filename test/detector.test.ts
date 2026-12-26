// All values here are synthetic. Aadhaar values are random digits with a valid
// Verhoeff check digit; tokens are random strings in real formats.
import { describe, expect, test } from "bun:test";
import { verhoeff } from "../src/rules.ts";
import { createDetector } from "../src/detector.ts";
import { scanBody } from "../src/body.ts";

const INV = [0, 4, 3, 2, 1, 5, 6, 7, 8, 9];
const D = [[0,1,2,3,4,5,6,7,8,9],[1,2,3,4,0,6,7,8,9,5],[2,3,4,0,1,7,8,9,5,6],[3,4,0,1,2,8,9,5,6,7],[4,0,1,2,3,9,5,6,7,8],[5,9,8,7,6,0,4,3,2,1],[6,5,9,8,7,1,0,4,3,2],[7,6,5,9,8,2,1,0,4,3],[8,7,6,5,9,3,2,1,0,4],[9,8,7,6,5,4,3,2,1,0]];
const P = [[0,1,2,3,4,5,6,7,8,9],[1,5,7,6,2,8,3,0,9,4],[5,8,0,3,7,9,6,1,4,2],[8,9,1,6,0,4,3,5,2,7],[9,4,5,3,1,2,6,8,7,0],[4,2,8,6,5,7,3,9,0,1],[2,7,9,3,8,0,6,4,1,5],[7,0,4,6,9,1,3,2,5,8]];
function withCheck(base: string): string {
  let c = 0;
  for (let i = 0; i < base.length; i++) c = D[c]![P[(i + 1) % 8]![+base[base.length - 1 - i]!]!]!;
  return base + INV[c]!;
}
const AADHAAR = withCheck("23456789012");
const SECRET = "sk-or-v1-" + "a1b2c3d4".repeat(8);

describe("verhoeff", () => {
  test("accepts valid, rejects one-digit change", () => {
    expect(verhoeff(AADHAAR)).toBe(true);
    const bad = AADHAAR.slice(0, -1) + ((+AADHAAR.at(-1)! + 1) % 10);
    expect(verhoeff(bad)).toBe(false);
  });
});

describe("own list", () => {
  const d = createDetector({ known: [{ name: "pan", value: "ABCPE1234F" }, { name: "phone", value: "+91 98765 43210" }, { name: "openrouter.key", value: SECRET }] });
  test("exact value without keyword", () => {
    expect(d.scan("value is ABCPE1234F here").map((f) => f.name)).toEqual(["pan"]);
  });
  test("phone matches other formatting", () => {
    for (const s of ["9876543210", "98765-43210", "+919876543210", "+91 98765 43210"]) {
      expect(d.scan(`call ${s} now`).map((f) => f.name)).toEqual(["phone"]);
    }
  });
  test("phone does not match inside a longer number", () => {
    expect(d.scan("ts 19876543210123")).toEqual([]);
  });
  test("short vault value matches only as its own token", () => {
    const s = createDetector({ known: [{ name: "pin", value: "a1f" }] });
    expect(s.scan("id ctco_01a1b651-ca1f-7f63")).toEqual([]);
    expect(s.scan("pin: a1f.").map((f) => f.name)).toEqual(["pin"]);
  });
  test("short values use Unicode letter, digit, and underscore boundaries", () => {
    const pin = createDetector({ known: [{ name: "pin", value: "909" }] });
    for (const text of ["abc909def", "x_909_", "é909界"]) expect(pin.scan(text)).toEqual([]);
    for (const text of ["909!", "(909)", " 909 "]) expect(pin.scan(text).map(f => f.name)).toEqual(["pin"]);
    const id = createDetector({ known: [{ name: "id", value: "ABC123", category: "id" }] });
    for (const text of ["xABC123y", "_ABC123_", "éABC123界"]) expect(id.scan(text)).toEqual([]);
    for (const text of ["ABC123!", " ABC123 "]) expect(id.scan(text).map(f => f.name)).toEqual(["id"]);
  });
  test("own-list beats pattern on same span", () => {
    const f = d.scan(`OPENROUTER_API_KEY=${SECRET}`);
    expect(f).toHaveLength(1);
    expect(f[0]!.rule).toBe("known");
  });
  test("redact uses stable placeholders", () => {
    const a = d.redact("pan ABCPE1234F and ABCPE1234F").text;
    expect(a).toMatch(/^pan (\{\{vault:#[0-9a-f]{6}\}\}) and \1$/);
    expect(a).not.toContain("pan}}");
  });
});

describe("patterns need keywords for weak formats", () => {
  const d = createDetector();
  test("aadhaar with keyword is found", () => {
    expect(d.scan(`Aadhaar: ${AADHAAR.replace(/(\d{4})(?=\d)/g, "$1 ")}`).map((f) => f.rule)).toEqual(["aadhaar"]);
  });
  test("aadhaar-shaped number without keyword is ignored", () => {
    expect(d.scan(`id=${AADHAAR}&x=1`)).toEqual([]);
  });
  test("UUID fragments are ignored", () => {
    expect(d.scan(`aadhaar 550e8400-${AADHAAR.slice(0, 4)}-${AADHAAR.slice(4, 8)}-${AADHAAR.slice(8)}`)).toEqual([]);
  });
  test("PAN needs no keyword, only a valid holder code", () => {
    expect(d.scan("my Aadhaar ID is ABCPE1234F").map((f) => f.rule)).toEqual(["pan"]);
    expect(d.scan("sku ABCXE1234F")).toEqual([]);
  });
  test("phone needs keyword", () => {
    expect(d.scan("ts 9876543210 ms")).toEqual([]);
    expect(d.scan("mobile: 9876543210").map((f) => f.rule)).toEqual(["in_phone"]);
  });
  test("tokens need no keyword", () => {
    expect(d.scan(`x ${SECRET} y`).map((f) => f.rule)).toEqual(["openrouter_key"]);
    expect(d.scan("AKIAABCDEFGHIJKLMNOP").map((f) => f.rule)).toEqual(["aws_access_key"]);
  });
  test("hash is stable per detector and hides value", () => {
    const [a] = d.scan(`x ${SECRET}`);
    const [b] = d.scan(`y ${SECRET}`);
    expect(a!.hash).toBe(b!.hash);
    expect(a!.hash).not.toContain("a1b2");
  });
});

test("long scan results are cached without sharing mutable findings", () => {
  const detector = createDetector({ known: [{ name: "secret", value: "cache-secret" }], rules: [] });
  const text = `${"x".repeat(300)} cache-secret`;
  const first = detector.scan(text);
  const expected = first.map(f => ({ ...f }));
  first[0]!.hash = "changed";
  first.push({ ...first[0]! });
  expect(detector.scan(text)).toEqual(expected);
});

test("scan cache keeps context in its key", () => {
  const detector = createDetector();
  const text = `${"x".repeat(300)} ${AADHAAR}`;
  expect(detector.scan(text, "Aadhaar").map(f => f.rule)).toEqual(["aadhaar"]);
  expect(detector.scan(text, "unrelated")).toEqual([]);
});

// Strings of 32 to 255 chars use a second cache. Results must not depend on which cache, or no cache, served them.
test("short scan results are cached without sharing mutable findings", () => {
  const detector = createDetector({ known: [{ name: "secret", value: "cache-secret" }], rules: [] });
  for (const pad of [0, 19, 20, 100, 243, 244]) {
    const text = `${"x".repeat(pad)} cache-secret`;
    const first = detector.scan(text);
    const expected = [{ ...first[0]!, start: pad + 1, end: pad + 13, name: "secret" }];
    expect(first).toEqual(expected);
    first[0]!.hash = "changed";
    first.push({ ...first[0]! });
    expect(detector.scan(text)).toEqual(expected);
    expect(detector.scan(text)).toEqual(expected);
  }
});

test("short scan cache keeps context in its key and separates text from context", () => {
  const detector = createDetector();
  const text = `${"x".repeat(40)} ${AADHAAR}`;
  expect(detector.scan(text, "unrelated")).toEqual([]);
  expect(detector.scan(text, "Aadhaar").map(f => f.rule)).toEqual(["aadhaar"]);
  expect(detector.scan(text, "unrelated")).toEqual([]);
  expect(detector.scan(text)).toEqual([]);
  // The same characters split differently between text and context are different scans.
  expect(detector.scan(`${text} Aadhaar`, "").map(f => f.rule)).toEqual(["aadhaar"]);
  expect(detector.scan(text, " Aadhaar").map(f => f.rule)).toEqual(["aadhaar"]);
  expect(detector.scan(`${"y".repeat(40)} aadhaar`, AADHAAR)).toEqual([]);
});

describe("scanBody", () => {
  const d = createDetector({ known: [{ name: "pan", value: "ABCPE1234F" }] });
  test("Anthropic tool_result source and skipped blobs", () => {
    const body = {
      model: "x",
      messages: [
        { role: "user", content: [{ type: "tool_result", tool_use_id: "t1", content: [{ type: "text", text: "PAN ABCPE1234F" }] }] },
        { role: "assistant", content: [{ type: "thinking", thinking: "ok", signature: "ABCPE1234F" }] },
        { role: "user", content: [{ type: "image", source: { type: "base64", media_type: "image/png", data: "A".repeat(4000) } }] },
      ],
    };
    const r = scanBody(body, d);
    expect(r.findings.map((f) => f.source)).toEqual(["user/tool_result"]);
    expect(r.images).toBe(1);
  });
  test("OpenAI Responses function_call_output", () => {
    const body = { input: [{ type: "function_call_output", call_id: "c", output: "ABCPE1234F" }] };
    expect(scanBody(body, d).findings[0]!.source).toBe("-/function_call_output");
  });

  test("keyword context includes direct sibling keys and short string values", () => {
    const detector = createDetector();
    const body = { messages: [{ role: "user", content: { label: "Aadhaar", value: AADHAAR } }] };
    expect(scanBody(body, detector).findings.map(f => f.rule)).toContain("aadhaar");
    const unrelated = { messages: [{ role: "user", content: { label: "identifier", value: AADHAAR } }] };
    expect(scanBody(unrelated, detector).findings).toEqual([]);
  });
});

// The scan loop walks each regex itself (no matchAll clone per call). These cases pin the matchAll behaviour it must keep.
describe("scan loop", () => {
  const rule = (re: RegExp, check?: (v: string) => boolean) => ({ id: "custom", kind: "pii" as const, re, keyword: null, check });
  const starts = (text: string, re: RegExp) => [...text.matchAll(re)].map(m => [m.index, m.index + m[0].length]);

  test("finds the same matches as matchAll, also for empty matches and astral characters", () => {
    const text = "ab 12 \u{1F600}\u{1F600} cd 345 \u{1F600}";
    for (const re of [/\d*/g, /\d*/gu, /(?:)/gu, /\d+/g, /\d+/gy, /[a-z]?/giu, /\u{1F600}/gu]) {
      const found = createDetector({ rules: [rule(re)] }).scan(text).map(f => [f.start, f.end]);
      // scan() drops a pattern finding that ends inside an earlier one; empty matches at a covered end are among them.
      const expected = starts(text, re).filter(([, end], i, all) => all.slice(0, i).every(([, before]) => end! > before!));
      expect(found).toEqual(expected);
    }
  });

  test("starts at the beginning when the shared regex was left mid-text", () => {
    const re = /\d{3}/g;
    re.lastIndex = 5;
    const d = createDetector({ rules: [rule(re), rule(re)] });
    expect(d.scan("123 456").map(f => f.start)).toEqual([0, 4]);
    expect(d.scan("789").map(f => f.start)).toEqual([0]);
  });

  test("a rule check that scans again does not move the outer loop", () => {
    const re = /\d{3}/g;
    const inner = createDetector({ rules: [rule(re)] });
    const outer = createDetector({ rules: [rule(re, v => inner.scan(`${v} ${v}`).length === 2)] });
    expect(outer.scan("111 222 333").map(f => f.start)).toEqual([0, 4, 8]);
  });

  test("a pattern without the g flag is an error, as with matchAll", () => {
    expect(() => createDetector({ rules: [rule(/\d+/)] }).scan("12")).toThrow(TypeError);
  });

  test("known values match in order with no gaps", () => {
    const d = createDetector({ known: [{ name: "a", value: "alpha-value-1" }, { name: "b", value: "beta-value-22" }] });
    expect(d.scan("beta-value-22alpha-value-1 alpha-value-1").map(f => [f.name, f.start])).toEqual([["b", 0], ["a", 13], ["a", 27]]);
  });
});
