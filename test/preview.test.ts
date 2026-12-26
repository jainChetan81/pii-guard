import { describe, expect, test } from "bun:test";
import { createDetector, type Finding } from "../src/detector.ts";
import { maskText, maskValue, preview, previews } from "../src/preview.ts";
const maskValueShort = (v: string) => maskValue(v, "pan", "pii");

test("preview and context never carry raw values or digits", () => {
  const pan = ["ABCPE", "1234", "F"].join("");
  const key = "sk-ant-" + "a1B2c3D4e5F6g7H8i9J0kLmN";
  const vault = "hunter2-staging";
  const d = createDetector({ salt: "s", known: [{ name: "db", value: vault }] });
  const text = `My PAN is ${pan} and key ${key} pass ${vault} call 9876543210 now`;
  const all = d.scan(text);
  expect(all.length).toBeGreaterThanOrEqual(3);
  for (const f of all) {
    const { preview: p, context } = preview(text, f, all);
    for (const raw of [pan, key, vault, "9876543210", "1234"]) {
      expect(p).not.toContain(raw);
      expect(context).not.toContain(raw);
    }
    expect(context).not.toMatch(/\d{3}/);
    expect(context).toContain(p);
  }
  const k = all.find(f => f.rule === "anthropic_key")!;
  expect(preview(text, all.find(f => f.rule === "known")!, all).preview).toBe("•••••");
  expect(preview(text, k, all).preview).toBe("sk-ant-•••••LmN");
});

test("passwords, emails and short values show no raw part", () => {
  const d = createDetector({ salt: "s" });
  const pw = "correct-horse-battery";
  const mail = ["ananya.sharma", "corpmail.in"].join("@");
  const text = `password: ${pw} mail ${mail}`;
  const all = d.scan(text);
  const masks = all.map(f => preview(text, f, all));
  const joined = JSON.stringify(masks);
  for (const raw of [pw, "correct", "ery", "ananya", "sharma"]) expect(joined).not.toContain(raw);
  expect(masks.map(m => m.preview)).toContain("•••••@corpmail.in");
  expect(maskValueShort("AB12CD")).toBe("•••••");
});

test("overlapping findings never leak known values in preview or context", () => {
  const knownValue = "private-domain.test";
  const d = createDetector({ known: [{ name: "domain", value: knownValue }] });
  const text = `user@${knownValue}`;
  const all = d.scan(text);
  expect(all.some(f => f.rule === "email")).toBe(true);
  expect(all.some(f => f.rule === "known")).toBe(true);
  for (const f of all) {
    const result = preview(text, f, all);
    expect(result.preview).not.toContain(knownValue);
    expect(result.context).not.toContain(knownValue);
  }
});

test("maskText masks every finding and merges overlaps", () => {
  const pan = ["ABCPE", "1234", "F"].join("");
  const d = createDetector({ known: [{ name: "frag", value: "PE1234F" }] });
  const text = `Repeat this: PAN ${pan}, mail priya.sharma@corpmail.in end`;
  const out = maskText(text, d.scan(text));
  expect(out).toStartWith("Repeat this: PAN ");
  expect(out).toEndWith(" end");
  expect(out).toContain("•••••@corpmail.in");
  for (const raw of [pan, "PE1234F", "priya.sharma"]) expect(out).not.toContain(raw);
  expect(d.scan(out)).toEqual([]);
});

// previews() must return exactly what preview() returns for each finding; only the work per finding differs.
describe("previews", () => {
  const each = (text: string, findings: Finding[]) => findings.map(f => preview(text, f, findings));
  const finding = (start: number, end: number, rule = "email", kind = "pii"): Finding => ({ start, end, rule, kind, hash: `${start}-${end}` });

  test("matches preview() on a text with many findings", () => {
    const detector = createDetector({ known: [{ name: "host", value: "build-host-7" }] });
    const lines = Array.from({ length: 400 }, (_, i) => `row ${i} user${i}@corp${i % 7}.test from 34.${1 + (i % 200)}.${i % 250}.${1 + (i % 9)} on build-host-7 phone 98765${String(10000 + i)}`);
    for (const text of [lines.join("\n"), lines.join(" "), lines.slice(0, 9).join("")]) {
      const findings = detector.scan(text);
      expect(findings.length).toBeGreaterThan(8);
      expect(previews(text, findings)).toEqual(each(text, findings));
    }
  });

  test("matches preview() for overlapping, nested, touching, unsorted and out-of-range findings", () => {
    const text = "0123456789 abcdefghij 0123456789 klmnopqrst 0123456789 uvwxyz 0123456789 0123456789 0123456789".repeat(3);
    const sets: Finding[][] = [
      // One long span that covers many later ones, then nested and touching spans.
      [finding(0, 200, "private_key", "secret"), ...Array.from({ length: 30 }, (_, i) => finding(5 + i * 6, 9 + i * 6)), finding(9, 11), finding(11, 30)],
      // Not sorted by start, with equal starts and duplicates.
      [finding(120, 130), finding(10, 40), finding(10, 12), finding(60, 61), finding(10, 40), finding(118, 125, "known", "known"), finding(41, 60), finding(200, 260), finding(0, 3), finding(255, 270)],
      // Windows that meet the text edges, and spans past the end.
      [finding(0, 1), finding(1, 2), finding(2, 3), finding(19, 22), finding(23, 43), finding(44, 45), finding(text.length - 3, text.length), finding(text.length - 30, text.length - 3), finding(text.length - 1, text.length + 20)],
    ];
    for (const findings of sets) {
      expect(findings.length).toBeGreaterThanOrEqual(8);
      expect(previews(text, findings)).toEqual(each(text, findings));
    }
  });

  test("short lists take the direct path with the same result", () => {
    const text = "mail a@corp.test and b@corp.test, 12345";
    const findings = createDetector().scan(text);
    expect(previews(text, findings)).toEqual(each(text, findings));
    expect(previews(text, [])).toEqual([]);
  });
});
