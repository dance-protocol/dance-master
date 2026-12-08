// Generates RFC 8785 (JCS) test vectors using JavaScript as the reference.
// JCS defines numbers and strings by ECMAScript's own serialisation, and key
// order by UTF-16 code units, which is exactly Array.prototype.sort's default.
// Run: node spec/vectors/jcs/gen_vectors.mjs > spec/vectors/jcs/vectors.json
import { createHash } from "node:crypto";

function canon(v) {
  if (v === null || typeof v !== "object") {
    if (typeof v === "number" && !Number.isFinite(v)) throw new Error("non-finite");
    return JSON.stringify(v);
  }
  if (Array.isArray(v)) return "[" + v.map(canon).join(",") + "]";
  const keys = Object.keys(v).sort();
  return "{" + keys.map((k) => JSON.stringify(k) + ":" + canon(v[k])).join(",") + "}";
}

function fromHex(hex) {
  const buf = Buffer.from(hex, "hex");
  return buf.readDoubleBE(0);
}

const cases = [];
const add = (name, value, inputText) => {
  const expected = canon(value);
  if (inputText !== undefined && canon(JSON.parse(inputText)) !== expected) {
    throw new Error(`input text for ${name} does not parse to the same value`);
  }
  cases.push({
    name,
    input: inputText ?? JSON.stringify(value),
    expected,
    sha256: createHash("sha256").update(expected, "utf8").digest("hex"),
  });
};

// RFC 8785 Appendix B number samples (IEEE-754 bit patterns), finite only.
const hexes = [
  "0000000000000000", "8000000000000000", "0000000000000001", "8000000000000001",
  "7fefffffffffffff", "ffefffffffffffff", "4340000000000000", "c340000000000000",
  "4430000000000000", "44b52d02c7e14af5", "44b52d02c7e14af6", "44b52d02c7e14af7",
  "444b1ae4d6e2ef4e", "444b1ae4d6e2ef4f", "444b1ae4d6e2ef50", "3eb0c6f7a0b5ed8c",
  "3eb0c6f7a0b5ed8d", "41b3de4355555553", "41b3de4355555554", "41b3de4355555555",
  "41b3de4355555556", "41b3de4355555557", "becbf647612f3696", "43143ff3c1cb0959",
];
for (const h of hexes) {
  const x = fromHex(h);
  // Input text: a round-trip literal; -0 is written as "-0.0" to exercise the sign rule.
  const text = Object.is(x, -0) ? "-0.0" : String(x).replace("e+", "e");
  add(`number ${h}`, x, text);
}

// Deterministic pseudo-random doubles across magnitudes.
let seed = 0x9e3779b9;
const rnd = () => ((seed = (seed * 1664525 + 1013904223) >>> 0) / 2 ** 32);
for (let i = 0; i < 200; i++) {
  const mag = Math.floor(rnd() * 60) - 30;
  const x = (rnd() - 0.5) * 10 ** mag;
  add(`random number ${i}`, x, String(x));
}
for (const x of [1, 10, 100, 1e20, 1e21, 1e-6, 1e-7, 0.1, 0.5, 1.5, 123456789012345680000, 2 ** 53 - 1, -(2 ** 53 - 1)]) {
  add(`edge number ${x}`, x, String(x));
}

// Strings: escapes, controls, non-ASCII left as is, astral characters.
const strings = [
  "", "plain", "quote\" back\\slash", "\b\f\n\r\t", "\u0000\u0001\u001f\u007f",
  "€$\u000f\nA'B\"\\\\\"/", "é ö ﬃ", "😀 emoji", "  ", "</script>",
];
strings.forEach((s, i) => add(`string ${i}`, s));

// RFC 8785 section 3.2.2 example and section 3.2.3 sorting example.
add("rfc example", {
  numbers: [333333333.33333329, 1e30, 4.50, 2e-3, 0.000000000000000000000000001],
  string: "€$\u000f\nA'B\"\\\\\"/",
  literals: [null, true, false],
}, '{"numbers":[333333333.33333329,1E30,4.50,2e-3,0.000000000000000000000000001],"string":"\\u20ac$\\u000F\\u000aA\'\\u0042\\u0022\\u005c\\\\\\"\\/","literals":[null,true,false]}');
add("rfc sorting", {
  "€": "Euro Sign", "\r": "Carriage Return", "דּ": "Hebrew Letter Dalet With Dagesh",
  "1": "One", "😀": "Emoji: Grinning Face", "\u0080": "Control", "ö": "Latin Small Letter O With Diaeresis",
});
add("nested", { b: [1, { d: true, c: null }], a: { z: "last", "": "empty key", A: 1 } });

const invalid = [
  { name: "duplicate key", input: '{"a":1,"a":2}' },
  { name: "lone high surrogate", input: '"\\ud800"' },
  { name: "lone low surrogate in key", input: '{"\\udc00":1}' },
];

process.stdout.write(JSON.stringify({ spec: "RFC 8785", generator: "node " + process.version, cases, invalid }, null, 1) + "\n");
