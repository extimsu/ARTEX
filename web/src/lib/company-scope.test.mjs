import assert from "node:assert/strict";
import test from "node:test";

const {
  MAX_COMPANY_SCOPE_VALUE_LENGTH,
  classifyCompanyScopeLine,
  companyScopeRuleError,
  isCompanyScopeKind,
  normalizeCompanyScopeValue,
  parseCompanyScopeText,
} = await import("./company-scope.ts");

const err = (kind, value) => companyScopeRuleError({ kind, value });
const tooLong = "a".repeat(MAX_COMPANY_SCOPE_VALUE_LENGTH + 1);

test("isCompanyScopeKind accepts only the known kinds", () => {
  for (const kind of ["domain", "ip", "cidr", "icp", "keyword"]) assert.equal(isCompanyScopeKind(kind), true);
  for (const value of ["url", "", 1, null, undefined]) assert.equal(isCompanyScopeKind(value), false);
});

test("empty and over-long values are rejected for every kind", () => {
  assert.equal(err("keyword", "   "), "Please enter a scope value");
  assert.equal(err("keyword", tooLong), "At most 1024 characters");
  // Length counts code points, not UTF-16 units.
  assert.equal(err("keyword", "😀".repeat(MAX_COMPANY_SCOPE_VALUE_LENGTH)), "");
});

test("domain rules accept hosts, URLs and wildcards, and reject IPs and bad labels", () => {
  for (const value of [
    "example.com",
    "https://Example.com/path?q=1",
    "//cdn.example.com",
    "*.example.com",
    "a-b.example.co",
  ]) {
    assert.equal(err("domain", value), "", value);
  }
  assert.equal(err("domain", "exa mple.com"), "Enter a valid domain or URL without spaces");
  for (const value of [
    "localhost",
    "-bad.example.com",
    "bad-.example.com",
    "a..b.com",
    "1.2.3.4",
    "*.1.2.3.4",
    "http://",
    `${"a".repeat(64)}.com`,
  ]) {
    assert.equal(err("domain", value), "Enter a valid domain or URL", value);
  }
});

test("ip rules accept IPv4 and IPv6 forms and reject malformed addresses", () => {
  for (const value of [
    "10.0.0.1",
    "0.0.0.0",
    "::1",
    "::",
    "2001:db8::1",
    "::ffff:1.2.3.4",
    "1:2:3:4:5:6:7:8",
    "1:2:3:4:5:6:1.2.3.4",
  ]) {
    assert.equal(err("ip", value), "", value);
  }
  for (const value of [
    "256.1.1.1",
    "01.2.3.4",
    "1.2.3",
    "1:2:3:4:5:6:7:8:9",
    "1::2::3",
    "1:::2",
    "2001:db8::g",
    "1.2.3.4::1",
  ]) {
    assert.equal(err("ip", value), "Enter a valid IP", value);
  }
});

test("cidr rules enforce the address and the prefix bounds", () => {
  assert.equal(err("cidr", "10.0.0.0/16"), "");
  assert.equal(err("cidr", "10.0.0.0/32"), "");
  assert.equal(err("cidr", "2001:db8::/32"), "");
  assert.equal(err("cidr", "2001:db8::/128"), "");
  assert.equal(err("cidr", "10.0.0.0/15"), "IPv4 prefix must be between /16 and /32");
  assert.equal(err("cidr", "10.0.0.0/33"), "IPv4 prefix must be between /16 and /32");
  assert.equal(err("cidr", "2001:db8::/31"), "IPv6 prefix must be between /32 and /128");
  assert.equal(err("cidr", "2001:db8::/129"), "IPv6 prefix must be between /32 and /128");
  for (const value of ["10.0.0.0", "/24", "10.0.0.0/x", "10.0.0.0/-1", "example.com/24"]) {
    assert.equal(err("cidr", value), "Enter a valid CIDR network", value);
  }
});

test("icp and keyword rules only need a value", () => {
  assert.equal(err("icp", "ICP 12345"), "");
  assert.equal(err("keyword", "Acme Corp"), "");
});

test("classifyCompanyScopeLine detects the kind of a free-text line", () => {
  const rule = (raw) => classifyCompanyScopeLine(raw, 1).rule;
  assert.deepEqual(rule("  10.0.0.0/24 "), { kind: "cidr", value: "10.0.0.0/24" });
  assert.deepEqual(rule("1.2.3.4"), { kind: "ip", value: "1.2.3.4" });
  assert.deepEqual(rule("2001:db8::1"), { kind: "ip", value: "2001:db8::1" });
  // A URL whose host is an address becomes an ip rule holding just the address.
  assert.deepEqual(rule("https://1.2.3.4/login"), { kind: "ip", value: "1.2.3.4" });
  assert.deepEqual(rule("https://[2001:db8::1]:8443/"), { kind: "ip", value: "2001:db8::1" });
  assert.deepEqual(rule("Example.com"), { kind: "domain", value: "Example.com" });
  assert.deepEqual(rule("https://app.example.com/x"), { kind: "domain", value: "https://app.example.com/x" });
  assert.deepEqual(rule("ICP filing 12345"), { kind: "icp", value: "ICP filing 12345" });
  assert.deepEqual(rule("京ICP备12345号"), { kind: "icp", value: "京ICP备12345号" });
  assert.deepEqual(rule("Acme Corp"), { kind: "keyword", value: "Acme Corp" });
  assert.deepEqual(rule("acme"), { kind: "keyword", value: "acme" });
});

test("classifyCompanyScopeLine reports lines that look like an address but are not valid", () => {
  assert.deepEqual(classifyCompanyScopeLine("999.1.1.1", 4), { line: 4, error: "Enter a valid IP" });
  assert.deepEqual(classifyCompanyScopeLine("10.0.0.0/8", 2), {
    line: 2,
    error: "IPv4 prefix must be between /16 and /32",
  });
  assert.deepEqual(classifyCompanyScopeLine("999.1.1.1/24", 3), { line: 3, error: "Enter a valid CIDR network" });
  assert.deepEqual(classifyCompanyScopeLine("bad_label.com", 5), { line: 5, error: "Enter a valid domain or URL" });
  assert.deepEqual(classifyCompanyScopeLine(tooLong, 6), { line: 6, error: "At most 1024 characters" });
});

test("classifyCompanyScopeLine keeps a preserved rule's kind and validates against it", () => {
  assert.deepEqual(classifyCompanyScopeLine(" acme.com ", 3, { kind: "keyword", value: "acme.com" }), {
    line: 3,
    rule: { kind: "keyword", value: "acme.com" },
  });
  assert.deepEqual(classifyCompanyScopeLine("acme", 1, { kind: "ip", value: "acme" }), {
    line: 1,
    error: "Enter a valid IP",
  });
});

test("parseCompanyScopeText skips blank lines but keeps their line numbers", () => {
  assert.deepEqual(parseCompanyScopeText("example.com\n\n  10.0.0.1  \r\n999.1.1.1\n"), {
    rules: [
      { kind: "domain", value: "example.com" },
      { kind: "ip", value: "10.0.0.1" },
    ],
    errors: [{ line: 4, error: "Enter a valid IP" }],
  });
  assert.deepEqual(parseCompanyScopeText(""), { rules: [], errors: [] });
});

test("parseCompanyScopeText hands each preserved rule to one matching line only", () => {
  const parsed = parseCompanyScopeText("acme.com\nacme.com", {
    preservedRules: [{ kind: "keyword", value: " acme.com" }],
  });
  assert.deepEqual(parsed.rules, [
    { kind: "keyword", value: "acme.com" },
    { kind: "domain", value: "acme.com" },
  ]);
});

test("normalizeCompanyScopeValue canonicalises each kind", () => {
  const norm = (kind, value) => normalizeCompanyScopeValue({ kind, value });
  assert.equal(norm("domain", "https://WWW.Example.com./x"), "www.example.com");
  assert.equal(norm("domain", "*.Example.com"), "example.com");
  assert.equal(norm("domain", " http:// "), "http://");
  assert.equal(norm("icp", " ICP 123 号 "), "icp123号");
  assert.equal(norm("keyword", "  Acme   Corp "), "acme corp");
  assert.equal(norm("ip", "2001:DB8::1"), "2001:db8::1");
  assert.equal(norm("cidr", "2001:DB8::/32"), "2001:db8::/32");
});
