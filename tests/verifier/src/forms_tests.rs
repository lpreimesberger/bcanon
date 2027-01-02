// SPDX-FileCopyrightText: 2026 Creative Artistic Technology Camp
// SPDX-License-Identifier: MIT
//! Cases on both sides of every rule. The small ones are also in vectors/forms.jsonl, for other implementations.
//! After a change here, `FORM_VECTORS_DIR=vectors cargo test forms` writes that file again, and next to it
//! forms-all.jsonl, which has the large cases too and stays out of git. Names that start with "reading:" mark a choice
//! where MESSAGE_FORMS.md leaves room for another.

use super::*;
use crate::relay::hex;
use serde_json::json;

const SEQ: u64 = 7;
/// Larger payloads stay out of vectors/forms.jsonl.
const SMALL: usize = 5000;

struct Case {
    name: String,
    kind: String,
    seq: u64,
    payload: Vec<u8>,
    ok: bool,
}

impl Case {
    fn line(&self) -> String {
        format!(
            "{{\"name\":{},\"kind\":{},\"seq\":{},\"payload_hex\":\"{}\",\"ok\":{}}}\n",
            json!(self.name),
            json!(self.kind),
            self.seq,
            hex(&self.payload),
            self.ok
        )
    }
}

/// Members in order, each value as raw JSON.
type Members = Vec<(String, String)>;

fn members(list: &[(&str, &str)]) -> Members {
    let own = |(k, v): &(&str, &str)| (k.to_string(), v.to_string());
    list.iter().map(own).collect()
}

/// Replaces a member, or adds it at the end.
fn set(m: &Members, name: &str, raw: &str) -> Members {
    let mut m = m.clone();
    match m.iter_mut().find(|(n, _)| n == name) {
        Some((_, v)) => *v = raw.into(),
        None => m.push((name.into(), raw.into())),
    }
    m
}

fn without(m: &Members, name: &str) -> Members {
    m.iter().filter(|(n, _)| n != name).cloned().collect()
}

fn object(m: &Members) -> String {
    let list: Vec<String> = m.iter().map(|(n, v)| format!("\"{n}\":{v}")).collect();
    format!("{{{}}}", list.join(","))
}

fn quote(s: &str) -> String {
    format!("\"{s}\"")
}

fn hash(digit: &str) -> String {
    quote(&digit.repeat(64))
}

fn base(kind: &str) -> Members {
    match kind {
        "advisory" => members(&[
            ("target_hash", &hash("a")),
            ("severity", "\"security\""),
            ("title", "\"Traps on empty input\""),
            ("description", "\"Calls div with 0.\""),
            ("seq", "7"),
        ]),
        "runtime_advisory" => members(&[
            ("component", "\"binaric\""),
            ("affected_before", "\"0.1+59\""),
            ("severity", "\"critical\""),
            ("title", "\"Sandbox escape\""),
            ("description", "\"Update now.\""),
            ("seq", "7"),
        ]),
        "advisory_response" => members(&[
            ("advisory_hash", &hash("b")),
            ("status", "\"disputed\""),
            ("rationale", "\"Works as specified.\""),
            ("seq", "7"),
        ]),
        _ => members(&[
            ("target_hash", &hash("a")),
            ("severity", "\"bug\""),
            ("reason", "\"Wrong results.\""),
            ("seq", "7"),
        ]),
    }
}

fn expected() -> Members {
    members(&[("kind", "\"trap\""), ("detail", "\"div by zero\"")])
}

fn witness() -> Members {
    let e = object(&expected());
    members(&[("target_hash", &hash("a")), ("expected", &e)])
}

/// A bundle with the given rows in its section table, and `body` bytes after it.
fn bnr(rows: &[(u16, u64, u64)], body: usize) -> Vec<u8> {
    let mut out = b"BINARIC\0\x01\0\x03\0\0\0".to_vec();
    out.extend((rows.len() as u16).to_le_bytes());
    for (kind, start, len) in rows {
        out.extend(kind.to_le_bytes());
        out.extend(start.to_le_bytes());
        out.extend(len.to_le_bytes());
    }
    out.resize(out.len() + body, 0);
    out
}

/// Sections of 8 bytes, one after the other.
fn sections(kinds: &[u16]) -> Vec<(u16, u64, u64)> {
    let first = 16 + 18 * kinds.len() as u64;
    let row = |(i, k): (usize, &u16)| (*k, first + 8 * i as u64, 8);
    kinds.iter().enumerate().map(row).collect()
}

/// Puts more in front of a name, but after the "reading: " that it may start with.
fn put_before(more: &str, name: &str) -> String {
    match name.strip_prefix("reading: ") {
        Some(rest) => format!("reading: {more}{rest}"),
        None => format!("{more}{name}"),
    }
}

#[derive(Default)]
struct Cases(Vec<Case>);

impl Cases {
    fn raw(&mut self, ok: bool, name: &str, kind: &str, payload: impl Into<Vec<u8>>) {
        let name = put_before(&format!("{kind}: "), name);
        let (kind, payload) = (kind.to_string(), payload.into());
        self.0.push(Case {
            name,
            kind,
            seq: SEQ,
            payload,
            ok,
        });
    }

    /// The base payload of a kind with one member set.
    fn set(&mut self, ok: bool, name: &str, kind: &str, field: &str, raw: &str) {
        let name = put_before(&format!("{field} "), name);
        self.raw(ok, &name, kind, object(&set(&base(kind), field, raw)));
    }

    fn witness(&mut self, ok: bool, name: &str, w: &Members) {
        self.set(ok, name, "advisory", "witness", &object(w));
    }

    fn witness_field(&mut self, ok: bool, name: &str, field: &str, raw: &str) {
        self.witness(
            ok,
            &put_before(&format!("{field} "), name),
            &set(&witness(), field, raw),
        );
    }

    fn expected(&mut self, ok: bool, name: &str, e: &Members) {
        self.witness_field(ok, name, "expected", &object(e));
    }

    fn bundle(&mut self, ok: bool, name: &str, raw: &[u8]) {
        self.witness_field(ok, name, "store_bundle_hex", &quote(&hex(raw)));
    }
}

/// Every rule that holds for any object: `wrap` puts one into a payload.
fn object_rules(
    c: &mut Cases,
    kind: &str,
    at: &str,
    m: &Members,
    optional: &[&str],
    wrap: &dyn Fn(String) -> String,
) {
    let mut add = |ok, name: String, o: String| c.raw(ok, &format!("{at}{name}"), kind, wrap(o));
    add(true, "valid".into(), object(m));
    add(
        true,
        "members reversed".into(),
        object(&m.iter().rev().cloned().collect()),
    );
    add(false, "unknown field".into(), object(&set(m, "extra", "1")));
    add(false, "empty object".into(), "{}".into());
    add(false, "array instead".into(), "[]".into());
    for (name, value) in m {
        if !optional.contains(&name.as_str()) {
            add(false, format!("{name} missing"), object(&without(m, name)));
        }
        add(false, format!("{name} null"), object(&set(m, name, "null")));
        add(
            false,
            format!("{name} boolean"),
            object(&set(m, name, "true")),
        );
        let mut twice = m.clone();
        twice.push((name.clone(), value.clone()));
        add(false, format!("{name} repeated"), object(&twice));
        let escaped = format!("\\u{:04x}{}", name.as_bytes()[0], &name[1..]);
        let rename = |(n, v): &(String, String)| {
            (
                if n == name {
                    escaped.clone()
                } else {
                    n.clone()
                },
                v.clone(),
            )
        };
        add(
            false,
            format!("name of {name} escaped"),
            object(&m.iter().map(rename).collect()),
        );
        twice.last_mut().unwrap().0 = escaped.clone();
        add(
            false,
            format!("{name} repeated with an escape"),
            object(&twice),
        );
        add(
            false,
            format!("name of {name} in upper case"),
            object(m).replace(&quote(name), &quote(&name.to_uppercase())),
        );
    }
}

fn hash_rules(c: &mut Cases, kind: &str, field: &str) {
    let digits = "0123456789abcdef".repeat(4);
    c.set(true, "with every digit", kind, field, &quote(&digits));
    c.set(
        false,
        "in upper case",
        kind,
        field,
        &quote(&digits.to_uppercase()),
    );
    c.set(false, "of 63 digits", kind, field, &quote(&digits[1..]));
    c.set(
        false,
        "of 65 digits",
        kind,
        field,
        &quote(&format!("{digits}0")),
    );
    c.set(false, "of 62 digits", kind, field, &quote(&digits[2..]));
    c.set(
        false,
        "with a g",
        kind,
        field,
        &quote(&format!("g{}", &digits[1..])),
    );
    c.set(
        false,
        "with a space",
        kind,
        field,
        &quote(&format!(" {}", &digits[1..])),
    );
    c.set(false, "empty", kind, field, "\"\"");
    c.set(false, "as number", kind, field, "1");
    c.set(
        false,
        "with an escaped digit",
        kind,
        field,
        &quote(&format!("\\u0030{}", &digits[1..])),
    );
}

fn choice_rules(c: &mut Cases, kind: &str, field: &str, words: &[&str]) {
    for word in words {
        c.set(true, word, kind, field, &quote(word));
    }
    let word = words[0];
    let escaped = format!("\\u{:04x}{}", word.as_bytes()[0], &word[1..]);
    for (name, value) in [
        ("empty", String::new()),
        ("unlisted", "other".into()),
        ("capitalised", word.to_uppercase()),
        ("with a space", format!("{word} ")),
        ("escaped", escaped),
    ] {
        c.set(false, name, kind, field, &quote(&value));
    }
    c.set(
        false,
        "as array",
        kind,
        field,
        &format!("[{}]", quote(word)),
    );
}

fn text_rules(c: &mut Cases, kind: &str, field: &str, max: usize, long: bool) {
    let mut add = |ok, name: &str, text: &str| c.set(ok, name, kind, field, &quote(text));
    add(true, "of 1 byte", "x");
    add(false, "empty", "");
    add(true, "at the limit", &"x".repeat(max));
    add(false, "over the limit", &"x".repeat(max + 1));
    add(
        true,
        "at the limit in 2-byte characters",
        &"\u{e9}".repeat(max / 2),
    );
    add(
        false,
        "over the limit in bytes, not characters",
        &"\u{e9}".repeat(max / 2 + 1),
    );
    add(
        true,
        "at the limit after unescaping",
        &format!("\\u0078{}", "x".repeat(max - 1)),
    );
    add(
        false,
        "over the limit after unescaping",
        &format!("\\u00e9{}", "x".repeat(max - 1)),
    );
    add(
        true,
        "with an emoji, 4 bytes, at the limit",
        &format!("\u{1f600}{}", "x".repeat(max - 4)),
    );
    add(
        false,
        "with an emoji, 4 bytes, over the limit",
        &format!("\u{1f600}{}", "x".repeat(max - 3)),
    );
    add(
        false,
        "with an emoji as a pair of escapes",
        "\\ud83d\\ude00",
    );
    add(false, "with the last pair", "\\uDBFF\\uDFFF");
    add(
        true,
        "with the characters around the pairs",
        "\\ud7ff\\ue000",
    );
    add(true, "with a backslash before ud83d", "\\\\ud83d");
    add(
        true,
        "with quote, slash and backslash escaped",
        "\\\"\\/\\\\",
    );
    for (name, blank) in [
        ("of spaces", "  "),
        ("of an escaped space", "\\u0020"),
        ("of tab and line feed", "\\t\\n"),
        ("of spaces, tab and line feed", " \\t\\n "),
    ] {
        add(false, name, blank);
    }
    add(true, "reading: of a no-break space", "\u{a0}");
    add(long, "with a tab", "a\\tb");
    add(long, "with a line feed", "a\\nb");
    add(long, "with a line feed as \\u000a", "a\\u000ab");
    for c in [
        "\\u0000", "\\b", "\\u000b", "\\f", "\\r", "\\u001b", "\\u001f",
    ] {
        add(false, &format!("with {c}"), &format!("a{c}b"));
    }
    for (c, ok) in [
        ('\u{7e}', true),
        ('\u{7f}', false),
        ('\u{80}', false),
        ('\u{85}', false),
        ('\u{9f}', false),
        ('\u{a0}', true),
        ('\u{200e}', true),
        ('\u{2029}', true),
        ('\u{202a}', false),
        ('\u{202c}', false),
        ('\u{202e}', false),
        ('\u{202f}', true),
        ('\u{2065}', true),
        ('\u{2066}', false),
        ('\u{2069}', false),
        ('\u{206a}', true),
        ('\u{feff}', true),
        ('\u{ffff}', true),
        ('\u{10ffff}', true),
    ] {
        let code = u32::from(c);
        add(ok, &format!("with U+{code:04X}"), &format!("a{c}b"));
        if code < 0x10000 {
            add(
                ok,
                &format!("with U+{code:04X} escaped"),
                &format!("a\\u{code:04x}b"),
            );
        }
    }
    add(false, "with a raw line feed", "a\nb");
    add(false, "with a raw tab", "a\tb");
    add(false, "with a raw U+0000", "a\0b");
    add(false, "with half a surrogate pair", "a\\ud83d");
    add(false, "with the second half of a pair", "a\\ude00");
    add(false, "with a pair in the wrong order", "\\ude00\\ud83d");
    add(false, "with an unknown escape", "\\x41");
    add(false, "with a short escape", "\\u41");
    c.set(false, "as number", kind, field, "1");
    c.set(false, "as array", kind, field, "[\"x\"]");
}

fn payload_rules(c: &mut Cases, kind: &str) {
    let m = base(kind);
    let valid = object(&m);
    object_rules(c, kind, "", &m, &[], &|o| o);
    for (name, text) in [
        ("space first", format!(" {valid}")),
        ("line feed last", format!("{valid}\n")),
        ("space after a brace", valid.replacen('{', "{ ", 1)),
        ("space after a colon", valid.replacen(':', ": ", 1)),
        ("space before a colon", valid.replacen(':', " :", 1)),
        ("space after a comma", valid.replacen(",\"", ", \"", 1)),
        ("tab before the end", valid.replace('}', "\t}")),
        (
            "carriage return after a comma",
            valid.replacen(",\"", ",\r\"", 1),
        ),
        ("no bytes", String::new()),
        ("two objects", format!("{valid}{valid}")),
        ("comma after the last member", valid.replace('}', ",}")),
        ("comma after the object", format!("{valid},")),
        ("end missing", valid[..valid.len() - 1].into()),
        ("byte order mark", format!("\u{feff}{valid}")),
        ("comment", format!("{valid}//")),
        ("string instead", "\"x\"".into()),
        ("null instead", "null".into()),
        ("object in an array", format!("[{valid}]")),
    ] {
        c.raw(false, name, kind, text);
    }
    let (head, tail) = valid.split_once("seq").unwrap();
    for (name, bytes) in [
        ("a stray byte", &b"\xff"[..]),
        ("an overlong slash", b"\xc0\xaf"),
        ("a surrogate", b"\xed\xa0\x80"),
    ] {
        // Inside the string before `seq`, so that nothing else is wrong with it.
        let (head, tail) = (&head[..head.len() - 3], &format!("\",\"seq{tail}"));
        let raw = [head.as_bytes(), bytes, tail.as_bytes()].concat();
        c.raw(false, &format!("UTF-8 with {name}"), kind, raw);
    }
    for raw in [
        "8",
        "6",
        "07",
        "-7",
        "+7",
        "7.0",
        "7e0",
        "0.7e1",
        "\"7\"",
        "18446744073709551623",
        "[7]",
        "0x7",
        "7_",
    ] {
        c.set(false, &format!("as {raw}"), kind, "seq", raw);
    }
}

fn advisory(c: &mut Cases) {
    let k = "advisory";
    text_rules(c, k, "title", 256, false);
    text_rules(c, k, "description", 16384, true);
    hash_rules(c, k, "target_hash");
    choice_rules(c, k, "severity", SEVERITY);
    let w = witness();
    let wrap = |o: String| object(&set(&base(k), "witness", &o));
    let more = [
        ("args", "[]"),
        ("fuel", "1"),
        (
            "store_bundle_hex",
            &quote(&hex(&bnr(&sections(&[1, 2, 3, 4]), 32))),
        ),
    ];
    let full = more.iter().fold(w.clone(), |w, (n, v)| set(&w, n, v));
    object_rules(
        c,
        k,
        "witness: ",
        &full,
        &["args", "fuel", "store_bundle_hex"],
        &wrap,
    );
    object_rules(c, k, "expected: ", &expected(), &["detail"], &|o| {
        wrap(object(&set(&w, "expected", &o)))
    });
    // `detail` is optional for one kind only.
    c.expected(
        false,
        "trap without detail",
        &without(&expected(), "detail"),
    );
    c.witness(false, "has a space", &set(&w, "args", "[\"a\", \"b\"]"));
    c.witness_field(false, "of another cell", "target_hash", &hash("b"));
    c.witness_field(false, "in upper case", "target_hash", &hash("A"));

    let args = |list: &[String]| {
        format!(
            "[{}]",
            list.iter().map(|a| quote(a)).collect::<Vec<_>>().join(",")
        )
    };
    for (ok, name, list) in [
        (true, "of 64 strings", vec!["x".to_string(); 64]),
        (false, "of 65 strings", vec![String::new(); 65]),
        (
            true,
            "blank and with refused characters",
            vec![" ".into(), "\\u0000\\u001b\u{7f}\u{202e}".into()],
        ),
        (false, "with half a surrogate pair", vec!["\\ud800".into()]),
        (
            false,
            "with a pair of escapes",
            vec!["\\ud83d\\ude00".into()],
        ),
        (true, "with an emoji", vec!["\u{1f600}".into()]),
        (true, "of 65536 bytes", vec!["x".repeat(65536)]),
        (false, "of 65537 bytes", vec!["x".repeat(65537)]),
        (true, "of 65536 bytes together", vec!["x".repeat(1024); 64]),
        (
            false,
            "of 65537 bytes together",
            vec!["x".repeat(32768), "x".repeat(32769)],
        ),
        (
            true,
            "of 65536 bytes after unescaping",
            vec!["\\u00e9".repeat(32768)],
        ),
        (
            false,
            "of 65538 bytes after unescaping",
            vec!["\\u00e9".repeat(32769)],
        ),
    ] {
        c.witness_field(ok, name, "args", &args(&list));
    }
    for raw in [
        "[1]",
        "[null]",
        "[[\"x\"]]",
        "{}",
        "\"x\"",
        "[\"x\",]",
        "[,]",
    ] {
        c.witness_field(false, &format!("as {raw}"), "args", raw);
    }
    for (ok, raw) in [
        (true, "1"),
        (true, "10000000"),
        (false, "0"),
        (false, "10000001"),
        (false, "01"),
        (false, "-1"),
        (false, "1.0"),
        (false, "1e3"),
        (false, "\"1\""),
        (false, "18446744073709551617"),
    ] {
        c.witness_field(ok, &format!("as {raw}"), "fuel", raw);
    }
    for kind in ["trap", "wrong_output", "out_of_fuel"] {
        let e = members(&[("kind", &quote(kind))]);
        let free = kind == "out_of_fuel";
        c.expected(free, &format!("{kind} with no detail"), &e);
        for (ok, name, detail) in [
            (free, "empty detail", String::new()),
            (true, "detail of 1 byte", "x".into()),
            (true, "detail of 4096 bytes", "x".repeat(4096)),
            (false, "detail of 4097 bytes", "x".repeat(4097)),
            (
                true,
                "detail of 4096 bytes after unescaping",
                format!("\\n{}", "x".repeat(4095)),
            ),
            (true, "reading: blank detail", " ".into()),
            (
                true,
                "detail with refused characters",
                "\\u0000\\r\u{7f}\u{202e}".into(),
            ),
        ] {
            let text = object(&set(
                &base(k),
                "witness",
                &object(&set(
                    &w,
                    "expected",
                    &object(&set(&e, "detail", &quote(&detail))),
                )),
            ));
            c.raw(ok, &put_before(&format!("{kind} with "), name), k, text);
        }
    }
    for raw in ["\"other\"", "\"\"", "\"Trap\"", "\"\\u0074rap\"", "1"] {
        c.expected(
            false,
            &format!("kind as {raw}"),
            &set(&expected(), "kind", raw),
        );
    }
    bundles(c);
}

fn bundles(c: &mut Cases) {
    let four = [1, 2, 3, 4];
    let good = bnr(&sections(&four), 32);
    c.bundle(true, "valid", &good);
    c.bundle(
        true,
        "with sections to skip",
        &bnr(&sections(&[1, 2, 3, 4, 0x8001, 0xffff]), 48),
    );
    c.bundle(
        true,
        "reading: with its table in another order",
        &bnr(&sections(&[4, 3, 2, 1]), 32),
    );
    let mut rows = sections(&four);
    rows[3].2 = 0;
    c.bundle(true, "with an empty section", &bnr(&rows, 24));
    c.bundle(false, "cut short", &good[..good.len() - 1]);
    c.bundle(false, "with a byte more", &[&good[..], &[0]].concat());
    c.bundle(
        false,
        "with an unknown critical section",
        &bnr(&sections(&[1, 2, 3, 4, 5]), 40),
    );
    c.bundle(
        false,
        "with a section repeated",
        &bnr(&sections(&[1, 2, 3, 4, 4]), 40),
    );
    c.bundle(
        false,
        "with a skipped section repeated",
        &bnr(&sections(&[1, 2, 3, 4, 0x8001, 0x8001]), 48),
    );
    c.bundle(
        false,
        "reading: without OBJECTS",
        &bnr(&sections(&[1, 2, 4]), 24),
    );
    c.bundle(false, "reading: without sections", &bnr(&[], 0));
    for (name, row) in [
        ("with sections that overlap", (4, 88 + 20, 12)),
        ("with a section in the table", (4, 80, 8)),
        ("with a section past the end", (4, 88 + 24, 9)),
        ("with a section that overflows", (4, u64::MAX, 2)),
        ("with a section of 2^63 bytes", (4, 88 + 24, 1 << 63)),
    ] {
        let mut rows = sections(&four);
        rows[3] = row;
        c.bundle(false, name, &bnr(&rows, 32));
    }
    let mut gap = sections(&four);
    gap[3].1 += 8;
    c.bundle(false, "with a gap between sections", &bnr(&gap, 40));
    for (name, at, byte) in [
        ("with another magic", 0, b'X'),
        ("with bundle version 2", 8, 2),
        ("reading: with hash version 2", 10, 2),
        ("reading: with hash version 4", 10, 4),
    ] {
        let mut bad = good.clone();
        bad[at] = byte;
        c.bundle(false, name, &bad);
    }
    for n in [0, 7, 15, 16, 40] {
        c.bundle(false, &format!("of its first {n} bytes"), &good[..n]);
    }
    let text = hex(&good);
    c.witness_field(
        false,
        "in upper case",
        "store_bundle_hex",
        &quote(&text.replace("42494e", "42494E")),
    );
    c.witness_field(
        false,
        "with an odd digit",
        "store_bundle_hex",
        &quote(&format!("{text}0")),
    );
    c.witness_field(
        false,
        "with a space",
        "store_bundle_hex",
        &quote(&format!("{text} ")),
    );
}

fn runtime(c: &mut Cases) {
    let k = "runtime_advisory";
    text_rules(c, k, "title", 256, false);
    text_rules(c, k, "description", 16384, true);
    choice_rules(c, k, "severity", SEVERITY);
    choice_rules(
        c,
        k,
        "component",
        &["binaric", "binaric-ui", "binaric-embed", "any"],
    );
    choice_rules(c, k, "os", &["any", "linux", "windows", "macos"]);
    for (ok, r) in [
        (true, "0.1+59"),
        (true, "v0.1+59"),
        (true, "0.0+0"),
        (true, "4294967295.4294967295+18446744073709551615"),
        (false, "4294967296.0+0"),
        (false, "0.4294967296+0"),
        (false, "0.0+18446744073709551616"),
        (false, ""),
        (false, "v"),
        (false, "0.1"),
        (false, "0+1"),
        (false, ".1+59"),
        (false, "0.+59"),
        (false, "0.1+"),
        (false, "0.1.2+59"),
        (false, "0.1+59+1"),
        (false, "V0.1+59"),
        (false, "vv0.1+59"),
        (false, "v 0.1+59"),
        (false, "0.1+59 "),
        (false, "0.1+DEV"),
        (false, "0.1-59"),
        (false, "0.-1+59"),
        (false, "0.1++59"),
        (false, "+0.1+59"),
        (false, "0.1+\u{665}"),
        (true, "0.10+100"),
        (false, "00.1+59"),
        (false, "0.01+59"),
        (false, "0.1+059"),
        (false, "0.1+00"),
    ] {
        c.set(ok, &format!("as '{r}'"), k, "affected_before", &quote(r));
    }
    c.set(
        false,
        "with leading zeros",
        k,
        "affected_before",
        "\"00.01+0059\"",
    );
    c.set(false, "escaped", k, "affected_before", "\"0.1\\u002b59\"");
    c.set(false, "as number", k, "affected_before", "0.1");
    for (ok, from, before) in [
        (true, "0.1+58", "0.1+59"),
        (false, "0.1+59", "0.1+59"),
        (false, "v0.1+59", "0.1+59"),
        (false, "0.1+60", "0.1+59"),
        (true, "0.1+9", "0.1+10"),
        (true, "0.9+9", "0.10+1"),
        (true, "9.9+9", "10.0+0"),
        (false, "1.0+0", "0.9+9"),
        (false, "0.2+0", "0.1+9"),
        (true, "0.0+0", "v0.0+1"),
        (false, "0.1", "0.1+59"),
    ] {
        let m = set(
            &set(&base(k), "affected_before", &quote(before)),
            "affected_from",
            &quote(from),
        );
        c.raw(
            ok,
            &format!("affected_from {from} before {before}"),
            k,
            object(&m),
        );
    }
    let list = |names: &[&str]| {
        format!(
            "[{}]",
            names.iter().map(|n| quote(n)).collect::<Vec<_>>().join(",")
        )
    };
    c.set(
        true,
        "with all names",
        k,
        "affected_effects",
        &list(&EFFECTS),
    );
    for name in EFFECTS {
        c.set(
            true,
            &format!("with {name}"),
            k,
            "affected_effects",
            &list(&[name]),
        );
    }
    c.set(true, "reading: with no names", k, "affected_effects", "[]");
    c.set(
        false,
        "with an escaped name",
        k,
        "affected_effects",
        "[\"\\u0069o\"]",
    );
    for (name, raw) in [
        ("repeated", "[\"io\",\"net\",\"io\"]"),
        ("repeated with an escape", "[\"io\",\"\\u0069o\"]"),
        ("unknown", "[\"io\",\"pure\"]"),
        ("in upper case", "[\"IO\"]"),
        ("two in one entry", "[\"io,net\"]"),
        ("empty name", "[\"\"]"),
        ("null name", "[null]"),
        ("as string", "\"io\""),
        ("with a space between", "[\"io\", \"net\"]"),
    ] {
        c.set(false, name, k, "affected_effects", raw);
    }
    let long = |n: usize| format!("https://{}", "x".repeat(n - 8));
    for (ok, name, url) in [
        (true, "valid", "https://example.org/a?b=c#d".to_string()),
        (true, "of 512 bytes", long(512)),
        (false, "of 513 bytes", long(513)),
        (true, "reading: of the scheme alone", "https://".into()),
        (
            true,
            "reading: with a no-break space",
            "https://a\u{a0}b".into(),
        ),
        (false, "empty", String::new()),
        (false, "http", "http://example.org".into()),
        (false, "in upper case", "HTTPS://example.org".into()),
        (false, "with a space first", " https://example.org".into()),
        (false, "with a space", "https://example.org/a b".into()),
        (
            false,
            "with an escaped space",
            "https://example.org/a\\u0020b".into(),
        ),
        (false, "with a space last", "https://example.org ".into()),
        (false, "with a tab", "https://example.org/\\t".into()),
        (false, "with a line feed", "https://example.org/\\n".into()),
        (false, "with U+202E", "https://example.org/\u{202e}".into()),
        (false, "with U+007F", "https://example.org/\u{7f}".into()),
    ] {
        c.set(ok, name, k, "url", &quote(&url));
    }
    c.set(
        false,
        "with slashes escaped",
        k,
        "url",
        "\"https:\\/\\/example.org\"",
    );
    for field in ["os", "affected_from", "affected_effects", "url"] {
        c.set(false, "null", k, field, "null");
    }
    let all = [
        ("os", "\"linux\""),
        ("affected_from", "\"0.1+3\""),
        ("affected_effects", "[\"net\"]"),
        ("url", "\"https://a.b\""),
    ];
    c.raw(
        true,
        "every field",
        k,
        object(&all.iter().fold(base(k), |m, (n, v)| set(&m, n, v))),
    );
}

fn cases() -> Vec<Case> {
    let mut c = Cases::default();
    for kind in KINDS {
        payload_rules(&mut c, kind);
    }
    advisory(&mut c);
    runtime(&mut c);
    hash_rules(&mut c, "advisory_response", "advisory_hash");
    hash_rules(&mut c, "advisory_response", "superseded_by");
    choice_rules(
        &mut c,
        "advisory_response",
        "status",
        &["acknowledged", "disputed"],
    );
    text_rules(&mut c, "advisory_response", "rationale", 4096, true);
    c.set(
        true,
        "reading: the same as advisory_hash",
        "advisory_response",
        "superseded_by",
        &hash("b"),
    );
    hash_rules(&mut c, "retract", "target_hash");
    hash_rules(&mut c, "retract", "superseded_by");
    choice_rules(&mut c, "retract", "severity", SEVERITY);
    text_rules(&mut c, "retract", "reason", 1024, true);
    c.set(
        false,
        "the same as target_hash",
        "retract",
        "superseded_by",
        &hash("a"),
    );
    c.set(
        false,
        "the same as target_hash, escaped",
        "retract",
        "superseded_by",
        &quote(&format!("\\u0061{}", "a".repeat(63))),
    );
    for kind in ["advisory_response", "retract"] {
        c.set(false, "null", kind, "superseded_by", "null");
    }
    for kind in [
        "note",
        "review",
        "vouch",
        "mute_list",
        "",
        "Advisory",
        "advisory ",
        "record",
    ] {
        c.raw(
            false,
            "kind is not on the list",
            kind,
            object(&base("advisory")),
        );
    }
    c.raw(
        false,
        "nested 9 deep",
        "retract",
        object(&set(
            &base("retract"),
            "reason",
            &("[".repeat(9) + &"]".repeat(9)),
        )),
    );
    c.raw(false, "nested 100000 deep", "retract", "[".repeat(100_000));
    for (ok, name, seq, raw) in [
        (true, "reading: seq 0", 0, "0"),
        (false, "seq 00", 0, "00"),
        (false, "seq -0", 0, "-0"),
        (
            true,
            "seq of 2^63-1",
            i64::MAX as u64,
            "9223372036854775807",
        ),
        (true, "reading: seq of 2^63", 1 << 63, "9223372036854775808"),
        (
            true,
            "reading: seq of 2^64-1",
            u64::MAX,
            "18446744073709551615",
        ),
        (false, "seq of 2^64", 0, "18446744073709551616"),
        // Equal only for a reader that goes through a double.
        (false, "seq of 2^53+1 for 2^53", 1 << 53, "9007199254740993"),
    ] {
        c.raw(
            ok,
            name,
            "retract",
            object(&set(&base("retract"), "seq", raw)),
        );
        c.0.last_mut().unwrap().seq = seq;
    }
    c.0
}

#[test]
fn every_case() {
    let mut names = std::collections::HashSet::new();
    for c in cases() {
        assert!(
            names.insert(c.name.clone()),
            "two cases are called {}",
            c.name
        );
        let got = check(&c.kind, &c.payload, c.seq);
        assert_eq!(got.is_ok(), c.ok, "{}: {got:?}", c.name);
        if let Err(e) = got {
            assert!(
                e.contains(&c.kind) && !e.contains(char::is_control),
                "{}: {e:?}",
                c.name
            );
        }
    }
}

#[test]
fn the_vector_file() {
    let cases = cases();
    let lines = |max| -> String {
        cases
            .iter()
            .filter(|c| c.payload.len() <= max)
            .map(Case::line)
            .collect()
    };
    if let Some(dir) = std::env::var_os("FORM_VECTORS_DIR") {
        let dir = std::path::PathBuf::from(dir);
        std::fs::write(dir.join("forms.jsonl"), lines(SMALL)).unwrap();
        std::fs::write(dir.join("forms-all.jsonl"), lines(usize::MAX)).unwrap();
    }
    let text = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/vectors/forms.jsonl"))
        .unwrap();
    assert!(
        text == lines(SMALL),
        "vectors/forms.jsonl does not match the cases here"
    );
    // The file itself must hold up as well, read as another implementation would.
    let answers = crate::form_vectors(&text).unwrap();
    assert_eq!(answers.lines().count(), text.lines().count());
    for (line, answer) in text.lines().zip(answers.lines()) {
        let v: serde_json::Value = serde_json::from_str(line).unwrap();
        assert_eq!(
            answer == "ok",
            v["ok"].as_bool().unwrap(),
            "{}: {answer}",
            v["name"]
        );
    }
}

#[test]
fn errors_name_kind_field_and_rule() {
    let err = |kind: &str, field: &str, raw: &str| {
        check(kind, object(&set(&base(kind), field, raw)).as_bytes(), SEQ).unwrap_err()
    };
    assert_eq!(
        err("advisory", "title", "\"\""),
        "advisory: title must be 1 to 256 bytes of text"
    );
    assert_eq!(
        err("retract", "reason", "\"\\u001b\""),
        "retract: reason has the refused character U+001B"
    );
    assert_eq!(
        err("advisory", "a\\n\u{202e}", "1"),
        r#"advisory: "a\n\u{202e}" must be written without escapes"#
    );
    let w = object(&set(&witness(), "expected", "{\"kind\":\"trap\"}"));
    assert_eq!(
        err("advisory", "witness", &w),
        "advisory: witness.expected.detail must be 1 to 4096 bytes for trap"
    );
}

#[test]
fn no_cut_payload_passes_or_panics() {
    for c in cases().iter().filter(|c| c.ok && c.payload.len() < 600) {
        for n in 0..c.payload.len() {
            assert!(
                check(&c.kind, &c.payload[..n], c.seq).is_err(),
                "{} cut to {n}",
                c.name
            );
        }
    }
}

/// Why the payload has a reader of its own. If one of these fails, `serde_json` got stricter and no harm is done.
#[test]
fn what_serde_json_lets_through() {
    let value = |s: &str| serde_json::from_str::<serde_json::Value>(s);
    assert_eq!(value(r#"{"a":1,"a":2}"#).unwrap(), json!({"a": 2}));
    assert_eq!(value(r#"{"\u0061":"\u0062"}"#).unwrap(), json!({"a": "b"}));
    assert_eq!(value(" {\"a\" :\t1}\r\n").unwrap(), json!({"a": 1}));
    #[derive(serde::Deserialize)]
    struct Typed {
        seq: u64,
        os: Option<String>,
    }
    let typed = |s: &str| serde_json::from_str::<Typed>(s);
    assert!(typed(r#"{"seq":1,"os":null,"x":1}"#).unwrap().os.is_none());
    assert_eq!(typed(r#"{"s\u0065q":1}"#).unwrap().seq, 1);
    assert_eq!(typed("[1,null]").unwrap().seq, 1);
    // These it refuses by itself.
    for bad in [
        r#"{"seq":1,"seq":1}"#,
        r#"{"seq":01}"#,
        r#"{"seq":1.0}"#,
        r#"{"seq":1e0}"#,
        r#"{"seq":-1}"#,
    ] {
        assert!(typed(bad).is_err(), "{bad}");
    }
    for bad in ["\"\\ud800\"", "\"a\nb\"", "\"\\x\"", "\u{feff}1"] {
        assert!(value(bad).is_err(), "{bad:?}");
    }
}
