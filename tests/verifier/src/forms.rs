// SPDX-FileCopyrightText: 2026 Creative Artistic Technology Camp
// SPDX-License-Identifier: MIT
//! The form of each message kind, from MESSAGE_FORMS.md. Payloads have a strict reader of their own, because
//! `serde_json` takes white space, hides escapes and keeps the last of repeated members in a map.

use crate::objects::EFFECTS;
use crate::relay::unhex;
use crate::Res;

/// The closed list of kinds a relay accepts.
pub const KINDS: [&str; 4] = [
    "advisory",
    "runtime_advisory",
    "advisory_response",
    "retract",
];
const SEVERITY: &[&str] = &["bug", "security", "critical"];
/// Deeper than any form goes. Keeps a hostile payload from exhausting the stack.
const MAX_DEPTH: usize = 8;

/// Checks a payload against the form of its kind and the `seq` of its envelope.
pub fn check(kind: &str, payload: &[u8], seq: u64) -> Res<()> {
    let (required, optional): (&[&str], &[&str]) = match kind {
        "advisory" => (
            &["target_hash", "severity", "title", "description", "seq"],
            &["witness"],
        ),
        "runtime_advisory" => (
            &[
                "component",
                "affected_before",
                "severity",
                "title",
                "description",
                "seq",
            ],
            &["os", "affected_from", "affected_effects", "url"],
        ),
        "advisory_response" => (
            &["advisory_hash", "status", "rationale", "seq"],
            &["superseded_by"],
        ),
        "retract" => (
            &["target_hash", "severity", "reason", "seq"],
            &["superseded_by"],
        ),
        _ => return Err(format!("kind {kind:?} is not accepted")),
    };
    let value = parse(payload).map_err(|e| format!("{kind}: payload {e}"))?;
    let f = Fields::open(kind, "", &value, required, optional)?;
    if f.number("seq")? != seq {
        return Err(f.fail("seq", "must equal the seq of the envelope"));
    }
    match kind {
        "advisory" => {
            let target = f.hash("target_hash")?;
            f.choice("severity", SEVERITY)?;
            f.text("title", 256, false)?;
            f.text("description", 16384, true)?;
            f.optional("witness", |n| witness(&f, n, target))
                .map(|_| ())
        }
        "runtime_advisory" => runtime_advisory(&f),
        "advisory_response" => {
            f.hash("advisory_hash")?;
            f.choice("status", &["acknowledged", "disputed"])?;
            f.text("rationale", 4096, true)?;
            f.optional("superseded_by", |n| f.hash(n)).map(|_| ())
        }
        _ => {
            let target = f.hash("target_hash")?;
            f.choice("severity", SEVERITY)?;
            f.text("reason", 1024, true)?;
            if f.optional("superseded_by", |n| f.hash(n))? == Some(target) {
                return Err(f.fail("superseded_by", "must differ from target_hash"));
            }
            Ok(())
        }
    }
}

fn runtime_advisory(f: &Fields) -> Res<()> {
    f.choice(
        "component",
        &["binaric", "binaric-ui", "binaric-embed", "any"],
    )?;
    let before = f.release("affected_before")?;
    f.choice("severity", SEVERITY)?;
    f.text("title", 256, false)?;
    f.text("description", 16384, true)?;
    f.optional("os", |n| f.choice(n, &["any", "linux", "windows", "macos"]))?;
    if f.optional("affected_from", |n| f.release(n))? >= Some(before) {
        return Err(f.fail("affected_from", "must be lower than affected_before"));
    }
    if let Some(names) = f.optional("affected_effects", |n| f.strings(n, false))? {
        for (i, name) in names.iter().enumerate() {
            if !EFFECTS.contains(name) || names[..i].contains(name) {
                return Err(f.fail("affected_effects", "must be effect names, none repeated"));
            }
        }
    }
    f.optional("url", |n| f.plain(n))?;
    if let Some(url) = f.optional("url", |n| f.text(n, 512, false))? {
        if !url.starts_with("https://") || url.contains(' ') {
            return Err(f.fail("url", "must start with https:// and have no spaces"));
        }
    }
    Ok(())
}

fn witness(advisory: &Fields, name: &str, target: &str) -> Res<()> {
    let f = advisory.object(
        name,
        &["target_hash", "expected"],
        &["args", "fuel", "store_bundle_hex"],
    )?;
    if f.hash("target_hash")? != target {
        return Err(f.fail("target_hash", "must be the target_hash of the advisory"));
    }
    if let Some(args) = f.optional("args", |n| f.strings(n, true))? {
        if args.len() > 64 || args.iter().map(|a| a.len()).sum::<usize>() > 65536 {
            return Err(f.fail("args", "must be at most 64 strings of together 65536 bytes"));
        }
    }
    if let Some(fuel) = f.optional("fuel", |n| f.number(n))? {
        if !(1..=10_000_000).contains(&fuel) {
            return Err(f.fail("fuel", "must be 1 to 10000000"));
        }
    }
    if let Some(hex) = f.optional("store_bundle_hex", |n| f.plain(n))? {
        unhex(hex)
            .and_then(|raw| bundle_outline(&raw))
            .map_err(|e| f.fail("store_bundle_hex", &format!("must be a bundle in hex: {e}")))?;
    }
    let e = f.object("expected", &["kind"], &["detail"])?;
    let kind = e.choice("kind", &["trap", "out_of_fuel", "wrong_output"])?;
    let detail = e.optional("detail", |n| e.string(n))?;
    let min = usize::from(kind != "out_of_fuel");
    if detail.map_or(min > 0, |d| !(min..=4096).contains(&d.text.len())) {
        return Err(e.fail("detail", &format!("must be {min} to 4096 bytes for {kind}")));
    }
    Ok(())
}

/// Header and section table of a `.bnr` file, as MESSAGE_FORMS.md outlines it. The contents are not looked at.
fn bundle_outline(raw: &[u8]) -> Res<()> {
    let num = |at: usize, n: usize| -> Res<u64> {
        let bytes = raw.get(at..at + n).ok_or("truncated header")?;
        Ok(bytes.iter().rev().fold(0, |v, b| v << 8 | u64::from(*b)))
    };
    if !raw.starts_with(b"BINARIC\0") || num(8, 2)? != 1 || num(10, 4)? != 3 {
        return Err("wrong magic, bundle version or hash version".into());
    }
    let count = num(14, 2)? as usize;
    let (mut kinds, mut spans) = (Vec::new(), Vec::new());
    for at in (16..).step_by(18).take(count) {
        let (start, len) = (num(at + 2, 8)?, num(at + 10, 8)?);
        kinds.push(num(at, 2)?);
        spans.push((
            start,
            start.checked_add(len).ok_or("section out of bounds")?,
        ));
    }
    kinds.sort_unstable();
    if kinds.windows(2).any(|k| k[0] == k[1]) {
        return Err("repeated section".into());
    }
    // ROOTS, INDEX, OBJECTS and IMPORTS, and then only kinds that a reader may skip.
    if !kinds.starts_with(&[1, 2, 3, 4]) || kinds.get(4).is_some_and(|k| *k < 0x8000) {
        return Err("missing or unknown critical section".into());
    }
    spans.sort_unstable();
    let mut end = 16 + 18 * count as u64;
    for span in spans {
        if span.0 != end {
            return Err("sections with a gap or overlap".into());
        }
        end = span.1;
    }
    if end != raw.len() as u64 {
        return Err("sections do not end where the file does".into());
    }
    Ok(())
}

/// `<major>.<minor>+<build>` with an optional `v`.
fn release(s: &str) -> Option<(u32, u32, u64)> {
    let (major, rest) = s.strip_prefix('v').unwrap_or(s).split_once('.')?;
    let (minor, build) = rest.split_once('+')?;
    // `parse` alone takes a plus sign.
    if ![major, minor, build]
        .iter()
        .all(|p| p.bytes().all(|b| b.is_ascii_digit()) && (*p == "0" || !p.starts_with('0')))
    {
        return None;
    }
    Some((
        major.parse().ok()?,
        minor.parse().ok()?,
        build.parse().ok()?,
    ))
}

fn refused_char(c: char, long: bool) -> bool {
    match c {
        '\t' | '\n' => !long,
        '\0'..='\u{1f}' | '\u{7f}'..='\u{9f}' => true,
        '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}' => true,
        _ => false,
    }
}

/// The members of one object, with the kind and path that errors name.
struct Fields<'a> {
    kind: &'a str,
    path: String,
    list: &'a [(Text, Value<'a>)],
}

impl<'a> Fields<'a> {
    /// Checks the names of all members, and that none is `null`.
    fn open(
        kind: &'a str,
        path: &str,
        value: &'a Value<'a>,
        required: &[&str],
        optional: &[&str],
    ) -> Res<Self> {
        let Value::Object(list) = value else {
            let what = if path.is_empty() { "payload" } else { path };
            return Err(format!("{kind}: {what} must be an object"));
        };
        let dot = if path.is_empty() { "" } else { "." };
        let path = format!("{path}{dot}");
        let f = Fields { kind, path, list };
        for (i, (name, value)) in list.iter().enumerate() {
            // Quoted with escapes, as the name can be anything.
            let fail = |rule| Err(format!("{kind}: {}{:?} {rule}", f.path, name.text));
            if name.escaped {
                return fail("must be written without escapes");
            }
            if !required.contains(&&*name.text) && !optional.contains(&&*name.text) {
                return fail("is an unknown field");
            }
            if list[..i].iter().any(|(n, _)| n.text == name.text) {
                return fail("is a repeated field");
            }
            if matches!(value, Value::Null) {
                return fail("must not be null");
            }
        }
        match required.iter().find(|n| f.get(n).is_none()) {
            Some(name) => Err(f.fail(name, "is missing")),
            None => Ok(f),
        }
    }

    fn fail(&self, name: &str, rule: &str) -> String {
        format!("{}: {}{name} {rule}", self.kind, self.path)
    }

    fn get(&self, name: &str) -> Option<&'a Value<'a>> {
        self.list
            .iter()
            .find(|(n, _)| n.text == name)
            .map(|(_, v)| v)
    }

    fn optional<T>(&self, name: &str, read: impl Fn(&str) -> Res<T>) -> Res<Option<T>> {
        self.get(name).map(|_| read(name)).transpose()
    }

    fn object(&self, name: &str, required: &[&str], optional: &[&str]) -> Res<Fields<'a>> {
        let value = self.get(name).unwrap_or(&Value::Null);
        Fields::open(
            self.kind,
            &format!("{}{name}", self.path),
            value,
            required,
            optional,
        )
    }

    /// A string that may not have escapes.
    fn plain(&self, name: &str) -> Res<&'a str> {
        let s = self.string(name)?;
        if s.escaped {
            return Err(self.fail(name, "must be written without escapes"));
        }
        Ok(&s.text)
    }

    fn string(&self, name: &str) -> Res<&'a Text> {
        match self.get(name) {
            Some(Value::String(s)) => Ok(s),
            _ => Err(self.fail(name, "must be a string")),
        }
    }

    fn strings(&self, name: &str, escapes: bool) -> Res<Vec<&'a str>> {
        let rule = ["without escapes", ""][usize::from(escapes)];
        let fail = || {
            self.fail(
                name,
                format!("must be an array of strings {rule}").trim_end(),
            )
        };
        let Some(Value::Array(list)) = self.get(name) else {
            return Err(fail());
        };
        let text = |v: &'a Value| match v {
            Value::String(s) if escapes || !s.escaped => Ok(s.text.as_str()),
            _ => Err(fail()),
        };
        list.iter().map(text).collect()
    }

    fn number(&self, name: &str) -> Res<u64> {
        match self.get(name) {
            Some(Value::Number(n))
                if n.bytes().all(|b| b.is_ascii_digit()) && (*n == "0" || !n.starts_with('0')) =>
            {
                n.parse().ok()
            }
            _ => None,
        }
        .ok_or_else(|| self.fail(name, "must be a number: digits only, in 64 bits"))
    }

    fn hash(&self, name: &str) -> Res<&'a str> {
        let s = self.plain(name)?;
        if s.len() != 64 || unhex(s).is_err() {
            return Err(self.fail(name, "must be 64 lowercase hex digits"));
        }
        Ok(s)
    }

    fn choice(&self, name: &str, words: &[&str]) -> Res<&'a str> {
        let s = self.string(name)?;
        if s.escaped || !words.contains(&&*s.text) {
            let rule = format!("must be one of {}, without escapes", words.join(", "));
            return Err(self.fail(name, &rule));
        }
        Ok(&s.text)
    }

    fn release(&self, name: &str) -> Res<(u32, u32, u64)> {
        release(self.plain(name)?)
            .ok_or_else(|| self.fail(name, "must be a release, <major>.<minor>+<build>"))
    }

    fn text(&self, name: &str, max: usize, long: bool) -> Res<&'a str> {
        let s = &self.string(name)?.text;
        if s.len() > max || s.bytes().all(|b| matches!(b, b' ' | b'\t' | b'\n')) {
            return Err(self.fail(name, &format!("must be 1 to {max} bytes of text")));
        }
        if let Some(c) = s.chars().find(|c| refused_char(*c, long)) {
            let rule = format!("has the refused character U+{:04X}", u32::from(c));
            return Err(self.fail(name, &rule));
        }
        Ok(s)
    }
}

/// A string after unescaping, and whether that changed anything.
struct Text {
    text: String,
    escaped: bool,
}

enum Value<'a> {
    Null,
    Bool,
    /// As written.
    Number(&'a str),
    String(Text),
    Array(Vec<Value<'a>>),
    Object(Vec<(Text, Value<'a>)>),
}

fn parse(payload: &[u8]) -> Res<Value<'_>> {
    let text = std::str::from_utf8(payload).map_err(|_| "must be UTF-8")?;
    let mut p = Parser { text, at: 0 };
    let value = p.value(0)?;
    match p.peek() {
        None => Ok(value),
        Some(_) => Err(p.unexpected()),
    }
}

/// Reads compact JSON and keeps what the rules ask about. Numbers are left to the field that holds them: no form has
/// room for one elsewhere.
struct Parser<'a> {
    text: &'a str,
    at: usize,
}

impl<'a> Parser<'a> {
    fn peek(&self) -> Option<u8> {
        self.text.as_bytes().get(self.at).copied()
    }

    fn unexpected(&self) -> String {
        let what = match self.peek() {
            None => "ends early",
            Some(b' ' | b'\t' | b'\n' | b'\r') => "has white space between tokens",
            Some(_) => "is not one JSON object",
        };
        format!("{what} (byte {})", self.at)
    }

    fn take(&mut self, token: &str) -> bool {
        let found = self.text.as_bytes()[self.at..].starts_with(token.as_bytes());
        self.at += if found { token.len() } else { 0 };
        found
    }

    fn need(&mut self, token: &str) -> Res<()> {
        self.take(token)
            .then_some(())
            .ok_or_else(|| self.unexpected())
    }

    fn value(&mut self, depth: usize) -> Res<Value<'a>> {
        if depth > MAX_DEPTH {
            return Err("is nested too deep".into());
        }
        match self.peek() {
            Some(b'{') => {
                let member = |p: &mut Self| {
                    let name = p.string()?;
                    p.need(":")?;
                    Ok((name, p.value(depth + 1)?))
                };
                self.list("}", member).map(Value::Object)
            }
            Some(b'[') => self.list("]", |p| p.value(depth + 1)).map(Value::Array),
            Some(b'"') => self.string().map(Value::String),
            Some(b'-' | b'0'..=b'9') => {
                let rest = &self.text[self.at..];
                let part = |c: char| c.is_ascii_digit() || "+-.eE".contains(c);
                let number = &rest[..rest.find(|c| !part(c)).unwrap_or(rest.len())];
                self.at += number.len();
                Ok(Value::Number(number))
            }
            _ if self.take("null") => Ok(Value::Null),
            _ if self.take("true") || self.take("false") => Ok(Value::Bool),
            _ => Err(self.unexpected()),
        }
    }

    /// The items between the bracket here and the closing one.
    fn list<T>(&mut self, close: &str, item: impl Fn(&mut Self) -> Res<T>) -> Res<Vec<T>> {
        self.at += 1;
        let mut out = Vec::new();
        if self.take(close) {
            return Ok(out);
        }
        loop {
            out.push(item(self)?);
            if self.take(close) {
                return Ok(out);
            }
            self.need(",")?;
        }
    }

    /// Finds the end of a string, and has `serde_json` check and unescape it.
    fn string(&mut self) -> Res<Text> {
        let start = self.at;
        self.need("\"")?;
        let mut escaped = false;
        loop {
            match self.peek() {
                None => return Err(self.unexpected()),
                Some(b'"') => break,
                Some(b'\\') => {
                    escaped = true;
                    self.at += 2;
                }
                Some(_) => self.at += 1,
            }
        }
        self.at += 1;
        let text = serde_json::from_str(&self.text[start..self.at])
            .map_err(|_| format!("has a malformed string (byte {start})"))?;
        if escaped && has_pair(&self.text[start..self.at]) {
            return Err(format!(
                "has a character as a pair of escapes (byte {start})"
            ));
        }
        Ok(Text { text, escaped })
    }
}

/// Whether a well-formed string has a `\u` escape for half of a surrogate pair.
fn has_pair(s: &str) -> bool {
    let b = s.as_bytes();
    let mut at = 0;
    while at < b.len() {
        if b[at] != b'\\' {
            at += 1;
            continue;
        }
        if b[at + 1] == b'u'
            && matches!(b[at + 2], b'd' | b'D')
            && !matches!(b[at + 3], b'0'..=b'7')
        {
            return true;
        }
        at += 2;
    }
    false
}

#[cfg(test)]
#[path = "forms_tests.rs"]
mod tests;
