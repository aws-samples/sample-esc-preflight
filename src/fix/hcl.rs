//! A small reader for the shape of HCL files: where the strings, blocks and attributes
//! are, so a string literal can be edited in place. It does not evaluate anything, and
//! it only has to be right about what is a string, a comment, a heredoc and a block.
//!
//! A quoted string keeps the byte ranges of its literal text, with the text of strings
//! nested in its interpolations. Interpolations and template directives are skipped,
//! so `$${` and `%%{` (the escapes) stay part of the text.

/// The error of a file that nests strings in interpolations or blocks in blocks deeper
/// than `MAX_DEPTH`; real files stay far below it, and the readers recurse once per level.
pub const TOO_DEEP: &str = "nesting is too deep";
pub const MAX_DEPTH: usize = 64;

/// A quoted string or a heredoc.
#[derive(Debug, Clone)]
pub struct Str {
    /// The literal text, as byte ranges: between the quotes, around interpolations, and
    /// in strings nested in them. A heredoc has its body here.
    pub texts: Vec<(usize, usize)>,
    /// The ranges of `texts` that sit inside an interpolation or directive of the string.
    pub nested: Vec<(usize, usize)>,
    pub heredoc: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Kind {
    Ident,
    /// An index into `Lexed::strs`.
    Str(usize),
    Punct(u8),
    Newline,
    Other,
}

#[derive(Debug, Clone)]
pub struct Tok {
    pub kind: Kind,
    pub start: usize,
    pub end: usize,
}

#[derive(Debug, Default)]
pub struct Lexed {
    pub toks: Vec<Tok>,
    pub strs: Vec<Str>,
}

struct Lexer<'a> {
    s: &'a [u8],
    i: usize,
    /// How many interpolations the lexer is in.
    depth: usize,
}

impl Lexer<'_> {
    fn at(&self, k: usize) -> u8 {
        self.s.get(self.i + k).copied().unwrap_or(0)
    }

    /// The text of a quoted string whose opening quote is consumed; leaves `i` after
    /// the closing quote.
    fn string(
        &mut self,
        texts: &mut Vec<(usize, usize)>,
        nested: &mut Vec<(usize, usize)>,
        inside: bool,
    ) -> Result<(), String> {
        let mut from = self.i;
        loop {
            if self.i >= self.s.len() {
                return Err("unterminated string".into());
            }
            match self.s[self.i] {
                b'"' => {
                    texts.push((from, self.i));
                    if inside {
                        nested.push((from, self.i));
                    }
                    self.i += 1;
                    return Ok(());
                }
                b'\n' => return Err("unterminated string".into()),
                b'\\' => self.i += 2,
                c @ (b'$' | b'%') if self.at(1) == c && self.at(2) == b'{' => self.i += 3,
                b'$' | b'%' if self.at(1) == b'{' => {
                    texts.push((from, self.i));
                    if inside {
                        nested.push((from, self.i));
                    }
                    self.i += 2;
                    self.interpolation(texts, nested)?;
                    from = self.i;
                }
                _ => self.i += 1,
            }
        }
    }

    /// Skips an interpolation or directive whose `{` is consumed, up to and including
    /// its `}`; strings in it add their text.
    fn interpolation(
        &mut self,
        texts: &mut Vec<(usize, usize)>,
        nested: &mut Vec<(usize, usize)>,
    ) -> Result<(), String> {
        if self.depth >= MAX_DEPTH {
            return Err(TOO_DEEP.into());
        }
        self.depth += 1;
        let mut depth = 1;
        while self.i < self.s.len() {
            match self.s[self.i] {
                b'"' => {
                    self.i += 1;
                    self.string(texts, nested, true)?;
                    continue;
                }
                b'{' => depth += 1,
                b'}' => {
                    depth -= 1;
                    if depth == 0 {
                        self.i += 1;
                        self.depth -= 1;
                        return Ok(());
                    }
                }
                _ => {}
            }
            self.i += 1;
        }
        Err("unterminated interpolation".into())
    }

    /// A heredoc at `<<`, or `None` when the text is not one.
    fn heredoc(&mut self) -> Result<Option<Str>, String> {
        let mut j = self.i + 2;
        if self.s.get(j) == Some(&b'-') {
            j += 1;
        }
        let id_start = j;
        while self
            .s
            .get(j)
            .is_some_and(|c| c.is_ascii_alphanumeric() || *c == b'_' || *c == b'-')
        {
            j += 1;
        }
        if j == id_start {
            return Ok(None);
        }
        let id = &self.s[id_start..j];
        while matches!(self.s.get(j), Some(b' ' | b'\t' | b'\r')) {
            j += 1;
        }
        if self.s.get(j) != Some(&b'\n') {
            return Ok(None);
        }
        let body = j + 1;
        let mut line = body;
        while line <= self.s.len() {
            let end = self.s[line..]
                .iter()
                .position(|&c| c == b'\n')
                .map_or(self.s.len(), |p| line + p);
            // HCL takes spaces around the closing identifier for `<<ID` as for `<<-ID`;
            // `<<-` only strips the indentation of the body.
            if self.s[line..end].trim_ascii() == id {
                self.i = end;
                // The line break before the closing line is not text.
                let text_end = line.saturating_sub(1).max(body);
                return Ok(Some(Str {
                    texts: vec![(body, text_end)],
                    nested: Vec::new(),
                    heredoc: true,
                }));
            }
            if end >= self.s.len() {
                break;
            }
            line = end + 1;
        }
        Err("unterminated heredoc".into())
    }
}

/// Splits `src` into tokens and strings.
pub fn lex(src: &str) -> Result<Lexed, String> {
    let mut lx = Lexer {
        s: src.as_bytes(),
        i: if src.starts_with('\u{feff}') { 3 } else { 0 },
        depth: 0,
    };
    let mut out = Lexed::default();
    while lx.i < lx.s.len() {
        let (start, c) = (lx.i, lx.s[lx.i]);
        let kind = match c {
            b' ' | b'\t' | b'\r' => {
                lx.i += 1;
                continue;
            }
            b'\n' => {
                lx.i += 1;
                Kind::Newline
            }
            b'#' => {
                skip_line(&mut lx);
                continue;
            }
            b'/' if lx.at(1) == b'/' => {
                skip_line(&mut lx);
                continue;
            }
            b'/' if lx.at(1) == b'*' => {
                let Some(p) = src[lx.i + 2..].find("*/") else {
                    return Err("unterminated comment".into());
                };
                lx.i += p + 4;
                continue;
            }
            b'"' => {
                lx.i += 1;
                let mut texts = Vec::new();
                let mut nested = Vec::new();
                lx.string(&mut texts, &mut nested, false)?;
                out.strs.push(Str {
                    texts,
                    nested,
                    heredoc: false,
                });
                Kind::Str(out.strs.len() - 1)
            }
            b'<' if lx.at(1) == b'<' => match lx.heredoc()? {
                Some(h) => {
                    out.strs.push(h);
                    Kind::Str(out.strs.len() - 1)
                }
                None => {
                    lx.i += 1;
                    Kind::Punct(c)
                }
            },
            c if c.is_ascii_alphabetic() || c == b'_' || c >= 0x80 => {
                while lx.s.get(lx.i).is_some_and(|c| {
                    c.is_ascii_alphanumeric() || *c == b'_' || *c == b'-' || *c >= 0x80
                }) {
                    lx.i += 1;
                }
                Kind::Ident
            }
            c if c.is_ascii_digit() => {
                while lx
                    .s
                    .get(lx.i)
                    .is_some_and(|c| c.is_ascii_alphanumeric() || *c == b'_' || *c == b'.')
                {
                    lx.i += 1;
                }
                Kind::Other
            }
            b'{' | b'}' | b'[' | b']' | b'(' | b')' | b'=' | b',' | b'.' | b':' | b'?' | b'!'
            | b'<' | b'>' | b'+' | b'-' | b'*' | b'/' | b'%' | b'&' | b'|' => {
                lx.i += 1;
                Kind::Punct(c)
            }
            _ => {
                // Other bytes, including every byte of a multi-byte character.
                lx.i += 1;
                while lx.s.get(lx.i).is_some_and(|c| *c >= 0x80) {
                    lx.i += 1;
                }
                Kind::Other
            }
        };
        out.toks.push(Tok {
            kind,
            start,
            end: lx.i,
        });
    }
    Ok(out)
}

fn skip_line(lx: &mut Lexer<'_>) {
    while lx.i < lx.s.len() && lx.s[lx.i] != b'\n' {
        lx.i += 1;
    }
}

#[derive(Debug, Default)]
pub struct Body {
    pub attrs: Vec<Attr>,
    pub blocks: Vec<Block>,
}

#[derive(Debug)]
pub struct Attr {
    pub name: String,
    /// The tokens of the value: `toks[first..last]`.
    pub first: usize,
    pub last: usize,
}

#[derive(Debug)]
pub struct Block {
    pub ident: String,
    /// The labels, as written between the quotes.
    pub labels: Vec<String>,
    /// The strings that are labels, as indexes into `Lexed::strs`.
    pub label_strs: Vec<usize>,
    /// `toks[first..last]` is the whole block, from its identifier to its `}`.
    pub first: usize,
    pub last: usize,
    pub body: Body,
}

/// Reads the blocks and attributes of a file.
pub fn parse(src: &str, lx: &Lexed) -> Result<Body, String> {
    let mut i = 0;
    let body = body(src, lx, &mut i, 0)?;
    if i < lx.toks.len() {
        return Err("unbalanced braces".into());
    }
    Ok(body)
}

fn text<'a>(src: &'a str, t: &Tok) -> &'a str {
    &src[t.start..t.end]
}

fn body(src: &str, lx: &Lexed, i: &mut usize, level: usize) -> Result<Body, String> {
    let nested = level > 0;
    if level > MAX_DEPTH {
        return Err(TOO_DEEP.into());
    }
    let mut out = Body::default();
    loop {
        while lx.toks.get(*i).is_some_and(|t| t.kind == Kind::Newline) {
            *i += 1;
        }
        let Some(t) = lx.toks.get(*i) else {
            return if nested {
                Err("a block is not closed".into())
            } else {
                Ok(out)
            };
        };
        match t.kind {
            Kind::Punct(b'}') if nested => return Ok(out),
            Kind::Ident => {}
            _ => return Err(format!("unexpected text at byte {}", t.start)),
        }
        let first = *i;
        let name = text(src, t).to_string();
        *i += 1;
        let next = lx.toks.get(*i).map(|t| &t.kind);
        let is_eq = next == Some(&Kind::Punct(b'='))
            && lx.toks.get(*i + 1).map(|t| &t.kind) != Some(&Kind::Punct(b'='));
        if is_eq {
            *i += 1;
            let value = *i;
            let mut depth = 0i32;
            while let Some(t) = lx.toks.get(*i) {
                match t.kind {
                    Kind::Newline if depth <= 0 => break,
                    Kind::Punct(b'{' | b'[' | b'(') => depth += 1,
                    Kind::Punct(b'}') if depth == 0 && nested => break,
                    Kind::Punct(b'}' | b']' | b')') => depth -= 1,
                    _ => {}
                }
                *i += 1;
            }
            if depth > 0 {
                return Err("an expression is not closed".into());
            }
            out.attrs.push(Attr {
                name,
                first: value,
                last: *i,
            });
            continue;
        }
        let (mut labels, mut label_strs) = (Vec::new(), Vec::new());
        loop {
            let Some(t) = lx.toks.get(*i) else {
                return Err("a block has no body".into());
            };
            match &t.kind {
                Kind::Punct(b'{') => break,
                Kind::Str(k) => {
                    let s = &lx.strs[*k];
                    let (a, b) = s.texts.first().copied().unwrap_or((0, 0));
                    labels.push(src[a..b].to_string());
                    label_strs.push(*k);
                }
                Kind::Ident => labels.push(text(src, t).to_string()),
                _ => return Err(format!("unexpected text at byte {}", t.start)),
            }
            *i += 1;
        }
        *i += 1;
        let inner = body(src, lx, i, level + 1)?;
        *i += 1;
        out.blocks.push(Block {
            ident: name,
            labels,
            label_strs,
            first,
            last: *i,
            body: inner,
        });
    }
}

/// A string inside a block, with what it sits in.
#[derive(Debug, Clone)]
pub struct Found {
    pub str: usize,
    /// The attribute whose value holds the string; empty for a label.
    pub attr: String,
    pub dynamic: bool,
    pub label: bool,
    /// Where it is, from the block it was asked for: each block in it by its name and
    /// its place among the blocks of that name in the same body, then the attribute (no
    /// place). A plan names the same way, `rule[0].filter[1].name`.
    pub at: Vec<(String, Option<usize>)>,
}

/// Every string of `block` and of the blocks in it.
pub fn strings(lx: &Lexed, block: &Block) -> Vec<Found> {
    fn walk(
        lx: &Lexed,
        b: &Body,
        dynamic: bool,
        at: &mut Vec<(String, Option<usize>)>,
        out: &mut Vec<Found>,
    ) {
        for a in &b.attrs {
            for t in &lx.toks[a.first..a.last] {
                if let Kind::Str(k) = t.kind {
                    let mut here = at.clone();
                    here.push((a.name.clone(), None));
                    out.push(Found {
                        str: k,
                        attr: a.name.clone(),
                        dynamic,
                        label: false,
                        at: here,
                    });
                }
            }
        }
        let mut seen: std::collections::BTreeMap<&str, usize> = std::collections::BTreeMap::new();
        for c in &b.blocks {
            let place = seen.entry(c.ident.as_str()).or_default();
            for &k in &c.label_strs {
                out.push(Found {
                    str: k,
                    attr: String::new(),
                    dynamic,
                    label: true,
                    at: Vec::new(),
                });
            }
            at.push((c.ident.clone(), Some(*place)));
            *place += 1;
            walk(lx, &c.body, dynamic || c.ident == "dynamic", at, out);
            at.pop();
        }
    }
    let mut out = Vec::new();
    walk(lx, &block.body, false, &mut Vec::new(), &mut out);
    out
}

/// Whether `block` calls a function called `name`.
pub fn calls(src: &str, lx: &Lexed, block: &Block, name: &str) -> bool {
    lx.toks[block.first..block.last].windows(2).any(|w| {
        w[0].kind == Kind::Ident && text(src, &w[0]) == name && w[1].kind == Kind::Punct(b'(')
    })
}

/// Whether `src` is read the same way after an edit: it lexes and parses.
pub fn is_sound(src: &str) -> bool {
    lex(src).and_then(|lx| parse(src, &lx)).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn texts(src: &str) -> Vec<String> {
        let lx = lex(src).unwrap();
        lx.strs
            .iter()
            .flat_map(|s| s.texts.iter().map(|&(a, b)| src[a..b].to_string()))
            .collect()
    }

    #[test]
    fn the_text_of_a_string_in_an_interpolation_is_marked_nested() {
        let src = "x = \"a-${f(\"b\")}-c\"";
        let lx = lex(src).unwrap();
        let s = &lx.strs[0];
        let pick = |v: &[(usize, usize)]| v.iter().map(|&(a, b)| &src[a..b]).collect::<Vec<_>>();
        assert_eq!(pick(&s.texts), ["a-", "b", "-c"]);
        assert_eq!(pick(&s.nested), ["b"]);
    }

    #[test]
    fn a_string_has_its_text_and_the_text_of_strings_in_its_interpolations() {
        assert_eq!(texts(r#"a = "x${f("in")}y""#), ["x", "in", "y"]);
        assert_eq!(texts(r#"a = "q$${b} %%{c}""#), ["q$${b} %%{c}"]);
        assert_eq!(texts(r#"a = "a \" b""#), [r#"a \" b"#]);
    }

    #[test]
    fn a_heredoc_is_one_string_and_a_comment_has_none() {
        let src = "a = <<-EOT\n  arn:aws:\n  EOT\n# \"no\"\n// \"no\"\n/* \"no\" */\nb = 1\n";
        let lx = lex(src).unwrap();
        assert_eq!(lx.strs.len(), 1);
        assert!(lx.strs[0].heredoc);
        let (a, b) = lx.strs[0].texts[0];
        assert_eq!(&src[a..b], "  arn:aws:");
        assert!(is_sound(src));
    }

    #[test]
    fn a_heredoc_ends_at_an_indented_closing_line_in_both_forms() {
        // Terraform plans both: the closing identifier may have spaces around it.
        for src in [
            "a = <<EOT\n  text\n    EOT\nb = \"y\"\n",
            "a = <<-EOT\n  text\n  EOT\nb = \"y\"\n",
            "a = <<EOT\r\ntext\r\nEOT\r\nb = \"y\"\r\n",
        ] {
            let lx = lex(src).unwrap();
            assert_eq!(lx.strs.len(), 2, "{src:?}");
            assert!(is_sound(src));
        }
        // A line that only starts with the identifier is body text.
        let src = "a = <<EOT\nEOTX\nEOT\n";
        let lx = lex(src).unwrap();
        let (a, b) = lx.strs[0].texts[0];
        assert_eq!(&src[a..b], "EOTX");
    }

    #[test]
    fn a_name_with_a_non_ascii_letter_is_read() {
        let src = "resource \"aws_x\" \"n\" {\n  nämé = \"v\"\n}\nlocals {\n  ünï = 1\n}\n";
        let lx = lex(src).unwrap();
        let b = parse(src, &lx).unwrap();
        assert_eq!(b.blocks[0].body.attrs[0].name, "nämé");
        assert_eq!(b.blocks[1].body.attrs[0].name, "ünï");
        assert!(is_sound(src));
    }

    #[test]
    fn nesting_past_the_limit_is_an_error_not_a_stack_overflow() {
        // Strings in interpolations of strings: 200,000 levels overflow the stack of a
        // reader that recurses without a limit.
        let n = 200_000;
        let src = format!("a = {}x{}\n", "\"${".repeat(n), "}\"".repeat(n));
        assert_eq!(lex(&src).unwrap_err(), TOO_DEEP);
        assert!(!is_sound(&src));
        // Blocks in blocks.
        let src = format!("{}{}\n", "b {\n".repeat(n), "}\n".repeat(n));
        let lx = lex(&src).unwrap();
        assert_eq!(parse(&src, &lx).unwrap_err(), TOO_DEEP);
        // Just inside the limit is read.
        let n = MAX_DEPTH;
        let src = format!("a = {}x{}\n", "\"${".repeat(n), "}\"".repeat(n));
        assert!(lex(&src).is_ok());
        let src = format!("{}{}\n", "b {\n".repeat(n), "}\n".repeat(n));
        assert!(is_sound(&src));
        let src = format!("{}{}\n", "b {\n".repeat(n + 1), "}\n".repeat(n + 1));
        assert!(!is_sound(&src));
    }

    #[test]
    fn unterminated_input_is_an_error() {
        assert!(lex("a = \"x").is_err());
        assert!(lex("a = \"x${y\"").is_err());
        assert!(lex("/* x").is_err());
        assert!(lex("a = <<EOT\nx\n").is_err());
        assert!(!is_sound("resource \"a\" \"b\" {\n"));
        assert!(!is_sound("a = 1\n}\n"));
    }

    #[test]
    fn blocks_attributes_and_labels_are_found() {
        let src = r#"
resource "aws_s3_bucket" "b" {
  bucket = "x-${var.n}"
  tags = {
    Name = "y"
  }
  lifecycle { prevent_destroy = true }
  dynamic "rule" {
    for_each = var.r
    content { id = "arn:aws:" }
  }
}
data aws_partition current {}
"#;
        let lx = lex(src).unwrap();
        let b = parse(src, &lx).unwrap();
        assert_eq!(b.blocks.len(), 2);
        let r = &b.blocks[0];
        assert_eq!(
            (r.ident.as_str(), r.labels.clone()),
            ("resource", vec!["aws_s3_bucket".to_string(), "b".into()])
        );
        assert_eq!(b.blocks[1].labels, ["aws_partition", "current"]);
        let found = strings(&lx, r);
        let attr = |needle: &str| {
            found
                .iter()
                .find(|f| {
                    lx.strs[f.str]
                        .texts
                        .iter()
                        .any(|&(a, b)| src[a..b].contains(needle))
                })
                .unwrap()
        };
        assert_eq!(attr("x-").attr, "bucket");
        assert_eq!(attr("y").attr, "tags");
        assert!(attr("arn:aws:").dynamic);
        assert!(attr("rule").label);
        assert!(!attr("x-").dynamic);
    }

    #[test]
    fn crlf_and_a_byte_order_mark_are_read() {
        let src = "\u{feff}a = \"x\"\r\nb {\r\n  c = \"y\"\r\n}\r\n";
        let lx = lex(src).unwrap();
        assert_eq!(lx.strs.len(), 2);
        assert!(is_sound(src));
        let (a, b) = lx.strs[0].texts[0];
        assert_eq!(&src[a..b], "x");
    }

    #[test]
    fn a_call_is_found_by_name() {
        let src = "resource \"a\" \"b\" {\n  c = file(\"x\")\n  d = filex\n}\n";
        let lx = lex(src).unwrap();
        let b = parse(src, &lx).unwrap();
        assert!(calls(src, &lx, &b.blocks[0], "file"));
        assert!(!calls(src, &lx, &b.blocks[0], "templatefile"));
    }

    #[test]
    fn multi_line_expressions_stay_one_attribute() {
        let src = "a {\n  b = [\n    \"x\",\n    \"y\",\n  ]\n  c = f(\n    1\n  )\n  d = {\n    e = 1\n  }\n}\n";
        let lx = lex(src).unwrap();
        let b = parse(src, &lx).unwrap();
        let names: Vec<&str> = b.blocks[0]
            .body
            .attrs
            .iter()
            .map(|a| a.name.as_str())
            .collect();
        assert_eq!(names, ["b", "c", "d"]);
    }
}
