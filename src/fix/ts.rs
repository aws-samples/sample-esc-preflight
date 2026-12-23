//! A small reader for TypeScript source: where the string literals are, what they sit
//! next to, and what the file imports. It does not parse the language. It has to be right
//! about what is a string, a template, a comment and a regular expression, and it
//! records, for each string, whether an edit that turns it into a template would be
//! wrong: a comparison operand, an object key or an index.

/// The error of a file that nests templates in the `${}` of templates deeper than
/// `MAX_DEPTH`; real files stay far below it, and the reader recurses once per level.
pub const TOO_DEEP: &str = "nesting is too deep";
pub const MAX_DEPTH: usize = 64;

/// A string literal: quoted with `'` or `"`, or a template literal.
#[derive(Debug, Clone)]
pub struct Lit {
    /// Bytes `start..end` hold the whole literal, quotes included.
    pub start: usize,
    pub end: usize,
    pub quote: u8,
    /// The literal text as byte ranges: between the quotes, or around the `${}` parts of
    /// a template. Strings in a template's parts are literals of their own.
    pub texts: Vec<(usize, usize)>,
    /// An operand of a comparison or `case`, an object key, or inside an index: not a
    /// place for a template with a token in it.
    pub risky: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Kind {
    Ident,
    /// An index into `Lexed::lits`.
    Lit(usize),
    /// `==`, `===`, `!=` and `!==`.
    Compare,
    Punct(u8),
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
    pub lits: Vec<Lit>,
}

impl Lexed {
    pub fn text<'a>(&self, src: &'a str, t: &Tok) -> &'a str {
        &src[t.start..t.end]
    }
}

struct Lexer<'a> {
    s: &'a [u8],
    i: usize,
    out: Lexed,
    /// Open brackets: the bracket, whether it is an index, and whether it ends a
    /// statement head or a block, after which a `/` starts a regular expression.
    brackets: Vec<(u8, bool, bool)>,
    /// The bracket just closed ended a statement head (`if (...)`) or a block.
    closed_head: bool,
    /// How many `${}` parts of templates the lexer is in.
    depth: usize,
}

/// Words after which a `/` starts a regular expression.
const BEFORE_REGEX: &[&str] = &[
    "return",
    "typeof",
    "case",
    "do",
    "else",
    "in",
    "instanceof",
    "delete",
    "void",
    "throw",
    "yield",
    "await",
    "of",
];
/// Words after which a `[` opens an array, not an index.
const BEFORE_ARRAY: &[&str] = &[
    "return", "typeof", "case", "in", "of", "yield", "await", "else", "do", "void", "throw",
    "delete",
];

impl Lexer<'_> {
    fn at(&self, k: usize) -> u8 {
        self.s.get(self.i + k).copied().unwrap_or(0)
    }

    fn push(&mut self, kind: Kind, start: usize) {
        self.out.toks.push(Tok {
            kind,
            start,
            end: self.i,
        });
    }

    fn in_index(&self) -> bool {
        self.brackets.iter().any(|(_, index, _)| *index)
    }

    fn prev(&self) -> Option<&Tok> {
        self.out.toks.last()
    }

    fn after_value(&self, src: &str) -> bool {
        match self.prev() {
            None => false,
            Some(t) => match &t.kind {
                Kind::Ident => !BEFORE_ARRAY.contains(&&src[t.start..t.end]),
                Kind::Lit(_) | Kind::Other => true,
                Kind::Punct(b')' | b']' | b'}') => true,
                _ => false,
            },
        }
    }

    /// Whether the bracket `c` about to be opened heads a statement (`if (`, `while (`,
    /// `for (`, `with (`) or starts a block (after `)`, `else`, `do`, `try`, `finally`,
    /// `;`, `{`, `}`, `=>` or at the start), not a call, an object literal or an array.
    fn opens_head(&self, src: &str, c: u8) -> bool {
        let prev = self.prev();
        let word = prev
            .filter(|t| t.kind == Kind::Ident)
            .map(|t| &src[t.start..t.end]);
        match c {
            b'(' => matches!(word, Some("if" | "while" | "for" | "with")),
            b'{' => match prev.map(|t| &t.kind) {
                None | Some(Kind::Punct(b')' | b';' | b'{' | b'}')) => true,
                Some(Kind::Punct(b'>')) => {
                    // `=>`: an arrow function's body.
                    self.out.toks.len() >= 2
                        && self.out.toks[self.out.toks.len() - 2].kind == Kind::Punct(b'=')
                }
                _ => matches!(word, Some("else" | "do" | "try" | "finally")),
            },
            _ => false,
        }
    }

    fn regex_allowed(&self, src: &str) -> bool {
        match self.prev() {
            None => true,
            Some(t) => match &t.kind {
                Kind::Ident => BEFORE_REGEX.contains(&&src[t.start..t.end]),
                Kind::Lit(_) | Kind::Other => false,
                // After `if (...)` or a block a statement starts, so `/` is a regular
                // expression; after the `)` of a call or an object literal it divides.
                Kind::Punct(b')' | b'}') => self.closed_head,
                Kind::Punct(b']') => false,
                _ => true,
            },
        }
    }

    /// A quoted string whose opening quote is at `i`.
    fn quoted(&mut self, q: u8) -> Result<(), String> {
        let start = self.i;
        self.i += 1;
        let from = self.i;
        loop {
            match self.s.get(self.i) {
                None | Some(b'\n') => return Err("unterminated string".into()),
                Some(b'\\') => self.i += 2,
                Some(&c) if c == q => break,
                Some(_) => self.i += 1,
            }
        }
        let texts = vec![(from, self.i)];
        self.i += 1;
        self.lit(start, q, texts);
        Ok(())
    }

    fn lit(&mut self, start: usize, quote: u8, texts: Vec<(usize, usize)>) {
        let risky = self.in_index();
        self.out.lits.push(Lit {
            start,
            end: self.i,
            quote,
            texts,
            risky,
        });
        let k = self.out.lits.len() - 1;
        self.push(Kind::Lit(k), start);
    }

    /// A template literal whose backtick is at `i`.
    fn template(&mut self, src: &str) -> Result<(), String> {
        let start = self.i;
        // The token and the literal come first, so the order of tokens is the source's.
        let k = self.out.lits.len();
        self.out.lits.push(Lit {
            start,
            end: start,
            quote: b'`',
            texts: Vec::new(),
            risky: self.in_index(),
        });
        self.out.toks.push(Tok {
            kind: Kind::Lit(k),
            start,
            end: start,
        });
        let tok = self.out.toks.len() - 1;
        self.i += 1;
        let mut from = self.i;
        let mut texts = Vec::new();
        loop {
            match self.s.get(self.i) {
                None => return Err("unterminated template".into()),
                Some(b'\\') => self.i += 2,
                Some(b'`') => {
                    texts.push((from, self.i));
                    self.i += 1;
                    break;
                }
                Some(b'$') if self.at(1) == b'{' => {
                    texts.push((from, self.i));
                    if self.depth >= MAX_DEPTH {
                        return Err(TOO_DEEP.into());
                    }
                    self.i += 2;
                    let depth = self.brackets.len();
                    self.brackets.push((b'{', false, false));
                    self.depth += 1;
                    self.code(src, Some(depth))?;
                    self.depth -= 1;
                    from = self.i;
                }
                Some(_) => self.i += 1,
            }
        }
        self.out.lits[k].texts = texts;
        self.out.lits[k].end = self.i;
        self.out.toks[tok].end = self.i;
        Ok(())
    }

    /// Tokens up to the end, or, with `stop`, up to the `}` that brings the stack of open
    /// brackets back to that depth: the end of a template's `${}` part.
    fn code(&mut self, src: &str, stop: Option<usize>) -> Result<(), String> {
        while self.i < self.s.len() {
            let (start, c) = (self.i, self.s[self.i]);
            match c {
                b' ' | b'\t' | b'\r' | b'\n' => self.i += 1,
                b'/' if self.at(1) == b'/' => {
                    while self.i < self.s.len() && self.s[self.i] != b'\n' {
                        self.i += 1;
                    }
                }
                b'/' if self.at(1) == b'*' => {
                    let Some(p) = src[self.i + 2..].find("*/") else {
                        return Err("unterminated comment".into());
                    };
                    self.i += p + 4;
                }
                b'/' if self.regex_allowed(src) => {
                    self.i += 1;
                    let mut class = false;
                    loop {
                        match self.s.get(self.i) {
                            None | Some(b'\n') => {
                                return Err("unterminated regular expression".into());
                            }
                            Some(b'\\') => self.i += 2,
                            Some(b'[') => {
                                class = true;
                                self.i += 1;
                            }
                            Some(b']') => {
                                class = false;
                                self.i += 1;
                            }
                            Some(b'/') if !class => {
                                self.i += 1;
                                break;
                            }
                            Some(_) => self.i += 1,
                        }
                    }
                    while self.s.get(self.i).is_some_and(u8::is_ascii_alphabetic) {
                        self.i += 1;
                    }
                    self.push(Kind::Other, start);
                }
                b'\'' | b'"' => self.quoted(c)?,
                b'`' => self.template(src)?,
                b'=' | b'!' if self.at(1) == b'=' => {
                    self.i += if self.at(2) == b'=' { 3 } else { 2 };
                    self.push(Kind::Compare, start);
                }
                b'(' | b'{' | b'[' => {
                    let index = c == b'[' && self.after_value(src);
                    let head = self.opens_head(src, c);
                    self.brackets.push((c, index, head));
                    self.i += 1;
                    self.push(Kind::Punct(c), start);
                }
                b')' | b']' | b'}' => {
                    let open = match c {
                        b')' => b'(',
                        b']' => b'[',
                        _ => b'{',
                    };
                    let Some((was, _, head)) = self.brackets.pop() else {
                        return Err("brackets do not match".into());
                    };
                    if was != open {
                        return Err("brackets do not match".into());
                    }
                    self.closed_head = head;
                    self.i += 1;
                    if c == b'}' && stop == Some(self.brackets.len()) {
                        return Ok(());
                    }
                    self.push(Kind::Punct(c), start);
                }
                c if c.is_ascii_alphabetic() || c == b'_' || c == b'$' || c >= 0x80 => {
                    while self.s.get(self.i).is_some_and(|c| {
                        c.is_ascii_alphanumeric() || *c == b'_' || *c == b'$' || *c >= 0x80
                    }) {
                        self.i += 1;
                    }
                    self.push(Kind::Ident, start);
                }
                c if c.is_ascii_digit() => {
                    while self
                        .s
                        .get(self.i)
                        .is_some_and(|c| c.is_ascii_alphanumeric() || *c == b'_' || *c == b'.')
                    {
                        self.i += 1;
                    }
                    self.push(Kind::Other, start);
                }
                _ => {
                    self.i += 1;
                    self.push(Kind::Punct(c), start);
                }
            }
        }
        if stop.is_some() {
            return Err("unterminated template expression".into());
        }
        Ok(())
    }
}

/// Splits `src` into tokens and string literals.
pub fn lex(src: &str) -> Result<Lexed, String> {
    let mut lx = Lexer {
        s: src.as_bytes(),
        i: 0,
        out: Lexed::default(),
        brackets: Vec::new(),
        closed_head: false,
        depth: 0,
    };
    if src.starts_with('\u{feff}') {
        lx.i = 3;
    }
    if src[lx.i..].starts_with("#!") {
        while lx.i < lx.s.len() && lx.s[lx.i] != b'\n' {
            lx.i += 1;
        }
    }
    lx.code(src, None)?;
    if !lx.brackets.is_empty() {
        return Err("brackets are not closed".into());
    }
    mark_risky(src, &mut lx.out);
    mark_types(src, &mut lx.out);
    Ok(lx.out)
}

/// Flags the literals next to a comparison or `case`, and the object keys.
fn mark_risky(src: &str, out: &mut Lexed) {
    let toks = &out.toks;
    for (n, t) in toks.iter().enumerate() {
        let Kind::Lit(k) = t.kind else { continue };
        let prev = n.checked_sub(1).map(|p| &toks[p]);
        let next = toks.get(n + 1);
        let compare = |t: Option<&Tok>| t.is_some_and(|t| t.kind == Kind::Compare);
        let key = matches!(prev.map(|p| &p.kind), Some(Kind::Punct(b'{' | b',')))
            && matches!(next.map(|p| &p.kind), Some(Kind::Punct(b':')));
        let case = prev.is_some_and(|t| t.kind == Kind::Ident && &src[t.start..t.end] == "case");
        if compare(prev) || compare(next) || key || case {
            out.lits[k].risky = true;
        }
    }
}

/// Whether the token ends a type or an expression, so a line break after it can end the
/// statement.
fn ends_value(t: &Tok) -> bool {
    matches!(
        t.kind,
        Kind::Ident | Kind::Lit(_) | Kind::Other | Kind::Punct(b')' | b']' | b'}' | b'>')
    )
}

/// What an open bracket holds, as far as the colons in it are concerned.
struct Frame {
    open: usize,
    /// An object literal: a colon in it is a property colon.
    object: bool,
    /// The body of an `enum`: a `=` in it starts a member's initializer.
    members: bool,
    /// `?` and `case` seen whose colon is still to come.
    pending: usize,
}

/// Flags the literals in a type, where a template with a value in it is not valid:
/// - after the `:` of a type annotation (a parameter, a variable, a return type, a member
///   of a class, interface or type literal), and in the rest of that type,
/// - the right side of `type X =`, after `as` and `satisfies`, between the `<` `>` of
///   type arguments,
/// - the initializer of an `enum` member,
/// - before `as const`, or in an array or object literal that `as const` follows.
///
/// The colon of an object literal, of a conditional expression and of `case` is not a type
/// annotation. There are no line breaks in the tokens; one is looked for in the text
/// between two tokens, where it ends a type that a value follows.
fn mark_types(src: &str, out: &mut Lexed) {
    let toks = &out.toks;
    let word = |n: usize, w: &str| {
        toks.get(n)
            .is_some_and(|t| t.kind == Kind::Ident && &src[t.start..t.end] == w)
    };
    let punct = |n: usize, c: u8| toks.get(n).is_some_and(|t| t.kind == Kind::Punct(c));
    let adjacent = |a: usize, b: usize| toks.get(b).is_some_and(|t| toks[a].end == t.start);
    let mut flagged: Vec<usize> = Vec::new();
    let lit_at = |n: usize| match toks[n].kind {
        Kind::Lit(k) => Some(k),
        _ => None,
    };
    // `type X<..> =`: the `=` that starts the type.
    let mut alias: std::collections::BTreeSet<usize> = std::collections::BTreeSet::new();
    for n in 0..toks.len() {
        if word(n, "type")
            && !(n > 0 && punct(n - 1, b'.'))
            && toks.get(n + 1).is_some_and(|t| t.kind == Kind::Ident)
        {
            let mut j = n + 2;
            if punct(j, b'<') {
                let mut angle = 0;
                while j < toks.len() && j < n + 200 {
                    match toks[j].kind {
                        Kind::Punct(b'<') => angle += 1,
                        Kind::Punct(b'>') if !punct(j - 1, b'=') => angle -= 1,
                        _ => {}
                    }
                    j += 1;
                    if angle == 0 {
                        break;
                    }
                }
            }
            if punct(j, b'=') && !punct(j + 1, b'>') {
                alias.insert(j);
            }
        }
        // Type arguments: `<` right after a name, up to its `>`.
        if punct(n, b'<') && n > 0 && toks[n - 1].kind == Kind::Ident && adjacent(n - 1, n) {
            let (mut angle, mut j) = (0, n);
            let mut closed = None;
            while j < toks.len() && j < n + 200 {
                match toks[j].kind {
                    Kind::Punct(b'<') => angle += 1,
                    Kind::Punct(b'>') if !punct(j - 1, b'=') => {
                        angle -= 1;
                        if angle == 0 {
                            closed = Some(j);
                            break;
                        }
                    }
                    Kind::Punct(b';') => break,
                    _ => {}
                }
                j += 1;
            }
            if let Some(end) = closed {
                flagged.extend((n..end).filter_map(lit_at));
            }
        }
    }
    // The first frame is the file, which no bracket closes.
    let mut stack: Vec<Frame> = vec![Frame {
        open: 0,
        object: false,
        members: false,
        pending: 0,
    }];
    // The depths at which a type is being read.
    // The depths at which a type is being read, and whether it is the return type of an
    // arrow function (a `:` after `)`), which its `=>` ends.
    let mut region: Vec<usize> = Vec::new();
    let mut returns: Vec<bool> = Vec::new();
    let start = |region: &mut Vec<usize>, returns: &mut Vec<bool>, depth: usize, ret: bool| {
        if region.last() != Some(&depth) {
            region.push(depth);
            returns.push(ret);
        }
    };
    let mut skip = 0;
    for n in 0..toks.len() {
        let t = &toks[n];
        if skip > 0 {
            skip -= 1;
            continue;
        }
        // A line break, then a name, ends a type that is complete.
        if region.last() == Some(&stack.len())
            && n > 0
            && t.kind == Kind::Ident
            && ends_value(&toks[n - 1])
            && src
                .get(toks[n - 1].end..t.start)
                .is_some_and(|gap| gap.contains('\n'))
            && !matches!(
                &src[t.start..t.end],
                "extends" | "as" | "satisfies" | "keyof" | "typeof" | "in" | "is" | "infer"
            )
        {
            region.pop();
            returns.pop();
        }
        match t.kind {
            Kind::Lit(k) => {
                if !region.is_empty() {
                    flagged.push(k);
                }
                if word(n + 1, "as") && word(n + 2, "const") {
                    flagged.push(k);
                }
            }
            Kind::Punct(c @ (b'(' | b'[' | b'{')) => {
                let prev = n.checked_sub(1).map(|p| &toks[p]);
                let before = prev.map(|p| &p.kind);
                let named = |w: &str| prev.is_some_and(|p| &src[p.start..p.end] == w);
                let mut object = false;
                let mut members = false;
                if c == b'{' {
                    let value_start = match before {
                        Some(Kind::Punct(
                            b'=' | b'(' | b',' | b'[' | b':' | b'?' | b'|' | b'&' | b'+' | b'!',
                        )) => true,
                        Some(Kind::Ident) => matches!(
                            prev.map(|p| &src[p.start..p.end]),
                            Some(
                                "return"
                                    | "yield"
                                    | "await"
                                    | "default"
                                    | "typeof"
                                    | "void"
                                    | "throw"
                                    | "in"
                                    | "of"
                            )
                        ),
                        _ => false,
                    };
                    if region.last() == Some(&stack.len()) {
                        // A type literal follows what starts a type (`:`, `=` of an
                        // alias, `|`, `&`, `<`, `,`, `(`, `[`, `?`, `=>`); after a complete
                        // type (`void {`, `string[] {`, `Promise<T> {`) the brace opens
                        // the body of a function or class.
                        let starts_type = matches!(
                            before,
                            Some(Kind::Punct(
                                b':' | b'=' | b'|' | b'&' | b'<' | b',' | b'(' | b'[' | b'?'
                            ))
                        ) || (matches!(before, Some(Kind::Punct(b'>')))
                            && n >= 2
                            && toks[n - 2].kind == Kind::Punct(b'='));
                        if !starts_type {
                            region.pop();
                            returns.pop();
                        }
                    } else if !region.is_empty() {
                        // In the brackets of a type.
                    } else {
                        object = value_start;
                        members = n >= 2 && word(n - 2, "enum") && !named("enum");
                    }
                }
                stack.push(Frame {
                    open: n,
                    object,
                    members,
                    pending: 0,
                });
            }
            Kind::Punct(b')' | b']' | b'}') => {
                if stack.len() > 1
                    && let Some(f) = stack.pop()
                    && word(n + 1, "as")
                    && word(n + 2, "const")
                {
                    flagged.extend((f.open..n).filter_map(lit_at));
                }
                while region.last().is_some_and(|&d| d > stack.len()) {
                    region.pop();
                    returns.pop();
                }
            }
            Kind::Punct(b'?') => {
                if punct(n + 1, b'?') && adjacent(n, n + 1) {
                    skip = 1;
                } else if !(punct(n + 1, b'.') && adjacent(n, n + 1))
                    && !punct(n + 1, b':')
                    && let Some(f) = stack.last_mut()
                {
                    f.pending += 1;
                }
            }
            Kind::Punct(b':') => {
                let after_paren = n > 0 && punct(n - 1, b')');
                let (pending, object) = stack.last().map_or((0, false), |f| (f.pending, f.object));
                if pending > 0 {
                    if let Some(f) = stack.last_mut() {
                        f.pending -= 1;
                    }
                } else if !(object && !after_paren) {
                    start(&mut region, &mut returns, stack.len(), after_paren);
                }
            }
            Kind::Punct(b'=') => {
                if punct(n + 1, b'>') && adjacent(n, n + 1) {
                    // An arrow ends the return type of an arrow function; in a function
                    // type the type goes on.
                    if region.last() == Some(&stack.len()) && returns.last() == Some(&true) {
                        region.pop();
                        returns.pop();
                    }
                } else if alias.contains(&n) || stack.last().is_some_and(|f| f.members) {
                    start(&mut region, &mut returns, stack.len(), false);
                } else if region.last() == Some(&stack.len()) {
                    region.pop();
                    returns.pop();
                }
            }
            Kind::Punct(b',' | b';') => {
                if region.last() == Some(&stack.len()) {
                    region.pop();
                    returns.pop();
                }
            }
            Kind::Ident => match &src[t.start..t.end] {
                "case" => {
                    if let Some(f) = stack.last_mut() {
                        f.pending += 1;
                    }
                }
                "default" if punct(n + 1, b':') => {
                    if let Some(f) = stack.last_mut() {
                        f.pending += 1;
                    }
                }
                "as" | "satisfies"
                    if n > 0
                        && !punct(n - 1, b'.')
                        && !punct(n - 1, b'*')
                        && !word(n + 1, "const") =>
                {
                    start(&mut region, &mut returns, stack.len(), false);
                }
                _ => {}
            },
            _ => {}
        }
    }
    for k in flagged {
        out.lits[k].risky = true;
    }
}

/// Words of a callee that make the arguments text for people or for a check, not a
/// resource: `console.log(...)`, `logger.info(...)`, `assert.equal(...)`, `expect(...)`.
const TEXT_CALLEES: &[&str] = &["console", "logger", "log", "assert", "expect"];
/// Properties that hold prose.
const TEXT_PROPERTIES: &[&str] = &["description", "comment", "message", "title"];

/// Whether the literal `lit` is in an obvious non-resource context: an argument of a call
/// of `console`, a logger, `assert` or `expect`, or of `new ...Error`, or the value of a
/// property named `description`, `comment`, `message` or `title`. Such text mentions a
/// resource name; it is not the resource.
pub fn is_text_context(src: &str, lx: &Lexed, lit: usize) -> bool {
    let toks = &lx.toks;
    let Some(n) = toks.iter().position(|t| t.kind == Kind::Lit(lit)) else {
        return false;
    };
    let text = |t: &Tok| &src[t.start..t.end];
    // The property whose value it is.
    if n >= 2
        && toks[n - 1].kind == Kind::Punct(b':')
        && matches!(toks[n - 2].kind, Kind::Ident | Kind::Lit(_))
    {
        let name = match toks[n - 2].kind {
            Kind::Lit(k) => lx.lits[k].texts.first().map_or("", |&(a, b)| &src[a..b]),
            _ => text(&toks[n - 2]),
        };
        if TEXT_PROPERTIES.contains(&name.to_ascii_lowercase().as_str()) {
            return true;
        }
    }
    // The calls it is an argument of, innermost first.
    let mut depth = 0usize;
    for at in (0..n).rev() {
        match toks[at].kind {
            Kind::Punct(b')' | b']' | b'}') => depth += 1,
            Kind::Punct(b'(') if depth == 0 => {
                let names = callee(src, toks, at);
                if names.iter().any(|w| {
                    let w = w.to_ascii_lowercase();
                    TEXT_CALLEES.contains(&w.as_str()) || w.starts_with("assert")
                }) {
                    return true;
                }
                let new = names.first().is_some_and(|w| w.ends_with("Error"))
                    && callee_start(toks, at)
                        .checked_sub(1)
                        .is_some_and(|p| toks[p].kind == Kind::Ident && text(&toks[p]) == "new");
                if new {
                    return true;
                }
            }
            Kind::Punct(b'(' | b'[' | b'{') => depth = depth.saturating_sub(1),
            _ => {}
        }
    }
    false
}

/// The index of the first token of the callee that the `(` at `open` calls: back over
/// `a.b.c`, and over the arguments of a call it continues (`expect(x).toBe`).
fn callee_start(toks: &[Tok], open: usize) -> usize {
    let mut at = open;
    loop {
        let Some(prev) = at.checked_sub(1) else {
            return at;
        };
        if toks[prev].kind != Kind::Ident {
            return at;
        }
        at = prev;
        match at.checked_sub(1) {
            Some(dot) if toks[dot].kind == Kind::Punct(b'.') => {
                at = dot;
                // `)` before the dot: the callee continues a call.
                if let Some(close) = at.checked_sub(1)
                    && toks[close].kind == Kind::Punct(b')')
                {
                    let mut depth = 0usize;
                    let mut j = close;
                    loop {
                        match toks[j].kind {
                            Kind::Punct(b')') => depth += 1,
                            Kind::Punct(b'(') => {
                                depth -= 1;
                                if depth == 0 {
                                    break;
                                }
                            }
                            _ => {}
                        }
                        if j == 0 {
                            return at;
                        }
                        j -= 1;
                    }
                    at = j;
                    continue;
                }
                at = dot;
            }
            _ => return at,
        }
    }
}

/// The names of the callee of the `(` at `open`, last first: `this.logger.info(` gives
/// `info`, `logger`, `this`; `expect(x).toBe(` gives `toBe`, `expect`.
fn callee(src: &str, toks: &[Tok], open: usize) -> Vec<String> {
    let start = callee_start(toks, open);
    let mut depth = 0usize;
    let mut names = Vec::new();
    for t in &toks[start..open] {
        match t.kind {
            Kind::Punct(b'(' | b'[' | b'{') => depth += 1,
            Kind::Punct(b')' | b']' | b'}') => depth = depth.saturating_sub(1),
            Kind::Ident if depth == 0 => names.push(src[t.start..t.end].to_string()),
            _ => {}
        }
    }
    names.reverse();
    names
}

/// What an import brings in.
#[derive(Debug)]
pub enum Bound {
    /// `import { a, b as c } from`: the imported and local names, and the byte after
    /// the last name.
    Named {
        names: Vec<(String, String)>,
        after_last: usize,
    },
    /// `import * as ns from`, `import ns = require()` and `const ns = require()`.
    Namespace(String),
    /// A default import, or a side effect.
    Other,
}

#[derive(Debug)]
pub struct Import {
    pub module: String,
    pub bound: Vec<Bound>,
    /// `import type`: it brings in no value.
    pub type_only: bool,
    /// The byte after the statement, with its `;`.
    pub end: usize,
}

/// The imports of a file: the statements at its top level, not a `require` in a function.
pub fn imports(src: &str, lx: &Lexed) -> Vec<Import> {
    let toks = &lx.toks;
    let text = |t: &Tok| &src[t.start..t.end];
    let word = |n: usize, w: &str| {
        toks.get(n)
            .is_some_and(|t| t.kind == Kind::Ident && text(t) == w)
    };
    let punct = |n: usize, c: u8| toks.get(n).is_some_and(|t| t.kind == Kind::Punct(c));
    let literal = |n: usize| -> Option<String> {
        match toks.get(n)?.kind {
            Kind::Lit(k) => lx.lits[k]
                .texts
                .first()
                .map(|&(a, b)| src[a..b].to_string()),
            _ => None,
        }
    };
    let mut out = Vec::new();
    let mut depth = 0usize;
    for i in 0..toks.len() {
        let top = depth == 0;
        match toks[i].kind {
            Kind::Punct(b'(' | b'[' | b'{') => depth += 1,
            Kind::Punct(b')' | b']' | b'}') => depth = depth.saturating_sub(1),
            _ => {}
        }
        if !top {
            continue;
        }
        if word(i, "import") && !punct(i + 1, b'(') && !(i > 0 && punct(i - 1, b'.')) {
            let mut j = i + 1;
            let mut type_only = false;
            if word(j, "type")
                && toks
                    .get(j + 1)
                    .is_some_and(|t| t.kind != Kind::Ident || text(t) != "from")
                && !punct(j + 1, b',')
            {
                type_only = true;
                j += 1;
            }
            let mut bound = Vec::new();
            let mut module = None;
            while j < toks.len() && module.is_none() {
                match &toks[j].kind {
                    Kind::Lit(_) => {
                        module = literal(j);
                        j += 1;
                    }
                    Kind::Punct(b'{') => {
                        let (mut names, mut after_last) = (Vec::new(), toks[j].end);
                        j += 1;
                        while j < toks.len() && !punct(j, b'}') {
                            if toks[j].kind == Kind::Ident {
                                let mut name = text(&toks[j]).to_string();
                                let mut inline_type = false;
                                if name == "type"
                                    && toks
                                        .get(j + 1)
                                        .is_some_and(|t| t.kind == Kind::Ident && text(t) != "as")
                                {
                                    inline_type = true;
                                    j += 1;
                                    name = text(&toks[j]).to_string();
                                }
                                let mut local = name.clone();
                                if word(j + 1, "as")
                                    && toks.get(j + 2).is_some_and(|t| t.kind == Kind::Ident)
                                {
                                    j += 2;
                                    local = text(&toks[j]).to_string();
                                }
                                after_last = toks[j].end;
                                if !inline_type {
                                    names.push((name, local));
                                }
                            }
                            j += 1;
                        }
                        bound.push(Bound::Named { names, after_last });
                        j += 1;
                    }
                    Kind::Punct(b'*') => {
                        if word(j + 1, "as")
                            && toks.get(j + 2).is_some_and(|t| t.kind == Kind::Ident)
                        {
                            bound.push(Bound::Namespace(text(&toks[j + 2]).to_string()));
                            j += 3;
                        } else {
                            j += 1;
                        }
                    }
                    Kind::Ident if text(&toks[j]) == "from" => j += 1,
                    Kind::Ident => {
                        let name = text(&toks[j]).to_string();
                        if punct(j + 1, b'=') && word(j + 2, "require") && punct(j + 3, b'(') {
                            bound.push(Bound::Namespace(name));
                            module = literal(j + 4);
                            j += 5;
                        } else {
                            bound.push(Bound::Other);
                            j += 1;
                        }
                    }
                    Kind::Punct(b',') => j += 1,
                    _ => break,
                }
            }
            if let Some(module) = module {
                let mut end = toks[j.saturating_sub(1).min(toks.len() - 1)].end;
                if punct(j, b')') {
                    end = toks[j].end;
                    j += 1;
                }
                if punct(j, b';') {
                    end = toks[j].end;
                }
                out.push(Import {
                    module,
                    bound,
                    type_only,
                    end,
                });
            }
        } else if (word(i, "const") || word(i, "let") || word(i, "var"))
            && toks.get(i + 1).is_some_and(|t| t.kind == Kind::Ident)
            && punct(i + 2, b'=')
            && word(i + 3, "require")
            && punct(i + 4, b'(')
            && let Some(module) = literal(i + 5)
        {
            let mut end = toks.get(i + 6).map_or(src.len(), |t| t.end);
            if punct(i + 7, b';') {
                end = toks[i + 7].end;
            }
            out.push(Import {
                module,
                bound: vec![Bound::Namespace(text(&toks[i + 1]).to_string())],
                type_only: false,
                end,
            });
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn texts(src: &str) -> Vec<String> {
        let lx = lex(src).unwrap();
        lx.lits
            .iter()
            .flat_map(|l| l.texts.iter().map(|&(a, b)| src[a..b].to_string()))
            .collect()
    }

    fn risky(src: &str) -> Vec<bool> {
        lex(src).unwrap().lits.iter().map(|l| l.risky).collect()
    }

    #[test]
    fn strings_and_templates_have_their_text() {
        assert_eq!(texts(r#"const a = 'x\'y' + "z";"#), [r"x\'y", "z"]);
        assert_eq!(
            texts("const a = `a${b + 'in'}c${`d`}e`;"),
            ["a", "c", "e", "in", "d"]
        );
    }

    #[test]
    fn a_slash_after_a_statement_head_or_a_block_starts_a_regular_expression() {
        // After `if (...)` and `}` of a block the quote in the expression is not a string.
        assert_eq!(texts("if (x) /'/.test(y); const a = 'z';"), ["z"]);
        assert_eq!(texts("while (x) /\"/.exec(s); const a = 'z';"), ["z"]);
        assert_eq!(
            texts("function f() { return 1; }\n/'/.test(s); const a = 'z';"),
            ["z"]
        );
        assert_eq!(
            texts("if (a) { b(); } else { c(); }\n/'/.test(s); const a = 'z';"),
            ["z"]
        );
        // Division stays division after a call and after an object literal or a value.
        assert_eq!(
            texts("const a = f(x) / 2; const b = 'y'; const c = { k: 1 } / 3;"),
            ["y"]
        );
        assert_eq!(texts("const r = (a + b) / 'x'.length;"), ["x"]);
    }

    #[test]
    fn comments_and_regular_expressions_hold_no_strings() {
        let src =
            "// 'a'\n/* \"b\" */ const r = /['\"]x/g; const d = 4 / 2; const s = 'c'; // `d`\n";
        assert_eq!(texts(src), ["c"]);
        assert_eq!(texts("#!/usr/bin/env node\nconst a = 'b';"), ["b"]);
    }

    #[test]
    fn nesting_past_the_limit_is_an_error_not_a_stack_overflow() {
        // Templates in the parts of templates: 200,000 levels overflow the stack of a
        // reader that recurses without a limit.
        let nest = |n: usize| format!("const a = {}x{};\n", "`${".repeat(n), "}`".repeat(n));
        assert_eq!(lex(&nest(200_000)).unwrap_err(), TOO_DEEP);
        assert!(lex(&nest(MAX_DEPTH)).is_ok());
        assert_eq!(lex(&nest(MAX_DEPTH + 1)).unwrap_err(), TOO_DEEP);
    }

    #[test]
    fn unterminated_input_and_unbalanced_brackets_are_errors() {
        for bad in [
            "const a = 'x",
            "const a = `x",
            "/* x",
            "f(",
            "}",
            "a = [1)",
            "const a = `${x`",
        ] {
            assert!(lex(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn a_comparison_operand_a_key_and_an_index_are_risky() {
        assert_eq!(risky("if (a === 'x') {}"), [true]);
        assert_eq!(risky("if ('x' != a) {}"), [true]);
        assert_eq!(risky("switch (a) { case 'x': break; }"), [true]);
        assert_eq!(risky("const o = { 'k': 1, v: 'y' };"), [true, false]);
        assert_eq!(risky("const v = o['x'];"), [true]);
        assert_eq!(risky("const v = f(o[g('x')]);"), [true]);
        assert_eq!(
            risky("const v = c ? 'a' : 'b'; const w = ['c'];"),
            [false, false, false]
        );
        assert_eq!(risky("x = { a: c ? 'p' : 'q' };"), [false, false]);
    }

    #[test]
    fn a_literal_in_a_type_an_enum_initializer_or_before_as_const_is_risky() {
        let risky_lits = |src: &str| -> Vec<bool> { risky(src) };
        let cases: &[(&str, &[bool])] = &[
            // Type positions.
            ("enum E { A = 'x', B = 'y' }", &[true, true]),
            ("const enum E { A = 'x' }", &[true]),
            ("type T = 'x';", &[true]),
            ("export type T<A> = 'x' | 'y';", &[true, true]),
            (
                "type T =\n  | 'a'\n  | 'b';\nconst v = 'c';",
                &[true, true, false],
            ),
            ("type T = 'a'\nconst v = 'c';", &[true, false]),
            ("const a: 'x' = 'x';", &[true, false]),
            (
                "function f(a: 'x', b = 'y'): 'z' { return 'w'; }",
                &[true, false, true, false],
            ),
            ("const f = (a: 'x') => 'y';", &[true, false]),
            ("class C { p: 'x' = 'y'; q = 'z'; }", &[true, false, false]),
            ("interface I { a: 'x'; b?: 'y' }", &[true, true]),
            ("const v = w as 'x';", &[true]),
            ("const v = w satisfies Foo<'x'>;", &[true]),
            ("const m = new Map<string, 'x'>();", &[true]),
            ("const v = f<'x'>('y');", &[true, false]),
            ("type F = (a: 'x') => 'y';", &[true, true]),
            // `as const`.
            ("const a = 'x' as const;", &[true]),
            ("const a = ['x', 'y'] as const;", &[true, true]),
            (
                "const a = { k: 'x', n: { m: 'y' } } as const;",
                &[true, true],
            ),
            // Values stay values.
            (
                "const o = { a: 'x', b: c ? 'y' : 'z' };",
                &[false, false, false],
            ),
            ("f({ a: 'x' }, 'y', ['z']);", &[false, false, false]),
            ("const a = c ? 'x' : 'y';", &[false, false]),
            ("return cond ? { a: 'x' } : 'y';", &[false, false]),
            (
                "switch (v) { case 'a': return 'b'; default: return 'c'; }",
                &[true, false, false],
            ),
            ("const v = a?.b ?? 'x';", &[false]),
            (
                "class C { constructor(a: string) { this.x = { k: 'y' }; } }",
                &[false],
            ),
            (
                "import * as c from 'aws-cdk-lib';\nconst v = 'x';",
                &[false, false],
            ),
            ("const a = x < 'y';", &[false]),
        ];
        for (src, want) in cases {
            // `case` literals are comparisons and stay risky as before.
            assert_eq!(&risky_lits(src), want, "{src}");
        }
    }

    #[test]
    fn a_body_after_a_return_type_is_code_not_a_type() {
        for src in [
            "class C { private f(): void { g({ r: ['x'] }); } }",
            "function f(): string { return 'x'; }",
            "function f(): Promise<void> { return h('x'); }",
            "function f(): string[] { return ['x']; }",
            "const f = (): void => { g('x'); };",
            "function f(): A | B { return 'x'; }",
        ] {
            assert_eq!(risky(src), [false], "{src}");
        }
        // A type literal after the colon is still a type.
        assert_eq!(
            risky("function f(): { a: 'x' } { return g('y'); }"),
            [true, false]
        );
        assert_eq!(risky("let v: { a: 'x' } | null = null;"), [true]);
    }

    #[test]
    fn a_template_literal_in_a_type_with_names_in_its_parts_is_read() {
        // The tokens of the parts of a template come after the token of the template,
        // which ends after them: no text lies between the two.
        assert_eq!(risky("type T = `a${B}c`;\nconst v = 'x';"), [true, false]);
        assert_eq!(
            risky("function f(a: `p${Q}`, b = `r${S}`) {}"),
            [true, false]
        );
        assert_eq!(
            risky("const m = new Map<string, `k${K}`>();\nconst v = 'x';"),
            [true, false]
        );
    }

    #[test]
    fn a_byte_order_mark_and_a_nested_require_are_not_imports() {
        let src = "\u{feff}import { Stack } from 'aws-cdk-lib';\nfunction f() { const c = require('aws-cdk-lib'); }\n";
        let lx = lex(src).unwrap();
        let im = imports(src, &lx);
        assert_eq!(im.len(), 1, "{im:?}");
        assert!(matches!(&im[0].bound[0], Bound::Named { names, .. } if names.len() == 1));
        let src = "import type { Aws } from 'aws-cdk-lib';\nimport { type Stack, App } from 'aws-cdk-lib';\n";
        let im = imports(src, &lex(src).unwrap());
        assert!(im[0].type_only && !im[1].type_only);
        let Bound::Named { names, .. } = &im[1].bound[0] else {
            panic!("named");
        };
        assert_eq!(names, &[("App".to_string(), "App".to_string())]);
    }

    #[test]
    fn text_and_log_arguments_are_not_a_resource() {
        let text = |src: &str| -> Vec<bool> {
            let lx = lex(src).unwrap();
            (0..lx.lits.len())
                .map(|k| is_text_context(src, &lx, k))
                .collect()
        };
        assert_eq!(text("console.log('a', 'b');"), [true, true]);
        assert_eq!(text("this.logger.warn(`x ${y}`);"), [true]);
        assert_eq!(text("throw new Error('a');"), [true]);
        assert_eq!(text("const e = new TypeError('a' + f('b'));"), [true, true]);
        assert_eq!(
            text("assert.equal(x, 'a'); assertEquals(x, 'b');"),
            [true, true]
        );
        assert_eq!(
            text("expect(x).toBe('a'); expect(f('b')).toEqual('c');"),
            [true, true, true]
        );
        assert_eq!(
            text("f({ description: 'a', Message: 'b', title: 'c', comment: 'd', name: 'e' });"),
            [true, true, true, true, false]
        );
        // A resource, an argument of a call that is not one of those, and a name that only
        // contains one of the words.
        assert_eq!(
            text("new Role(scope, 'a', { roleName: 'b' });"),
            [false, false]
        );
        assert_eq!(
            text("foo(log).bar('a'); catalog('b'); new Errors('c');"),
            [false, false, false]
        );
        assert_eq!(text("const a = 'x';"), [false]);
    }

    #[test]
    fn imports_are_read_in_their_forms() {
        let src = "import { Stack, Aws as A, type X } from 'aws-cdk-lib';\nimport * as cdk from \"aws-cdk-lib\"\nimport lib = require('aws-cdk-lib');\nconst k = require('aws-cdk-lib');\nimport D from './d';\nimport './side';\nconst x = import('y');\n";
        let lx = lex(src).unwrap();
        let im = imports(src, &lx);
        let modules: Vec<&str> = im.iter().map(|i| i.module.as_str()).collect();
        assert_eq!(
            modules,
            [
                "aws-cdk-lib",
                "aws-cdk-lib",
                "aws-cdk-lib",
                "aws-cdk-lib",
                "./d",
                "./side"
            ]
        );
        let Bound::Named { names, after_last } = &im[0].bound[0] else {
            panic!("named");
        };
        assert_eq!(
            names,
            &[("Stack".into(), "Stack".into()), ("Aws".into(), "A".into()),]
        );
        // The names a value can use leave out `type X`, but a name is added after it.
        assert_eq!(&src[after_last - 1..*after_last], "X");
        assert!(matches!(&im[1].bound[0], Bound::Namespace(n) if n == "cdk"));
        assert!(matches!(&im[2].bound[0], Bound::Namespace(n) if n == "lib"));
        assert!(matches!(&im[3].bound[0], Bound::Namespace(n) if n == "k"));
        assert_eq!(
            &src[..im[0].end],
            "import { Stack, Aws as A, type X } from 'aws-cdk-lib';"
        );
    }
}
