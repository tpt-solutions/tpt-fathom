//! Display-filter MVP: a tiny boolean expression language over the decoded field tree.
//!
//! Grammar (whitespace-insensitive):
//!
//! ```text
//! expr    := or_expr
//! or_expr := and_expr ("or" and_expr)*
//! and_expr:= not_expr ("and" not_expr)*
//! not_expr:= "not" not_expr | primary
//! primary := "(" expr ")" | comparison | presence
//! comparison := path ("==" | "!=") value
//! presence   := path
//! path    := ident ("." ident)*
//! value   := number | ident | string | "true" | "false"
//! ```
//!
//! `path` matches any field whose dotted path ends with that path (suffix match), so
//! `dst_port==80` finds `dst_port` at any nesting depth and `payload.method==GET` requires
//! the literal chain. Values compare against the field's display form: integers as
//! decimal, enums by name or raw, strings/bools directly, bytes as lowercase hex with no
//! `0x` prefix.

use fathom_engine::{DecodedField, FieldValue};

#[derive(Debug, Clone, PartialEq)]
enum Token {
    Ident(String),
    Number(String),
    Str(String),
    Eq,
    Ne,
    LParen,
    RParen,
    And,
    Or,
    Not,
}

#[derive(Debug, Clone, PartialEq)]
enum CmpOp {
    Eq,
    Ne,
}

#[derive(Debug, Clone, PartialEq)]
enum Node {
    Presence(Vec<String>),
    Cmp(Vec<String>, CmpOp, Literal),
    And(Box<Node>, Box<Node>),
    Or(Box<Node>, Box<Node>),
    Not(Box<Node>),
}

#[derive(Debug, Clone, PartialEq)]
enum Literal {
    Ident(String),
    Number(String),
    Str(String),
    Bool(bool),
}

/// A parsed display filter. Build with [`parse`], evaluate with [`matches()`].
#[derive(Debug, Clone)]
pub struct Filter {
    root: Node,
}

/// Parse a display-filter expression. Returns a human-readable error on bad syntax.
pub fn parse(input: &str) -> Result<Filter, String> {
    let tokens = tokenize(input)?;
    let mut pos = 0usize;
    let root = parse_or(&tokens, &mut pos)?;
    if pos != tokens.len() {
        return Err(format!("unexpected token at position {pos}"));
    }
    Ok(Filter { root })
}

/// True when the decoded field tree satisfies the filter.
pub fn matches(filter: &Filter, fields: &[DecodedField]) -> bool {
    eval(&filter.root, fields)
}

fn tokenize(input: &str) -> Result<Vec<Token>, String> {
    let mut tokens = Vec::new();
    let mut chars = input.chars().peekable();
    while let Some(&c) = chars.peek() {
        if c.is_whitespace() {
            chars.next();
            continue;
        }
        match c {
            '(' => {
                tokens.push(Token::LParen);
                chars.next();
            }
            ')' => {
                tokens.push(Token::RParen);
                chars.next();
            }
            '=' => {
                chars.next();
                if chars.peek() == Some(&'=') {
                    chars.next();
                    tokens.push(Token::Eq);
                } else {
                    tokens.push(Token::Eq);
                }
            }
            '!' => {
                chars.next();
                if chars.peek() == Some(&'=') {
                    chars.next();
                    tokens.push(Token::Ne);
                } else {
                    return Err("unexpected '!' (use 'not' or '!=')".to_string());
                }
            }
            '"' | '\'' => {
                let quote = c;
                chars.next();
                let mut s = String::new();
                loop {
                    match chars.next() {
                        None => return Err("unterminated string".to_string()),
                        Some(ch) if ch == quote => break,
                        Some(ch) => s.push(ch),
                    }
                }
                tokens.push(Token::Str(s));
            }
            ch if ch.is_ascii_digit() => {
                let mut n = String::new();
                while let Some(&d) = chars.peek() {
                    if d.is_ascii_digit() || d == '.' || d == 'x' || d.is_ascii_hexdigit() {
                        // Stop bare hex unless it starts with 0x; keep digits/dots simple.
                        if d.is_ascii_hexdigit() && !d.is_ascii_digit() && !n.ends_with("0x") {
                            break;
                        }
                        n.push(d);
                        chars.next();
                    } else {
                        break;
                    }
                }
                tokens.push(Token::Number(n));
            }
            '.' => return Err("unexpected '.'".to_string()),
            ch if ch.is_alphanumeric() || ch == '_' => {
                let mut id = String::new();
                while let Some(&d) = chars.peek() {
                    if d.is_alphanumeric() || d == '_' || d == '.' {
                        id.push(d);
                        chars.next();
                    } else {
                        break;
                    }
                }
                // Split dotted path into idents later; for now keep dots inside Ident.
                match id.to_ascii_lowercase().as_str() {
                    "and" => tokens.push(Token::And),
                    "or" => tokens.push(Token::Or),
                    "not" => tokens.push(Token::Not),
                    _ => tokens.push(Token::Ident(id)),
                }
            }
            other => return Err(format!("unexpected character '{other}'")),
        }
    }
    Ok(tokens)
}

fn split_path(raw: &str) -> Vec<String> {
    raw.split('.').map(|s| s.to_string()).collect()
}

fn parse_or(tokens: &[Token], pos: &mut usize) -> Result<Node, String> {
    let mut left = parse_and(tokens, pos)?;
    while matches!(tokens.get(*pos), Some(Token::Or)) {
        *pos += 1;
        let right = parse_and(tokens, pos)?;
        left = Node::Or(Box::new(left), Box::new(right));
    }
    Ok(left)
}

fn parse_and(tokens: &[Token], pos: &mut usize) -> Result<Node, String> {
    let mut left = parse_not(tokens, pos)?;
    while matches!(tokens.get(*pos), Some(Token::And)) {
        *pos += 1;
        let right = parse_not(tokens, pos)?;
        left = Node::And(Box::new(left), Box::new(right));
    }
    Ok(left)
}

fn parse_not(tokens: &[Token], pos: &mut usize) -> Result<Node, String> {
    if matches!(tokens.get(*pos), Some(Token::Not)) {
        *pos += 1;
        let inner = parse_not(tokens, pos)?;
        return Ok(Node::Not(Box::new(inner)));
    }
    parse_primary(tokens, pos)
}

fn parse_primary(tokens: &[Token], pos: &mut usize) -> Result<Node, String> {
    match tokens.get(*pos) {
        None => Err("unexpected end of filter".to_string()),
        Some(Token::LParen) => {
            *pos += 1;
            let inner = parse_or(tokens, pos)?;
            match tokens.get(*pos) {
                Some(Token::RParen) => {
                    *pos += 1;
                    Ok(inner)
                }
                _ => Err("missing ')'".to_string()),
            }
        }
        Some(Token::Ident(raw)) => {
            let path = split_path(raw);
            *pos += 1;
            match tokens.get(*pos) {
                Some(Token::Eq) => {
                    *pos += 1;
                    let lit = parse_literal(tokens, pos)?;
                    Ok(Node::Cmp(path, CmpOp::Eq, lit))
                }
                Some(Token::Ne) => {
                    *pos += 1;
                    let lit = parse_literal(tokens, pos)?;
                    Ok(Node::Cmp(path, CmpOp::Ne, lit))
                }
                _ => Ok(Node::Presence(path)),
            }
        }
        other => Err(format!("expected field name, got {other:?}")),
    }
}

fn parse_literal(tokens: &[Token], pos: &mut usize) -> Result<Literal, String> {
    match tokens.get(*pos) {
        Some(Token::Number(n)) => {
            *pos += 1;
            Ok(Literal::Number(n.clone()))
        }
        Some(Token::Str(s)) => {
            *pos += 1;
            Ok(Literal::Str(s.clone()))
        }
        Some(Token::Ident(id)) => {
            *pos += 1;
            match id.to_ascii_lowercase().as_str() {
                "true" => Ok(Literal::Bool(true)),
                "false" => Ok(Literal::Bool(false)),
                _ => Ok(Literal::Ident(id.clone())),
            }
        }
        other => Err(format!("expected comparison value, got {other:?}")),
    }
}

fn eval(node: &Node, fields: &[DecodedField]) -> bool {
    match node {
        Node::And(a, b) => eval(a, fields) && eval(b, fields),
        Node::Or(a, b) => eval(a, fields) || eval(b, fields),
        Node::Not(a) => !eval(a, fields),
        Node::Presence(path) => find_paths(fields, path).next().is_some(),
        Node::Cmp(path, op, lit) => {
            let found = find_paths(fields, path).any(|f| value_eq(&f.value, lit));
            match op {
                CmpOp::Eq => found,
                // `!=` is true when some matching path exists but none equal the literal,
                // or when the path is absent entirely (Wireshark-ish: "not this value").
                CmpOp::Ne => {
                    let any = find_paths(fields, path).next().is_some();
                    !any || !found
                }
            }
        }
    }
}

/// Yield every field whose dotted path ends with `path` (suffix match).
fn find_paths<'a>(
    fields: &'a [DecodedField],
    path: &[String],
) -> Box<dyn Iterator<Item = &'a DecodedField> + 'a> {
    let path = path.to_vec();
    Box::new(
        flatten(fields)
            .into_iter()
            .filter(move |(p, _)| p.len() >= path.len() && p[p.len() - path.len()..] == path[..])
            .map(|(_, f)| f),
    )
}

/// Flatten the tree to (dotted path, field) pairs. Container children are included;
/// ProtocolRef fields contribute both their own name and a `schema` alias segment for
/// their children (so `payload.transaction_id` and… only field names — keep simple).
fn flatten(fields: &[DecodedField]) -> Vec<(Vec<String>, &DecodedField)> {
    let mut out = Vec::new();
    walk(fields, &mut Vec::new(), &mut out);
    out
}

fn walk<'a>(
    fields: &'a [DecodedField],
    prefix: &mut Vec<String>,
    out: &mut Vec<(Vec<String>, &'a DecodedField)>,
) {
    for field in fields {
        prefix.push(field.name.clone());
        out.push((prefix.clone(), field));
        let children: &[DecodedField] = match &field.value {
            FieldValue::Flags { bits, .. } => bits,
            FieldValue::Struct { fields } => fields,
            FieldValue::Array { elements } => elements,
            FieldValue::Variant { fields, .. } => fields,
            FieldValue::ProtocolRef { fields, .. } => fields,
            _ => &[],
        };
        if !children.is_empty() {
            walk(children, prefix, out);
        }
        prefix.pop();
    }
}

/// Canonical display string for equality checks (lowercased for ident-like forms).
fn value_eq(value: &FieldValue, lit: &Literal) -> bool {
    match (value, lit) {
        (FieldValue::UInt { value: v }, Literal::Number(n)) => match n.parse::<u64>() {
            Ok(want) => *v == want,
            Err(_) => false,
        },
        (FieldValue::Int { value: v }, Literal::Number(n)) => match n.parse::<i64>() {
            Ok(want) => *v == want,
            Err(_) => false,
        },
        (FieldValue::Bool { value: v }, Literal::Bool(b)) => v == b,
        (FieldValue::Enum { raw, name }, Literal::Ident(id)) => {
            name == id || &raw.to_string() == id || &format!("{raw:#x}") == id
        }
        (FieldValue::Enum { raw, .. }, Literal::Number(n)) => match n.parse::<u64>() {
            Ok(want) => *raw == want,
            Err(_) => false,
        },
        (FieldValue::String { value }, Literal::Str(s)) => value == s,
        (FieldValue::String { value }, Literal::Ident(id)) => value == id,
        (FieldValue::Bytes { hex }, Literal::Ident(id)) => hex_eq(hex, id),
        (FieldValue::Bytes { hex }, Literal::Str(s)) => hex_eq(hex, s),
        (FieldValue::Raw { hex, .. }, Literal::Ident(id)) => hex_eq(hex, id),
        (FieldValue::Raw { hex, .. }, Literal::Str(s)) => hex_eq(hex, s),
        (FieldValue::ProtocolRef { schema, .. }, Literal::Ident(id)) => schema == id,
        (FieldValue::Variant { case, .. }, Literal::Ident(id)) => case == id,
        _ => false,
    }
}

fn hex_eq(hex: &str, want: &str) -> bool {
    let h = hex.strip_prefix("0x").unwrap_or(hex).to_ascii_lowercase();
    let w = want.strip_prefix("0x").unwrap_or(want).to_ascii_lowercase();
    h == w
}

#[cfg(test)]
mod tests {
    use super::*;
    use fathom_engine::FieldValue;

    fn field(name: &str, value: FieldValue) -> DecodedField {
        DecodedField {
            name: name.to_string(),
            value,
            bit_offset: 0,
            bit_length: 0,
            checksum: None,
        }
    }

    fn sample() -> Vec<DecodedField> {
        vec![
            field(
                "protocol",
                FieldValue::Enum {
                    raw: 6,
                    name: "TCP".into(),
                },
            ),
            field(
                "payload",
                FieldValue::Struct {
                    fields: vec![field("dst_port", FieldValue::UInt { value: 80 })],
                },
            ),
        ]
    }

    #[test]
    fn parses_and_matches_presence() {
        let f = parse("protocol").unwrap();
        assert!(matches(&f, &sample()));
        let f = parse("nope").unwrap();
        assert!(!matches(&f, &sample()));
    }

    #[test]
    fn matches_enum_and_nested_uint() {
        let f = parse("protocol==TCP").unwrap();
        assert!(matches(&f, &sample()));
        let f = parse("dst_port==80").unwrap();
        assert!(matches(&f, &sample()));
        let f = parse("dst_port==443").unwrap();
        assert!(!matches(&f, &sample()));
        let f = parse("dst_port!=443").unwrap();
        assert!(matches(&f, &sample()));
    }

    #[test]
    fn boolean_ops_and_parens() {
        let f = parse("protocol==TCP and dst_port==80").unwrap();
        assert!(matches(&f, &sample()));
        let f = parse("protocol==UDP or dst_port==80").unwrap();
        assert!(matches(&f, &sample()));
        let f = parse("not protocol==UDP").unwrap();
        assert!(matches(&f, &sample()));
        let f = parse("(protocol==UDP) or (dst_port==80 and protocol==TCP)").unwrap();
        assert!(matches(&f, &sample()));
    }

    #[test]
    fn rejects_garbage() {
        assert!(parse("==").is_err());
        assert!(parse("a==").is_err());
        assert!(parse("(a").is_err());
        assert!(parse("a and").is_err());
    }
}
