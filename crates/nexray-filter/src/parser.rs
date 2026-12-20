use nexray_core::ProtocolId;
use std::net::IpAddr;
use std::str::FromStr;

use super::{
    CompareOp, CompiledFilter, Diagnostic, Expr, FIELD_REGISTRY, FieldType, FilterError, Value,
};

/// Parses and type-checks a filter, limited to 64 KiB of input and 256 tokens.
pub fn compile(source: &str) -> Result<CompiledFilter, FilterError> {
    // Bound both allocation and every recursive AST operation, including Drop.
    const MAX_SOURCE_BYTES: usize = 64 * 1024;
    const MAX_TOKENS: usize = 256;
    if source.len() > MAX_SOURCE_BYTES {
        return Err(FilterError(Diagnostic {
            message: "filter exceeds the 64 KiB input limit".to_owned(),
            start: 0,
            end: source.len(),
        }));
    }
    let tokens = Lexer::new(source)
        .take(MAX_TOKENS + 1)
        .collect::<Result<Vec<_>, _>>()?;
    if tokens.len() > MAX_TOKENS {
        return Err(FilterError(Diagnostic {
            message: "filter exceeds the 256-token complexity limit".to_owned(),
            start: tokens[MAX_TOKENS].start,
            end: source.len(),
        }));
    }
    let expression = Parser::new(source, tokens).parse()?;
    Ok(CompiledFilter {
        source: source.to_owned(),
        expression,
    })
}

#[derive(Clone, Debug, Eq, PartialEq)]
enum TokenKind {
    Word(String),
    String(String),
    Number(u64),
    Eq,
    NotEq,
    Greater,
    GreaterEq,
    Less,
    LessEq,
    And,
    Or,
    Not,
    LeftParen,
    RightParen,
    Contains,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct Token {
    kind: TokenKind,
    start: usize,
    end: usize,
}

struct Lexer<'a> {
    source: &'a str,
    cursor: usize,
}

impl<'a> Lexer<'a> {
    fn new(source: &'a str) -> Self {
        Self { source, cursor: 0 }
    }
    fn error(&self, start: usize, message: impl Into<String>) -> FilterError {
        FilterError(Diagnostic {
            message: message.into(),
            start,
            end: self.cursor.max(start + 1),
        })
    }
}

impl Iterator for Lexer<'_> {
    type Item = Result<Token, FilterError>;
    fn next(&mut self) -> Option<Self::Item> {
        while self
            .source
            .as_bytes()
            .get(self.cursor)
            .is_some_and(u8::is_ascii_whitespace)
        {
            self.cursor += 1;
        }
        let start = self.cursor;
        let byte = *self.source.as_bytes().get(self.cursor)?;
        self.cursor += 1;
        let simple = |kind, end| Ok(Token { kind, start, end });
        Some(match byte {
            b'(' => simple(TokenKind::LeftParen, self.cursor),
            b')' => simple(TokenKind::RightParen, self.cursor),
            b'!' if self.source.as_bytes().get(self.cursor) == Some(&b'=') => {
                self.cursor += 1;
                simple(TokenKind::NotEq, self.cursor)
            }
            b'!' => simple(TokenKind::Not, self.cursor),
            b'=' if self.source.as_bytes().get(self.cursor) == Some(&b'=') => {
                self.cursor += 1;
                simple(TokenKind::Eq, self.cursor)
            }
            b'>' if self.source.as_bytes().get(self.cursor) == Some(&b'=') => {
                self.cursor += 1;
                simple(TokenKind::GreaterEq, self.cursor)
            }
            b'>' => simple(TokenKind::Greater, self.cursor),
            b'<' if self.source.as_bytes().get(self.cursor) == Some(&b'=') => {
                self.cursor += 1;
                simple(TokenKind::LessEq, self.cursor)
            }
            b'<' => simple(TokenKind::Less, self.cursor),
            b'&' if self.source.as_bytes().get(self.cursor) == Some(&b'&') => {
                self.cursor += 1;
                simple(TokenKind::And, self.cursor)
            }
            b'|' if self.source.as_bytes().get(self.cursor) == Some(&b'|') => {
                self.cursor += 1;
                simple(TokenKind::Or, self.cursor)
            }
            b'"' => {
                let content_start = self.cursor;
                while self
                    .source
                    .as_bytes()
                    .get(self.cursor)
                    .is_some_and(|value| *value != b'"')
                {
                    self.cursor += 1;
                }
                if self.source.as_bytes().get(self.cursor) != Some(&b'"') {
                    return Some(Err(self.error(start, "unterminated string literal")));
                }
                let value = self.source[content_start..self.cursor].to_owned();
                self.cursor += 1;
                simple(TokenKind::String(value), self.cursor)
            }
            value if value.is_ascii_digit() => {
                while self
                    .source
                    .as_bytes()
                    .get(self.cursor)
                    .is_some_and(|value| {
                        value.is_ascii_alphanumeric() || matches!(value, b'.' | b':' | b'_')
                    })
                {
                    self.cursor += 1;
                }
                let raw = &self.source[start..self.cursor];
                if raw.contains('.') || raw.contains(':') {
                    simple(TokenKind::Word(raw.to_owned()), self.cursor)
                } else {
                    match raw.replace('_', "").parse() {
                        Ok(value) => simple(TokenKind::Number(value), self.cursor),
                        Err(_) => Err(self.error(start, "invalid integer")),
                    }
                }
            }
            value if value.is_ascii_alphabetic() || matches!(value, b'_' | b':') => {
                while self
                    .source
                    .as_bytes()
                    .get(self.cursor)
                    .is_some_and(|value| {
                        value.is_ascii_alphanumeric() || matches!(value, b'_' | b'.' | b':' | b'-')
                    })
                {
                    self.cursor += 1;
                }
                let word = &self.source[start..self.cursor];
                simple(
                    if word.eq_ignore_ascii_case("contains") {
                        TokenKind::Contains
                    } else if word.eq_ignore_ascii_case("and") {
                        TokenKind::And
                    } else if word.eq_ignore_ascii_case("or") {
                        TokenKind::Or
                    } else if word.eq_ignore_ascii_case("not") {
                        TokenKind::Not
                    } else {
                        TokenKind::Word(word.to_owned())
                    },
                    self.cursor,
                )
            }
            _ => Err(self.error(
                start,
                format!("unexpected character `{}`", char::from(byte)),
            )),
        })
    }
}

struct Parser<'a> {
    source: &'a str,
    tokens: Vec<Token>,
    cursor: usize,
}

impl<'a> Parser<'a> {
    fn new(source: &'a str, tokens: Vec<Token>) -> Self {
        Self {
            source,
            tokens,
            cursor: 0,
        }
    }
    fn parse(mut self) -> Result<Expr, FilterError> {
        if self.tokens.is_empty() {
            return Err(self.error_here("filter is empty"));
        }
        let expression = self.parse_or()?;
        if let Some(token) = self.peek() {
            return Err(FilterError(Diagnostic {
                message: "unexpected token".to_owned(),
                start: token.start,
                end: token.end,
            }));
        }
        Ok(expression)
    }
    fn parse_or(&mut self) -> Result<Expr, FilterError> {
        let mut expression = self.parse_and()?;
        while self.consume(|kind| matches!(kind, TokenKind::Or)).is_some() {
            expression = Expr::Or(Box::new(expression), Box::new(self.parse_and()?));
        }
        Ok(expression)
    }
    fn parse_and(&mut self) -> Result<Expr, FilterError> {
        let mut expression = self.parse_unary()?;
        while self
            .consume(|kind| matches!(kind, TokenKind::And))
            .is_some()
        {
            expression = Expr::And(Box::new(expression), Box::new(self.parse_unary()?));
        }
        Ok(expression)
    }
    fn parse_unary(&mut self) -> Result<Expr, FilterError> {
        if self
            .consume(|kind| matches!(kind, TokenKind::Not))
            .is_some()
        {
            return Ok(Expr::Not(Box::new(self.parse_unary()?)));
        }
        if self
            .consume(|kind| matches!(kind, TokenKind::LeftParen))
            .is_some()
        {
            let expression = self.parse_or()?;
            self.expect(|kind| matches!(kind, TokenKind::RightParen), "expected `)`")?;
            return Ok(expression);
        }
        self.parse_term()
    }
    fn parse_term(&mut self) -> Result<Expr, FilterError> {
        let token = self
            .advance()
            .cloned()
            .ok_or_else(|| self.error_here("expected field or protocol"))?;
        let TokenKind::Word(name) = &token.kind else {
            return Err(FilterError(Diagnostic {
                message: "expected field or protocol".to_owned(),
                start: token.start,
                end: token.end,
            }));
        };
        if let Some(protocol) = protocol_by_name(name) {
            return Ok(Expr::Protocol(protocol));
        }
        let descriptor = FIELD_REGISTRY
            .iter()
            .find(|field| field.name.eq_ignore_ascii_case(name))
            .ok_or_else(|| {
                FilterError(Diagnostic {
                    message: format!("unknown field `{name}`"),
                    start: token.start,
                    end: token.end,
                })
            })?;
        let Some(operator) = self.consume_operator() else {
            return Ok(Expr::Exists(descriptor.id));
        };
        let value_token = self
            .advance()
            .cloned()
            .ok_or_else(|| self.error_here("expected comparison value"))?;
        let value = parse_value(descriptor.value_type, &value_token)?;
        if operator == CompareOp::Contains && descriptor.value_type != FieldType::Text {
            return Err(FilterError(Diagnostic {
                message: "`contains` requires a text field".to_owned(),
                start: token.start,
                end: value_token.end,
            }));
        }
        if descriptor.value_type == FieldType::Text
            && !matches!(
                operator,
                CompareOp::Eq | CompareOp::NotEq | CompareOp::Contains
            )
        {
            return Err(FilterError(Diagnostic {
                message: "text fields support only `==`, `!=`, and `contains`".to_owned(),
                start: token.start,
                end: value_token.end,
            }));
        }
        if matches!(
            descriptor.value_type,
            FieldType::Boolean | FieldType::IpAddress
        ) && !matches!(operator, CompareOp::Eq | CompareOp::NotEq)
        {
            return Err(FilterError(Diagnostic {
                message: "this field only supports equality comparisons".to_owned(),
                start: token.start,
                end: value_token.end,
            }));
        }
        Ok(Expr::Compare {
            field: descriptor.id,
            op: operator,
            value,
        })
    }
    fn consume_operator(&mut self) -> Option<CompareOp> {
        let op = match &self.peek()?.kind {
            TokenKind::Eq => CompareOp::Eq,
            TokenKind::NotEq => CompareOp::NotEq,
            TokenKind::Greater => CompareOp::Greater,
            TokenKind::GreaterEq => CompareOp::GreaterEq,
            TokenKind::Less => CompareOp::Less,
            TokenKind::LessEq => CompareOp::LessEq,
            TokenKind::Contains => CompareOp::Contains,
            _ => return None,
        };
        self.cursor += 1;
        Some(op)
    }
    fn expect(
        &mut self,
        predicate: impl FnOnce(&TokenKind) -> bool,
        message: &str,
    ) -> Result<Token, FilterError> {
        self.consume(predicate)
            .ok_or_else(|| self.error_here(message))
    }
    fn consume(&mut self, predicate: impl FnOnce(&TokenKind) -> bool) -> Option<Token> {
        let token = self.tokens.get(self.cursor)?;
        if !predicate(&token.kind) {
            return None;
        }
        self.cursor += 1;
        Some(token.clone())
    }
    fn advance(&mut self) -> Option<&Token> {
        let token = self.tokens.get(self.cursor);
        self.cursor += usize::from(token.is_some());
        token
    }
    fn peek(&self) -> Option<&Token> {
        self.tokens.get(self.cursor)
    }
    fn error_here(&self, message: impl Into<String>) -> FilterError {
        let position = self.peek().map_or(self.source.len(), |token| token.start);
        FilterError(Diagnostic {
            message: message.into(),
            start: position,
            end: position.saturating_add(1).min(self.source.len()),
        })
    }
}

fn parse_value(field_type: FieldType, token: &Token) -> Result<Value, FilterError> {
    let invalid = || {
        FilterError(Diagnostic {
            message: format!("invalid {:?} value", field_type),
            start: token.start,
            end: token.end,
        })
    };
    match field_type {
        FieldType::Boolean => match &token.kind {
            TokenKind::Word(value) if value.eq_ignore_ascii_case("true") => {
                Ok(Value::Boolean(true))
            }
            TokenKind::Word(value) if value.eq_ignore_ascii_case("false") => {
                Ok(Value::Boolean(false))
            }
            _ => Err(invalid()),
        },
        FieldType::Integer => match token.kind {
            TokenKind::Number(value) => Ok(Value::Integer(value)),
            _ => Err(invalid()),
        },
        FieldType::IpAddress => match &token.kind {
            TokenKind::Word(value) => IpAddr::from_str(value)
                .map(Value::IpAddress)
                .map_err(|_| invalid()),
            _ => Err(invalid()),
        },
        FieldType::Text => match &token.kind {
            TokenKind::String(value) | TokenKind::Word(value) => Ok(Value::Text(value.clone())),
            _ => Err(invalid()),
        },
    }
}

fn protocol_by_name(name: &str) -> Option<ProtocolId> {
    [
        ("ethernet", ProtocolId::Ethernet),
        ("vlan", ProtocolId::Vlan),
        ("arp", ProtocolId::Arp),
        ("ipv4", ProtocolId::Ipv4),
        ("ipv6", ProtocolId::Ipv6),
        ("icmp", ProtocolId::Icmp),
        ("icmpv6", ProtocolId::Icmpv6),
        ("ndp", ProtocolId::Ndp),
        ("tcp", ProtocolId::Tcp),
        ("udp", ProtocolId::Udp),
        ("dns", ProtocolId::Dns),
        ("dhcp", ProtocolId::Dhcp),
        ("gre", ProtocolId::Gre),
        ("vxlan", ProtocolId::Vxlan),
    ]
    .into_iter()
    .find_map(|(candidate, protocol)| candidate.eq_ignore_ascii_case(name).then_some(protocol))
}
