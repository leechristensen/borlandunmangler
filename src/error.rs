use std::fmt;

use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ParseError {
    pub offset: usize,
    pub kind: ParseErrorKind,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ParseErrorKind {
    UnexpectedEnd,
    UnexpectedByte { byte: u8 },
    InvalidNumber,
    InvalidOperator { token: String },
    InvalidBackReference { index: usize },
    InvalidTemplateArgument { tag: u8 },
    InvalidProvenanceAssertion,
    NestingLimit,
    NonAscii,
    TrailingInput,
}

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Borland symbol parse error at byte {}: ", self.offset)?;
        match &self.kind {
            ParseErrorKind::UnexpectedEnd => f.write_str("unexpected end of input"),
            ParseErrorKind::UnexpectedByte { byte } => write!(f, "unexpected byte {byte:#04x}"),
            ParseErrorKind::InvalidNumber => f.write_str("invalid decimal number"),
            ParseErrorKind::InvalidOperator { token } => {
                write!(f, "unknown operator token {token:?}")
            }
            ParseErrorKind::InvalidBackReference { index } => {
                write!(f, "invalid type back-reference {index}")
            }
            ParseErrorKind::InvalidTemplateArgument { tag } => {
                write!(f, "invalid template argument tag {tag:#04x}")
            }
            ParseErrorKind::InvalidProvenanceAssertion => {
                f.write_str("spelling does not match the asserted producer boundary")
            }
            ParseErrorKind::NestingLimit => f.write_str("nesting limit exceeded"),
            ParseErrorKind::NonAscii => f.write_str("decorated names must be ASCII"),
            ParseErrorKind::TrailingInput => f.write_str("trailing encoded input"),
        }
    }
}

impl std::error::Error for ParseError {}
