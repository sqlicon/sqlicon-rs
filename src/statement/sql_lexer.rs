//! Lexical helpers for Informix SQL text.
//!
//! Recognizes Informix SQL string literals (`'...'` with `''` escapes, `"..."` with `""`
//! escapes) and all three Informix comment forms (`-- ...`, `/* ... */`, `{ ... }`) so
//! placeholder counting and statement splitting ignore characters inside literals and comments.

use crate::error::{Error, Result};

/// Counts positional `?` parameter placeholders in `sql`, ignoring any `?` that appears
/// inside single- or double-quoted strings or Informix SQL comments (`--`, `/* ... */`,
/// `{ ... }`).
///
/// # Errors
/// Returns [`Error::OutOfRange`] if the statement contains more than `u16::MAX` placeholders.
pub(crate) fn count_sql_placeholders(sql: &str) -> Result<u16> {
    let bytes = sql.as_bytes();
    let mut i: usize = 0;
    let mut count: u16 = 0;

    while let Some(&b) = bytes.get(i) {
        match b {
            b'\'' => {
                i = skip_quoted(bytes, i, b'\'');
            }
            b'"' => {
                i = skip_quoted(bytes, i, b'"');
            }
            b'-' if bytes.get(i.saturating_add(1)) == Some(&b'-') => {
                i = skip_line_comment(bytes, i);
            }
            b'/' if bytes.get(i.saturating_add(1)) == Some(&b'*') => {
                i = skip_block_comment(bytes, i);
            }
            b'{' => {
                i = skip_curly_comment(bytes, i);
            }
            b'?' => {
                count = count.checked_add(1).ok_or_else(|| {
                    Error::OutOfRange(
                        "SQL statement exceeds maximum of 65535 parameter placeholders".into(),
                    )
                })?;
                i = i.saturating_add(1);
            }
            _ => {
                i = i.saturating_add(1);
            }
        }
    }

    Ok(count)
}

fn skip_quoted(bytes: &[u8], start: usize, quote: u8) -> usize {
    let mut i = start.saturating_add(1);
    while let Some(&b) = bytes.get(i) {
        if b == quote {
            // Doubled quote (`''` or `""`) is an escaped literal quote inside the string.
            if bytes.get(i.saturating_add(1)) == Some(&quote) {
                i = i.saturating_add(2);
                continue;
            }
            return i.saturating_add(1);
        }
        i = i.saturating_add(1);
    }
    bytes.len()
}

fn skip_line_comment(bytes: &[u8], start: usize) -> usize {
    let mut i = start.saturating_add(2);
    while let Some(&b) = bytes.get(i) {
        i = i.saturating_add(1);
        if b == b'\n' {
            break;
        }
    }
    i
}

fn skip_block_comment(bytes: &[u8], start: usize) -> usize {
    let mut i = start.saturating_add(2);
    while let Some(&b) = bytes.get(i) {
        if b == b'*' && bytes.get(i.saturating_add(1)) == Some(&b'/') {
            return i.saturating_add(2);
        }
        i = i.saturating_add(1);
    }
    bytes.len()
}

fn skip_curly_comment(bytes: &[u8], start: usize) -> usize {
    let mut i = start.saturating_add(1);
    while let Some(&b) = bytes.get(i) {
        i = i.saturating_add(1);
        if b == b'}' {
            break;
        }
    }
    i
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counts_plain_placeholders() {
        assert_eq!(count_sql_placeholders("SELECT 1").unwrap(), 0);
        assert_eq!(
            count_sql_placeholders("SELECT * FROM t WHERE a = ? AND b = ?").unwrap(),
            2
        );
    }

    #[test]
    fn ignores_question_marks_in_quotes_and_escaped_quotes() {
        let sql = "SELECT 'what? ''really?''', \"col?\" FROM t WHERE x = ? AND y = '?'";
        assert_eq!(count_sql_placeholders(sql).unwrap(), 1);
    }

    #[test]
    fn ignores_question_marks_in_all_informix_comment_forms() {
        let sql = "\
            SELECT /* block? */ a -- line?\n\
            FROM t { informix curly comment? }\n\
            WHERE a = ? AND b = ? -- trailing?\
        ";
        assert_eq!(count_sql_placeholders(sql).unwrap(), 2);
    }

    #[test]
    fn handles_unterminated_strings_and_comments_without_panicking() {
        assert_eq!(count_sql_placeholders("SELECT 'unterminated ?").unwrap(), 0);
        assert_eq!(
            count_sql_placeholders("SELECT /* unterminated ?").unwrap(),
            0
        );
        assert_eq!(
            count_sql_placeholders("SELECT { unterminated ?").unwrap(),
            0
        );
    }
}
