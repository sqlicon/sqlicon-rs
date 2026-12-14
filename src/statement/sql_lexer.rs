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

/// Splits an Informix SQL script into individual statements terminated by `;`, ignoring
/// semicolons inside quoted strings (`'...'`, `"..."`), Informix comments (`--`, `/* ... */`,
/// `{ ... }`), and `CREATE [DBA] PROCEDURE/FUNCTION ... END PROCEDURE/FUNCTION` bodies.
pub fn split_sql_statements(input: &str) -> Vec<String> {
    let bytes = input.as_bytes();
    let mut statements = Vec::new();
    let mut stmt_start: usize = 0;
    let mut i: usize = 0;
    let mut in_routine = false;

    while let Some(&b) = bytes.get(i) {
        match b {
            b'\'' => i = skip_quoted(bytes, i, b'\''),
            b'"' => i = skip_quoted(bytes, i, b'"'),
            b'-' if bytes.get(i.saturating_add(1)) == Some(&b'-') => i = skip_line_comment(bytes, i),
            b'/' if bytes.get(i.saturating_add(1)) == Some(&b'*') => {
                i = skip_block_comment(bytes, i);
            }
            b'{' => i = skip_curly_comment(bytes, i),
            b';' => {
                let candidate = input.get(stmt_start..i).unwrap_or("").trim();
                if !in_routine && starts_routine_definition(candidate) {
                    in_routine = true;
                }
                if in_routine && !ends_routine_definition(candidate) {
                    i = i.saturating_add(1);
                    continue;
                }
                if !candidate.is_empty() {
                    statements.push(candidate.to_string());
                }
                in_routine = false;
                i = i.saturating_add(1);
                stmt_start = i;
            }
            _ => i = i.saturating_add(1),
        }
    }

    if let Some(tail) = input.get(stmt_start..) {
        let trimmed = tail.trim();
        if !trimmed.is_empty() {
            statements.push(trimmed.to_string());
        }
    }

    statements
}

fn starts_routine_definition(sql: &str) -> bool {
    let mut words = sql.split_whitespace();
    let Some(first) = words.next() else {
        return false;
    };
    if !first.eq_ignore_ascii_case("CREATE") {
        return false;
    }
    let Some(second) = words.next() else {
        return false;
    };
    if second.eq_ignore_ascii_case("PROCEDURE") || second.eq_ignore_ascii_case("FUNCTION") {
        return true;
    }
    if second.eq_ignore_ascii_case("DBA") {
        return words.next().is_some_and(|w| {
            w.eq_ignore_ascii_case("PROCEDURE") || w.eq_ignore_ascii_case("FUNCTION")
        });
    }
    false
}

fn ends_routine_definition(sql: &str) -> bool {
    let mut rev = sql.split_whitespace().rev();
    let Some(last) = rev.next() else {
        return false;
    };
    let Some(prev) = rev.next() else {
        return false;
    };
    prev.eq_ignore_ascii_case("END")
        && (last.eq_ignore_ascii_case("PROCEDURE") || last.eq_ignore_ascii_case("FUNCTION"))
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

    #[test]
    fn splits_statements_respecting_quotes_comments_and_procedures() {
        let script = "\
            SELECT 'a;b' -- ; comment\n\
            FROM t { ; curly };\n\
            CREATE PROCEDURE p() RETURNING INT; RETURN 1; END PROCEDURE;\n\
            /* block ; */ SELECT 2;\
        ";
        let stmts = split_sql_statements(script);
        assert_eq!(stmts.len(), 3);
        assert!(stmts[0].contains("'a;b'"));
        assert!(stmts[1].starts_with("CREATE PROCEDURE"));
        assert!(stmts[1].ends_with("END PROCEDURE"));
        assert_eq!(stmts[2], "/* block ; */ SELECT 2");
    }
}
