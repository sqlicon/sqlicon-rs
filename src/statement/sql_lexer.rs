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

/// Leading keywords of statements that only read data and may therefore be replayed by
/// the retry helpers, matching libsqli's `sqli_sql_is_read_only`.
const READ_ONLY_LEADING_KEYWORDS: [&str; 6] =
    ["SELECT", "WITH", "SHOW", "DESCRIBE", "EXPLAIN", "VALUES"];

/// Returns `true` if `sql` starts, after whitespace and comments, with a read-only keyword
/// (`SELECT`, `WITH`, `SHOW`, `DESCRIBE`, `EXPLAIN`, `VALUES`; case-insensitive).
///
/// The retry helpers use this to refuse replaying statements that may already have changed
/// data. Like libsqli's `sqli_sql_is_read_only` it classifies by leading keyword only;
/// unlike libsqli it also skips leading `{ ... }` comments.
pub(crate) fn is_read_only_sql(sql: &str) -> bool {
    let bytes = sql.as_bytes();
    let mut i: usize = 0;
    loop {
        match bytes.get(i) {
            Some(b) if b.is_ascii_whitespace() => i = i.saturating_add(1),
            Some(b'-') if bytes.get(i.saturating_add(1)) == Some(&b'-') => {
                i = skip_line_comment(bytes, i);
            }
            Some(b'/') if bytes.get(i.saturating_add(1)) == Some(&b'*') => {
                i = skip_block_comment(bytes, i);
            }
            Some(b'{') => i = skip_curly_comment(bytes, i),
            _ => break,
        }
    }

    let rest = bytes.get(i..).unwrap_or_default();
    let keyword_len = rest.iter().take_while(|b| b.is_ascii_alphabetic()).count();
    let keyword = rest.get(..keyword_len).unwrap_or_default();
    READ_ONLY_LEADING_KEYWORDS
        .iter()
        .any(|candidate| keyword.eq_ignore_ascii_case(candidate.as_bytes()))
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
    fn classifies_read_only_statements_by_leading_keyword() {
        for sql in [
            "SELECT 1",
            "  select * from t",
            "WITH x AS (SELECT 1) SELECT * FROM x",
            "-- note\n/* block */ { curly } SELECT 1",
            "show tables",
            "DESCRIBE t",
            "EXPLAIN SELECT 1",
            "VALUES (1)",
        ] {
            assert!(is_read_only_sql(sql), "{sql:?} must be read-only");
        }
        for sql in [
            "",
            "   ",
            "-- only a comment",
            "INSERT INTO t VALUES (1)",
            "UPDATE t SET a = 1",
            "DELETE FROM t",
            "EXECUTE PROCEDURE p()",
            "SELECTED",
            "(SELECT 1)",
            "/* unterminated SELECT 1",
        ] {
            assert!(!is_read_only_sql(sql), "{sql:?} must not be read-only");
        }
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
