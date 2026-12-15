//! Deterministic DATETIME/INTERVAL matrix, ported from libsqli's `test/test_temporal_matrix.c`.
//!
//! 2036 cases: every DATETIME qualifier (56) and every INTERVAL qualifier with each leading
//! precision (302), each with minimum, maximum, random (and, for INTERVAL, negative) values
//! and NULL. The expected wire bytes come from an independent model that packs the generated
//! fields into decimal pairs; it does not call the production encoder.
//!
//! - Offline: parse -> encode must equal the model, decode of the model must give the
//!   generated fields, and the formatted text must equal the generated text.
//! - Live (skipped when the server is unreachable): each case is stored through a SQL
//!   literal, a text parameter and a native parameter, then read back in a mixed projection
//!   and checked against the model's wire bytes, the generated fields and the server's text.
//!
//! `SQLI_FUZZ_SEED` picks another seed; `SQLI_FUZZ_ONLY=<n>` runs one case.

#![expect(
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    reason = "test helpers; doc/coding_rust.md allows unwrap/expect in tests"
)]

use sqlicon_rs::types::datetime::{
    TemporalField, TemporalRange, datetime_decode_wire, datetime_encode_wire, interval_decode_wire,
    interval_encode_wire,
};
use sqlicon_rs::{ConnectParams, Connection, DateTime, Interval, ParameterValue, Row};

const MATRIX_CASES: usize = 2036;
const DEFAULT_SEED: u64 = 0x00c0_ffee;

const YEAR: usize = 0;
const MONTH: usize = 1;
const DAY: usize = 2;
const HOUR: usize = 3;
const SECOND: usize = 5;
const FRACTION: usize = 6;
const FIELD_NAMES: [&str; 7] = [
    "YEAR", "MONTH", "DAY", "HOUR", "MINUTE", "SECOND", "FRACTION",
];

#[derive(Debug, Clone, PartialEq, Eq)]
struct Case {
    type_name: String,
    value: String,
    fields: [u32; 7],
    start: usize,
    end: usize,
    scale: u32,
    precision: u32,
    variant: u32,
    interval: bool,
    negative: bool,
    is_null: bool,
}

/// The independent wire model's output.
struct Wire {
    bytes: Vec<u8>,
    qualifier: u16,
}

fn power10(n: u32) -> u32 {
    10u32.pow(n)
}

/// xorshift64, as the C generator.
struct Rng(u64);

impl Rng {
    fn bounded(&mut self, limit: u32) -> u32 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        u32::try_from(x % u64::from(limit)).unwrap()
    }
}

fn build_case(
    rng: &mut Rng,
    interval: bool,
    start: usize,
    end: usize,
    scale: u32,
    precision: u32,
    variant: u32,
) -> Case {
    let is_null = variant == if interval { 5 } else { 3 };
    let mut negative = interval && (variant == 2 || variant == 4);
    let maximum = variant == 1 || (interval && variant == 2);
    let random = if interval {
        variant == 3 || variant == 4
    } else {
        variant == 2
    };
    let first = if interval && start != FRACTION {
        format!("{}({precision})", FIELD_NAMES[start])
    } else {
        FIELD_NAMES[start].to_string()
    };
    let last = if end == FRACTION {
        format!("FRACTION({scale})")
    } else {
        FIELD_NAMES[end].to_string()
    };
    let kind = if interval { "INTERVAL" } else { "DATETIME" };
    let type_name = format!("{kind} {first} TO {last}");

    let mut fields = [0u32; 7];
    let mut value = String::new();
    if negative {
        value.push('-');
    }
    let mut nonzero = false;
    for f in start..=end {
        const DATETIME_MIN: [u32; 7] = [1, 1, 1, 0, 0, 0, 0];
        const DATETIME_MAX: [u32; 7] = [9999, 12, 31, 23, 59, 59, 0];
        const INTERVAL_MAX: [u32; 7] = [0, 11, 0, 23, 59, 59, 0];
        let low = if interval { 0 } else { DATETIME_MIN[f] };
        let mut high = if interval {
            INTERVAL_MAX[f]
        } else {
            DATETIME_MAX[f]
        };
        if f == FRACTION {
            high = power10(scale) - 1;
        } else if interval && f == start {
            high = power10(precision) - 1;
        }
        // Random partial dates must be valid regardless of omitted fields.
        if !interval && f == DAY && random {
            high = 28;
        }
        let mut v = if maximum { high } else { low };
        if random {
            v = low + rng.bounded(high - low + 1);
        }
        fields[f] = v;
        nonzero |= v != 0;
        let separator = if f == FRACTION {
            "."
        } else if f > start {
            match f {
                MONTH | DAY => "-",
                HOUR => " ",
                _ => ":",
            }
        } else {
            ""
        };
        let mut width = if f == FRACTION {
            scale as usize
        } else if !interval && f == YEAR {
            4
        } else {
            2
        };
        if interval && f == start && f != FRACTION {
            width = 1;
        }
        value.push_str(&format!("{separator}{v:0width$}"));
    }
    if !nonzero && negative {
        value.remove(0);
        negative = false;
    }
    Case {
        type_name,
        value,
        fields,
        start,
        end,
        scale,
        precision,
        variant,
        interval,
        negative,
        is_null,
    }
}

fn generate(seed: u64) -> Vec<Case> {
    let mut rng = Rng(if seed == 0 {
        0x9e37_79b9_7f4a_7c15
    } else {
        seed
    });
    let mut cases = Vec::with_capacity(MATRIX_CASES);
    let mut add = |rng: &mut Rng, interval: bool, start, end, scale, precision| {
        for variant in 0..if interval { 6 } else { 4 } {
            cases.push(build_case(
                rng, interval, start, end, scale, precision, variant,
            ));
        }
    };
    let scales = |end: usize| {
        if end == FRACTION { 1..=5 } else { 0..=0 }
    };
    for start in YEAR..=FRACTION {
        for end in start..=FRACTION {
            for scale in scales(end) {
                add(&mut rng, false, start, end, scale, 0);
            }
        }
    }
    for start in YEAR..=FRACTION {
        let last = if start <= MONTH { MONTH } else { FRACTION };
        for end in start..=last {
            for scale in scales(end) {
                let precisions = if start == FRACTION { 0..=0 } else { 1..=9 };
                for precision in precisions {
                    add(&mut rng, true, start, end, scale, precision);
                }
            }
        }
    }
    cases
}

/// Packs the generated fields into decimal pairs and normalizes the coefficient, the way
/// Informix stores a qualified temporal value. Returns `None` if the case cannot be packed.
fn make_wire(c: &Case) -> Option<Wire> {
    const PAIR_BASE: u32 = 100;
    let leading = if c.interval {
        c.precision
    } else if c.start == YEAR {
        4
    } else {
        2
    };
    let start = if c.start == FRACTION {
        12
    } else {
        u32::try_from(c.start).unwrap() * 2
    };
    let end = if c.end == FRACTION {
        10 + c.scale
    } else {
        u32::try_from(c.end).unwrap() * 2
    };
    let digits = if c.start == FRACTION {
        c.scale
    } else {
        leading + end - start
    };
    let padding = if c.interval && c.start != FRACTION {
        leading & 1
    } else {
        0
    };
    let length = 1 + (digits + padding).div_ceil(2) as usize;
    if length > 20 || digits > 255 {
        return None;
    }
    let qualifier = u16::try_from((digits << 8) | (start << 4) | end).unwrap();
    let mut bytes = vec![0u8; length];
    if c.is_null {
        return Some(Wire { bytes, qualifier });
    }
    let mut pairs: Vec<u8> = Vec::new();
    let mut push = |value: u32, width: u32| -> Option<()> {
        let mut value = value;
        let mut chunk = vec![0u8; width as usize];
        for slot in chunk.iter_mut().rev() {
            *slot = (value % PAIR_BASE) as u8;
            value /= PAIR_BASE;
        }
        (value == 0).then(|| pairs.extend(chunk))
    };
    for field in c.start..=c.end.min(SECOND) {
        let width = if field == c.start {
            leading.div_ceil(2)
        } else {
            1
        };
        push(c.fields[field], width)?;
    }
    if c.end == FRACTION {
        let mut value = c.fields[FRACTION];
        if c.scale & 1 != 0 {
            value *= 10; // Right-pad the last fractional decimal pair.
        }
        push(value, c.scale.div_ceil(2))?;
    }
    // The exponent counts the pairs up to SECOND only (FRACTION pairs follow the point).
    let mut exponent = 0i32;
    if c.start != FRACTION {
        let whole_pairs = leading.div_ceil(2) + u32::try_from(c.end.min(SECOND) - c.start).unwrap();
        let trailing = u32::try_from(SECOND - c.end.min(SECOND)).unwrap();
        exponent = i32::try_from(whole_pairs + trailing).unwrap();
    }
    let mut first = 0;
    while first < pairs.len() && pairs[first] == 0 {
        first += 1;
        exponent -= 1;
    }
    let mut count = pairs.len();
    while count > first && pairs[count - 1] == 0 {
        count -= 1;
    }
    if first == count {
        bytes[0] = 128;
        return Some(Wire { bytes, qualifier });
    }
    if count - first > length - 1 || !(-64..64).contains(&exponent) {
        return None;
    }
    let encoded = u8::try_from(exponent + 64).unwrap();
    bytes[0] = encoded | 128;
    bytes[1..1 + count - first].copy_from_slice(&pairs[first..count]);
    if c.negative {
        bytes[0] = encoded ^ 0x7f;
        // Base-100 radix complement, retaining trailing zero padding.
        let mut carry = 1u32;
        for b in bytes[1..].iter_mut().rev() {
            let digit = PAIR_BASE - 1 - u32::from(*b) + carry;
            *b = (digit % PAIR_BASE) as u8;
            carry = digit / PAIR_BASE;
        }
    }
    Some(Wire { bytes, qualifier })
}

const TEMPORAL_FIELDS: [TemporalField; 7] = [
    TemporalField::Year,
    TemporalField::Month,
    TemporalField::Day,
    TemporalField::Hour,
    TemporalField::Minute,
    TemporalField::Second,
    TemporalField::Fraction,
];

fn range_of(c: &Case) -> TemporalRange {
    TemporalRange {
        first: TEMPORAL_FIELDS[c.start],
        last: TEMPORAL_FIELDS[c.end],
        fractional_digits: u8::try_from(c.scale).unwrap(),
    }
}

/// The generated fields as decoded values: FRACTION as nanoseconds, 0 for NULL.
fn expected_fields(c: &Case) -> [u64; 7] {
    let mut out = [0u64; 7];
    if c.is_null {
        return out;
    }
    for (slot, &field) in out.iter_mut().zip(&c.fields).take(c.end + 1).skip(c.start) {
        *slot = u64::from(field);
    }
    if c.end == FRACTION {
        out[FRACTION] = u64::from(c.fields[FRACTION]) * u64::from(power10(9 - c.scale));
    }
    out
}

fn datetime_fields(v: &DateTime) -> [u64; 7] {
    [
        u64::try_from(v.year).unwrap_or(u64::MAX),
        v.month.into(),
        v.day.into(),
        v.hour.into(),
        v.minute.into(),
        v.second.into(),
        v.nanosecond.into(),
    ]
}

fn interval_fields(v: &Interval) -> [u64; 7] {
    [
        v.years,
        v.months,
        v.days,
        v.hours,
        v.minutes,
        v.seconds,
        v.nanosecond.into(),
    ]
}

/// Text the client formats: the generated text, with `T` between date and time for a
/// complete timestamp (libsqli's `complete_timestamp`).
fn expected_text(c: &Case) -> String {
    let mut text = c.value.clone();
    if !c.interval && c.start == YEAR && c.end >= SECOND {
        text.replace_range(10..11, "T");
    }
    text
}

/// A parsed value of either kind, so one code path checks both.
enum Value {
    DateTime(DateTime),
    Interval(Interval),
}

impl Value {
    fn parse(c: &Case) -> Result<Self, String> {
        let range = range_of(c);
        let fail = |e: sqlicon_rs::Error| format!("parse: {e}");
        Ok(match (c.interval, c.is_null) {
            (true, true) => Self::Interval(Interval::null(range)),
            (true, false) => Self::Interval(Interval::parse(&c.value, range).map_err(fail)?),
            (false, true) => Self::DateTime(DateTime::null(range)),
            (false, false) => Self::DateTime(DateTime::parse(&c.value, range).map_err(fail)?),
        })
    }

    fn decode(bytes: &[u8], qualifier: u16, interval: bool) -> Result<Self, String> {
        let fail = |e: sqlicon_rs::Error| format!("decode: {e}");
        Ok(if interval {
            Self::Interval(interval_decode_wire(bytes, qualifier).map_err(fail)?)
        } else {
            Self::DateTime(datetime_decode_wire(bytes, qualifier).map_err(fail)?)
        })
    }

    fn encode(&self, qualifier: u16) -> Result<Vec<u8>, String> {
        let mut buf = [0u8; 32];
        let n = match self {
            Self::DateTime(v) => datetime_encode_wire(v, qualifier, &mut buf),
            Self::Interval(v) => interval_encode_wire(v, qualifier, &mut buf),
        }
        .map_err(|e| format!("encode: {e}"))?;
        Ok(buf[..n].to_vec())
    }

    fn fields(&self) -> [u64; 7] {
        match self {
            Self::DateTime(v) => datetime_fields(v),
            Self::Interval(v) => interval_fields(v),
        }
    }

    fn range(&self) -> TemporalRange {
        match self {
            Self::DateTime(v) => v.range,
            Self::Interval(v) => v.range,
        }
    }

    fn is_null(&self) -> bool {
        match self {
            Self::DateTime(v) => v.is_null,
            Self::Interval(v) => v.is_null,
        }
    }

    fn negative(&self) -> bool {
        match self {
            Self::DateTime(_) => false,
            Self::Interval(v) => v.negative,
        }
    }

    fn text(&self) -> String {
        match self {
            Self::DateTime(v) => v.to_string(),
            Self::Interval(v) => v.to_string(),
        }
    }

    fn parameter(self, c: &Case) -> Result<ParameterValue, String> {
        let leading = if c.start == FRACTION {
            0
        } else {
            u8::try_from(c.precision).unwrap()
        };
        match self {
            Self::DateTime(v) => ParameterValue::datetime(v),
            Self::Interval(v) => ParameterValue::interval(v, leading),
        }
        .map_err(|e| format!("parameter: {e}"))
    }
}

/// Checks a decoded value against the case: NULL, sign, range and every field.
fn check_value(c: &Case, v: &Value) -> Result<(), String> {
    if v.is_null() != c.is_null {
        return Err(format!(
            "NULL expected={} actual={}",
            c.is_null,
            v.is_null()
        ));
    }
    if v.negative() != (!c.is_null && c.negative) {
        return Err(format!(
            "negative expected={} actual={}",
            c.negative,
            v.negative()
        ));
    }
    if v.range() != range_of(c) {
        return Err(format!("range {:?}", v.range()));
    }
    if v.fields() != expected_fields(c) {
        return Err(format!(
            "fields expected={:?} actual={:?}",
            expected_fields(c),
            v.fields()
        ));
    }
    Ok(())
}

/// Parse, encode, decode and format one case without a server.
fn check_offline(c: &Case) -> Result<(), String> {
    let wire = make_wire(c).ok_or("the wire model cannot pack the case")?;
    let parsed = Value::parse(c)?;
    check_value(c, &parsed)?;
    let encoded = parsed.encode(wire.qualifier)?;
    if encoded != wire.bytes {
        return Err(format!("encoded {encoded:02x?} model {:02x?}", wire.bytes));
    }
    let decoded = Value::decode(&wire.bytes, wire.qualifier, c.interval)?;
    check_value(c, &decoded)?;
    if !c.is_null && decoded.text() != expected_text(c) {
        return Err(format!(
            "text '{}' expected '{}'",
            decoded.text(),
            expected_text(c)
        ));
    }
    Ok(())
}

fn seed() -> u64 {
    match std::env::var("SQLI_FUZZ_SEED") {
        Ok(text) => {
            let parsed = match text.strip_prefix("0x") {
                Some(hex) => u64::from_str_radix(hex, 16),
                None => text.parse(),
            };
            parsed.unwrap_or_else(|_| panic!("invalid SQLI_FUZZ_SEED '{text}'"))
        }
        Err(_) => DEFAULT_SEED,
    }
}

fn selected(cases: &[Case]) -> Vec<(usize, &Case)> {
    let only = std::env::var("SQLI_FUZZ_ONLY").ok().map(|t| {
        t.parse::<usize>()
            .ok()
            .filter(|&n| n < MATRIX_CASES)
            .unwrap_or_else(|| panic!("invalid SQLI_FUZZ_ONLY '{t}'"))
    });
    cases
        .iter()
        .enumerate()
        .filter(|(i, _)| only.is_none_or(|o| o == *i))
        .collect()
}

#[test]
fn generator_matches_libsqli() {
    let cases = generate(DEFAULT_SEED);
    assert_eq!(cases.len(), MATRIX_CASES);
    assert_eq!(
        cases,
        generate(DEFAULT_SEED),
        "generation must be deterministic"
    );
    let first_of_type = |interval: bool| {
        cases
            .iter()
            .filter(|c| c.variant == 0 && c.interval == interval)
            .count()
    };
    assert_eq!(first_of_type(false), 56);
    assert_eq!(first_of_type(true), 302);
    assert_eq!(cases.iter().filter(|c| c.is_null).count(), 358);
    let mut types: Vec<&str> = cases
        .iter()
        .filter(|c| c.variant == 0)
        .map(|c| c.type_name.as_str())
        .collect();
    types.sort_unstable();
    types.dedup();
    assert_eq!(types.len(), 358, "qualifiers must be unique");
    assert_eq!(cases[0].type_name, "DATETIME YEAR TO YEAR");
    assert_eq!(cases[0].value, "0001");
    assert_eq!(cases[1].value, "9999");
    assert_ne!(cases[2].value, generate(DEFAULT_SEED + 1)[2].value);
    for c in &cases {
        if c.interval && c.start != FRACTION {
            assert!(c.fields[c.start] < power10(c.precision), "{c:?}");
        }
        if c.end == FRACTION {
            assert!(c.fields[FRACTION] < power10(c.scale), "{c:?}");
        }
    }
}

#[test]
fn matrix_round_trips_offline() {
    let cases = generate(seed());
    let failures: Vec<String> = selected(&cases)
        .into_iter()
        .filter_map(|(i, c)| {
            check_offline(c)
                .err()
                .map(|e| format!("case {i} {} '{}': {e}", c.type_name, c.value))
        })
        .collect();
    assert!(
        failures.is_empty(),
        "{} of {} cases failed:\n{}",
        failures.len(),
        cases.len(),
        failures.join("\n")
    );
}

// ---------------------------------------------------------------------------------------
// Live
// ---------------------------------------------------------------------------------------

/// Strips space padding (Informix pads INTERVAL leading fields) and a `0` before a
/// FRACTION-only value's decimal point.
fn normalize_text(text: &str) -> String {
    let text = text.trim();
    let (sign, rest) = match text.strip_prefix('-') {
        Some(rest) => ("-", rest),
        None => ("", text),
    };
    let rest = rest
        .strip_prefix("0.")
        .map_or(rest.to_string(), |r| format!(".{r}"));
    format!("{sign}{rest}")
}

fn check_row(c: &Case, wire: &Wire, qualifier: u32, row: &Row, id: i32) -> Result<(), String> {
    let int = |i: usize| -> Result<i64, String> {
        row.get_display_value(i)
            .map_err(|e| format!("column {i}: {e}"))?
            .trim()
            .parse::<i64>()
            .map_err(|e| format!("column {i}: {e}"))
    };
    if int(0)? != i64::from(id) || int(2)? != 2468 || int(4)? != 1357 || int(5)? != 1 {
        return Err("id, sentinel or equality column differs".into());
    }
    let sentinel = row
        .get_interval(3)
        .map_err(|e| e.to_string())?
        .ok_or("sentinel INTERVAL is NULL")?;
    if !sentinel.negative || sentinel.years != 3 || sentinel.months != 2 {
        return Err(format!("sentinel INTERVAL {sentinel:?}"));
    }
    if qualifier != u32::from(wire.qualifier) {
        return Err(format!(
            "qualifier {qualifier:#06x} model {:#06x}",
            wire.qualifier
        ));
    }
    let value = if c.interval {
        row.get_interval(1)
            .map_err(|e| e.to_string())?
            .map(Value::Interval)
    } else {
        row.get_datetime(1)
            .map_err(|e| e.to_string())?
            .map(Value::DateTime)
    };
    let Some(value) = value else {
        return if c.is_null {
            Ok(())
        } else {
            Err("value is NULL".into())
        };
    };
    let raw = row
        .get_raw_column(1)
        .map_err(|e| e.to_string())?
        .ok_or("no raw value")?;
    if raw != wire.bytes.as_slice() {
        return Err(format!("received {raw:02x?} model {:02x?}", wire.bytes));
    }
    check_value(c, &value)?;
    let server = row
        .get_string(6)
        .map_err(|e| e.to_string())?
        .ok_or("server text is NULL")?;
    // The row's string getter, as libsqli's sqli_result_get_*_string (space, not `T`).
    let client = row.get_display_value(1).map_err(|e| e.to_string())?;
    if normalize_text(&server) != normalize_text(&client) {
        return Err(format!("text server '{server}' client '{client}'"));
    }
    Ok(())
}

async fn run_case(conn: &mut Connection, c: &Case) -> Result<(), String> {
    let wire = make_wire(c).ok_or("the wire model cannot pack the case")?;
    let qualifier = c.type_name.split_once(' ').map_or("", |(_, q)| q);
    let kind = if c.interval { "INTERVAL" } else { "DATETIME" };
    let literal = if c.is_null {
        format!("CAST(NULL AS {})", c.type_name)
    } else {
        let sign = if c.negative { "-" } else { "" };
        let digits = c.value.strip_prefix('-').unwrap_or(&c.value);
        format!("{sign}{kind}({digits}) {qualifier}")
    };
    let step = |what: &'static str| move |e: sqlicon_rs::Error| format!("{what}: {e}");
    conn.execute(&format!(
        "CREATE TEMP TABLE t_temporal_matrix (id INT, v {}) WITH NO LOG",
        c.type_name
    ))
    .await
    .map_err(step("create"))?;
    let result = async {
        conn.execute(&format!(
            "INSERT INTO t_temporal_matrix VALUES (1, {literal})"
        ))
        .await
        .map_err(step("literal insert"))?;
        let text = if c.is_null {
            ParameterValue::Null
        } else {
            ParameterValue::String(c.value.clone())
        };
        let native = Value::parse(c)?.parameter(c)?;
        for (id, param) in [(2, text), (3, native)] {
            let stmt = conn
                .prepare(&format!("INSERT INTO t_temporal_matrix VALUES ({id}, ?)"))
                .await
                .map_err(step("prepare insert"))?;
            conn.execute_stmt(&stmt, &[param])
                .await
                .map_err(step("bound insert"))?;
            conn.close_statement(stmt.id())
                .await
                .map_err(step("close"))?;
        }
        let equal = if c.is_null {
            "v IS NULL".to_string()
        } else {
            format!("v = {literal}")
        };
        let result = conn
            .query(&format!(
                "SELECT id, v, 2468, -INTERVAL(3-02) YEAR(3) TO MONTH, 1357, \
                 CASE WHEN {equal} THEN 1 ELSE 0 END, CAST(v AS LVARCHAR(100)) \
                 FROM t_temporal_matrix ORDER BY id"
            ))
            .await
            .map_err(step("select"))?;
        if result.rows.len() != 3 {
            return Err(format!("{} rows", result.rows.len()));
        }
        for (row, id) in result.rows.iter().zip(1..) {
            check_row(c, &wire, result.columns[1].encoded_length, row, id)
                .map_err(|e| format!("row {id}: {e}"))?;
        }
        Ok(())
    }
    .await;
    conn.execute("DROP TABLE t_temporal_matrix")
        .await
        .map_err(step("drop"))?;
    result
}

#[tokio::test]
async fn matrix_round_trips_through_the_server() {
    let host = std::env::var("INFORMIX_HOST").unwrap_or_else(|_| "127.0.0.1".to_string());
    let params = ConnectParams::new(&host, "9089", "ol_iep")
        .database("stores_demo")
        .credentials("admin", "admin");
    let mut conn = match Connection::connect(params).await {
        Ok(c) => c,
        Err(e) => {
            eprintln!("Skipping temporal matrix live test: cannot connect ({e})");
            return;
        }
    };
    let cases = generate(seed());
    let mut failures = Vec::new();
    for (i, c) in selected(&cases) {
        if let Err(e) = run_case(&mut conn, c).await {
            failures.push(format!("case {i} {} '{}': {e}", c.type_name, c.value));
        }
    }
    assert!(
        failures.is_empty(),
        "{} of {} cases failed:\n{}",
        failures.len(),
        cases.len(),
        failures.join("\n")
    );
}
