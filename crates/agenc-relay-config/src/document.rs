//! Reads values out of a TOML document.
//!
//! A value of another type than the expected one is a mistake; nothing is converted. The parser
//! refuses a key or a table that stands there twice, also in an inline table.

use toml::{Table, Value};

use crate::error::ConfigError;

/// Reads a document. A mistake is reported with its line.
pub(crate) fn parse_document(text: &str) -> Result<Table, ConfigError> {
    text.parse::<Table>().map_err(|error| {
        let before = error.span().and_then(|span| text.get(..span.start));
        before.map_or(ConfigError::InvalidDocument, |before| {
            ConfigError::Syntax(before.matches('\n').count().saturating_add(1))
        })
    })
}

/// A mistake for every key of a table that is not one of these.
pub(crate) fn unknown_keys(table: &Table, known: &[&str]) -> impl Iterator<Item = ConfigError> {
    let keys = table.keys().filter(|key| !known.contains(&key.as_str()));
    // Nobody writes a longer name by mistake.
    keys.map(|key| ConfigError::UnknownKey(key.chars().take(64).collect()))
}

/// Refuses a table that does not have these keys and no others.
pub(crate) fn require_exact_keys(table: &Table, expected: &[&str]) -> Result<(), ConfigError> {
    if let Some(unknown) = unknown_keys(table, expected).next() {
        return Err(unknown);
    }
    if table.len() != expected.len() {
        return Err(ConfigError::MissingValue);
    }
    Ok(())
}

/// Reads a table that has to be there.
pub(crate) fn table<'a>(parent: &'a Table, name: &str) -> Result<&'a Table, ConfigError> {
    match parent.get(name) {
        None => Err(ConfigError::MissingValue),
        Some(Value::Table(inner)) => Ok(inner),
        Some(_) => Err(ConfigError::InvalidDocument),
    }
}

/// Reads an array of tables with so many elements.
pub(crate) fn table_array<'a>(
    parent: &'a Table,
    name: &str,
    minimum: usize,
    maximum: usize,
) -> Result<Vec<&'a Table>, ConfigError> {
    let rows = match parent.get(name) {
        None if minimum == 0 => return Ok(Vec::new()),
        None => return Err(ConfigError::MissingValue),
        Some(Value::Array(rows)) => rows,
        Some(_) => return Err(ConfigError::InvalidDocument),
    };
    if !(minimum..=maximum).contains(&rows.len()) {
        return Err(ConfigError::InvalidValue);
    }
    let mut tables = Vec::new();
    tables
        .try_reserve_exact(rows.len())
        .map_err(|_| ConfigError::InvalidValue)?;
    for row in rows {
        tables.push(row.as_table().ok_or(ConfigError::InvalidDocument)?);
    }
    Ok(tables)
}

/// Reads a string that has to be there. It cannot be empty.
pub(crate) fn string<'a>(table: &'a Table, name: &str) -> Result<&'a str, ConfigError> {
    optional_string(table, name)?.ok_or(ConfigError::MissingValue)
}

/// Reads a string if it is there. It cannot be empty.
pub(crate) fn optional_string<'a>(
    table: &'a Table,
    name: &str,
) -> Result<Option<&'a str>, ConfigError> {
    match table.get(name) {
        None => Ok(None),
        Some(Value::String(text)) if text.is_empty() => Err(ConfigError::InvalidValue),
        Some(Value::String(text)) => Ok(Some(text.as_str())),
        Some(_) => Err(ConfigError::MissingValue),
    }
}

/// Reads a number that has to be there. It cannot be negative.
pub(crate) fn unsigned(table: &Table, name: &str) -> Result<u64, ConfigError> {
    optional_unsigned(table, name)?.ok_or(ConfigError::MissingValue)
}

/// Reads a number if it is there. It cannot be negative.
pub(crate) fn optional_unsigned(table: &Table, name: &str) -> Result<Option<u64>, ConfigError> {
    match table.get(name) {
        None => Ok(None),
        Some(Value::Integer(value)) => u64::try_from(*value)
            .map(Some)
            .map_err(|_| ConfigError::InvalidValue),
        Some(_) => Err(ConfigError::MissingValue),
    }
}

/// Reads `true` or `false`, which has to be there.
pub(crate) fn boolean(table: &Table, name: &str) -> Result<bool, ConfigError> {
    optional_boolean(table, name)?.ok_or(ConfigError::MissingValue)
}

/// Reads `true` or `false` if it is there.
pub(crate) fn optional_boolean(table: &Table, name: &str) -> Result<Option<bool>, ConfigError> {
    match table.get(name) {
        None => Ok(None),
        Some(Value::Boolean(value)) => Ok(Some(*value)),
        Some(_) => Err(ConfigError::MissingValue),
    }
}

/// Reads a list of strings, none of them empty. A missing list has no elements.
pub(crate) fn string_array<'a>(
    table: &'a Table,
    name: &str,
    maximum: usize,
) -> Result<Vec<&'a str>, ConfigError> {
    let rows = match table.get(name) {
        None => return Ok(Vec::new()),
        Some(Value::Array(rows)) => rows,
        Some(_) => return Err(ConfigError::MissingValue),
    };
    if rows.len() > maximum {
        return Err(ConfigError::InvalidValue);
    }
    let mut values = Vec::new();
    values
        .try_reserve_exact(rows.len())
        .map_err(|_| ConfigError::InvalidValue)?;
    for row in rows {
        values.push(row.as_str().ok_or(ConfigError::MissingValue)?);
    }
    Ok(values)
}

/// Reads a list of user or group IDs, none of them twice. A missing list has no elements.
pub(crate) fn id_array(table: &Table, name: &str, maximum: usize) -> Result<Vec<u32>, ConfigError> {
    let rows = match table.get(name) {
        None => return Ok(Vec::new()),
        Some(Value::Array(rows)) => rows,
        Some(_) => return Err(ConfigError::MissingValue),
    };
    if rows.len() > maximum {
        return Err(ConfigError::InvalidValue);
    }
    let mut ids = Vec::new();
    for row in rows {
        let value = row.as_integer().ok_or(ConfigError::MissingValue)?;
        let id = u32::try_from(value).map_err(|_| ConfigError::InvalidValue)?;
        if ids.contains(&id) {
            return Err(ConfigError::InvalidValue);
        }
        ids.push(id);
    }
    Ok(ids)
}
