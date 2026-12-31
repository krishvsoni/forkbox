use serde::Deserialize;
use thiserror::Error;

use crate::report::is_hidden;

const MAX_LABEL: usize = 60;

#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TableRules {
    pub max_rows: usize,
    pub columns: Vec<Column>,
}

#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum Column {
    Label {
        name: String,
        #[serde(default)]
        allowed: Vec<String>,
    },
    Number {
        name: String,
    },
    Count {
        name: String,
        smallest: u64,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum TableError {
    #[error("table must start with exactly these columns: {0}")]
    Columns(String),
    #[error("table has no rows")]
    Empty,
    #[error("table has more than {0} rows")]
    TooManyRows(usize),
    #[error("row {0} is not plain comma separated text")]
    Malformed(usize),
    #[error("row {row}: {column} is not an accepted value")]
    Value { row: usize, column: String },
    #[error("row {row}: {column} is below {smallest}, so the group could identify a person")]
    SmallGroup {
        row: usize,
        column: String,
        smallest: u64,
    },
}

impl TableRules {
    pub fn check(&self, text: &str) -> Result<(), TableError> {
        let mut lines = text.lines();
        let names: Vec<&str> = self.columns.iter().map(Column::name).collect();
        let header = names.join(",");
        if lines.next() != Some(header.as_str()) {
            return Err(TableError::Columns(header));
        }
        let rows: Vec<&str> = lines.collect();
        if rows.is_empty() {
            return Err(TableError::Empty);
        }
        if rows.len() > self.max_rows {
            return Err(TableError::TooManyRows(self.max_rows));
        }
        for (index, line) in rows.iter().enumerate() {
            let row = index + 1;
            let cells: Vec<&str> = line.split(',').collect();
            if cells.len() != self.columns.len() || line.contains('"') {
                return Err(TableError::Malformed(row));
            }
            for (column, cell) in self.columns.iter().zip(cells) {
                column.check(row, cell)?;
            }
        }
        Ok(())
    }
}

impl Column {
    fn name(&self) -> &str {
        match self {
            Self::Label { name, .. } | Self::Number { name } | Self::Count { name, .. } => name,
        }
    }

    fn check(&self, row: usize, cell: &str) -> Result<(), TableError> {
        let refused = || TableError::Value {
            row,
            column: self.name().to_owned(),
        };
        match self {
            Self::Label { allowed, .. } => {
                let listed = allowed.is_empty() || allowed.iter().any(|value| value == cell);
                (listed && is_label(cell)).then_some(()).ok_or_else(refused)
            }
            Self::Number { .. } => is_number(cell).then_some(()).ok_or_else(refused),
            Self::Count { name, smallest } => {
                let digits = !cell.is_empty() && cell.bytes().all(|byte| byte.is_ascii_digit());
                let count: u64 = digits
                    .then(|| cell.parse().ok())
                    .flatten()
                    .ok_or_else(refused)?;
                if count < *smallest {
                    return Err(TableError::SmallGroup {
                        row,
                        column: name.clone(),
                        smallest: *smallest,
                    });
                }
                Ok(())
            }
        }
    }
}

fn is_label(cell: &str) -> bool {
    cell.chars().count() <= MAX_LABEL
        && cell.starts_with(char::is_alphanumeric)
        && !cell.chars().any(is_hidden)
        && !cell.contains("://")
}

fn is_number(cell: &str) -> bool {
    let digits = cell.strip_prefix('-').unwrap_or(cell);
    let (whole, fraction) = digits.split_once('.').unwrap_or((digits, "0"));
    let plain = |part: &str| {
        (1..=15).contains(&part.len()) && part.bytes().all(|byte| byte.is_ascii_digit())
    };
    plain(whole) && plain(fraction)
}
