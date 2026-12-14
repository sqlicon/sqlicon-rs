//! Result sets, columns, and rows.

pub mod column;
pub mod descriptor;
pub mod resultset;
pub mod row;
pub mod scroll;
pub mod stream;

pub use column::ColumnInfo;
pub use descriptor::{DescriptorField, DescriptorSnapshot};
pub use resultset::{ExecuteResult, QueryCost, QueryResult};
pub use row::Row;
pub use scroll::ScrollCursor;
pub use stream::RowStream;
