use std::sync::Arc;
use crate::error::{Error, Result};
use crate::proto::tns_types::TnsType;
use super::values::{FromValue, OracleValue};

#[derive(Debug, Clone)]
pub struct ColumnMeta {
    pub name: String,
    pub data_type: TnsType,
    pub max_len: usize,
    pub precision: u8,
    pub scale: u8,
    pub allow_null: bool,
    /// 描述时服务器回显的字符集（LOB 预取轮的 define 需回填）
    pub charset_id: u32,
    pub charset_form: u8,
}

#[derive(Debug, Clone)]
pub struct Row {
    pub(crate) columns: Arc<Vec<ColumnMeta>>,
    pub(crate) values: Vec<OracleValue>,
}

impl Row {
    pub fn new(columns: Arc<Vec<ColumnMeta>>, values: Vec<OracleValue>) -> Self {
        Self { columns, values }
    }

    #[inline]
    pub fn len(&self) -> usize {
        self.values.len()
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.values.is_empty()
    }

    #[inline]
    pub fn columns(&self) -> &[ColumnMeta] {
        &self.columns
    }

    #[inline]
    pub fn values(&self) -> &[OracleValue] {
        &self.values
    }

    pub fn get<T: FromValue>(&self, index: usize) -> Result<T> {
        let val = self
            .values
            .get(index)
            .ok_or_else(|| Error::FromValue(format!("column index {index} out of bounds ({})", self.values.len())))?;
        T::from_value(val.clone())
    }

    pub fn get_by_name<T: FromValue>(&self, col_name: &str) -> Result<T> {
        let idx = self
            .columns
            .iter()
            .position(|c| c.name.eq_ignore_ascii_case(col_name))
            .ok_or_else(|| Error::FromValue(format!("column name '{col_name}' not found")))?;
        self.get(idx)
    }

    #[inline]
    pub fn take_values(self) -> Vec<OracleValue> {
        self.values
    }
}

impl ColumnMeta {
    /// 返回面向用户的标准 Oracle 数据库类型名（如 VARCHAR2, NUMBER, DATE, CLOB 等）
    pub fn oracle_type_name(&self) -> &'static str {
        match self.data_type {
            TnsType::NChar | TnsType::Varchar => {
                if self.charset_form == 2 {
                    "NVARCHAR2"
                } else {
                    "VARCHAR2"
                }
            }
            TnsType::Char => {
                if self.charset_form == 2 {
                    "NCHAR"
                } else {
                    "CHAR"
                }
            }
            TnsType::Number | TnsType::VarNum | TnsType::Pdn => "NUMBER",
            TnsType::Float | TnsType::IBFloat => "BINARY_FLOAT",
            TnsType::BDouble | TnsType::IBDouble => "BINARY_DOUBLE",
            TnsType::BInteger => "BINARY_INTEGER",
            TnsType::Date => "DATE",
            TnsType::Timestamp | TnsType::TimeStampDty => "TIMESTAMP",
            TnsType::TimestampTz | TnsType::TimeStampTzDty => "TIMESTAMP WITH TIME ZONE",
            TnsType::IntervalYm | TnsType::IntervalYmDty => "INTERVAL YEAR TO MONTH",
            TnsType::IntervalDs | TnsType::IntervalDsDty => "INTERVAL DAY TO SECOND",
            TnsType::Raw | TnsType::VarRaw => "RAW",
            TnsType::Long => "LONG",
            TnsType::LongRaw => "LONG RAW",
            TnsType::LongVarChar => "LONG VARCHAR",
            TnsType::Rowid | TnsType::URowid => "ROWID",
            TnsType::Clob => {
                if self.charset_form == 2 {
                    "NCLOB"
                } else {
                    "CLOB"
                }
            }
            TnsType::Blob => "BLOB",
            TnsType::BFile => "BFILE",
            TnsType::RefCursor | TnsType::ResultSet => "REF CURSOR",
            TnsType::OciXmlType | TnsType::XmlType => "XMLTYPE",
            TnsType::Json => "JSON",
            TnsType::Vector => "VECTOR",
            TnsType::Boolean => "BOOLEAN",
            _ => "OTHER",
        }
    }
}
