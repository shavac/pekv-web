//! Schema validation, typed value inference, and size limits.

use crate::error::WebApiError;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashSet};
use std::fmt;
use std::str::FromStr;

/// Maximum byte length for `namespace`, `key`, and `topic` identifiers.
pub const MAX_NS_KEY_LEN: usize = 128;

/// Maximum serialized JSON payload byte length for a single KV entry (`256 KB`).
pub const MAX_VALUE_BYTES: usize = 256 * 1024;

/// Maximum entry count per tenant domain within one store (`persist` or `memory`).
pub const MAX_KEYS_PER_STORE: usize = 10_000;

/// Maximum total serialized byte count per tenant domain within one store (`16 MB`).
pub const MAX_BYTES_PER_STORE: usize = 16 * 1024 * 1024;

/// Maximum recursion depth for nested `list`/`struct` schemas and values.
pub const MAX_SCHEMA_DEPTH: usize = 16;

/// Validate a `namespace` or `topic` identifier (`[A-Za-z0-9_.-]`, 1..=128 bytes, non-dot-segment).
#[must_use]
pub fn is_valid_ns_or_topic(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= MAX_NS_KEY_LEN
        && s != "."
        && s != ".."
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '.' || c == '-')
}

/// Validate a data `namespace` name (excludes `*`, `:`, `/`, and control chars).
#[must_use]
pub fn is_valid_namespace(ns: &str) -> bool {
    is_valid_ns_or_topic(ns)
}

/// Validate a tenant-owned `topic` name (same rules as namespace).
#[must_use]
pub fn is_valid_topic_name(topic: &str) -> bool {
    is_valid_ns_or_topic(topic)
}

/// Validate a KV `key` (non-empty, `<= 128` bytes, no control chars, `\0`, `/`, or `.`/`..`).
#[must_use]
pub fn is_valid_key(key: &str) -> bool {
    !key.is_empty()
        && key.len() <= MAX_NS_KEY_LEN
        && key != "."
        && key != ".."
        && !key.chars().any(|c| c.is_control() || c == '\0' || c == '/')
}

/// Normalized target category inside an ACL resource string (`persist:<ns>`, `memory:<ns>`, `topic:<name>`).
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum AclResourceKind {
    /// Persistent KV namespace.
    Persist,
    /// Volatile in-memory KV namespace.
    Memory,
    /// Pub/sub topic owned by a tenant domain.
    Topic,
}

impl AclResourceKind {
    /// Return the resource kind prefix (`"persist"`, `"memory"`, or `"topic"`).
    #[must_use]
    pub fn prefix(&self) -> &'static str {
        match self {
            Self::Persist => "persist",
            Self::Memory => "memory",
            Self::Topic => "topic",
        }
    }
}

impl AsRef<str> for AclResourceKind {
    fn as_ref(&self) -> &str {
        self.prefix()
    }
}

impl fmt::Display for AclResourceKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.prefix())
    }
}

/// Parsed ACL resource specifier (`<persist|memory|topic>:<scope|*>`)
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct ParsedAclResource {
    /// Resource category (`persist`, `memory`, or `topic`).
    pub kind: AclResourceKind,
    /// Target namespace/topic name or `"*"` for wildcard.
    pub scope: String,
}

impl ParsedAclResource {
    /// Return `true` if `scope` is the wildcard `"*"`.
    #[must_use]
    pub fn is_wildcard(&self) -> bool {
        self.scope == "*"
    }

    /// Return `true` if this resource targets the reserved `persist:config` namespace
    /// (or the configured protected namespace).
    #[must_use]
    pub fn is_persist_config(&self) -> bool {
        self.is_protected_persist("config")
    }

    /// Return `true` if this resource targets `persist:<protected_ns>`.
    #[must_use]
    pub fn is_protected_persist(&self, protected_ns: &str) -> bool {
        self.kind == AclResourceKind::Persist && self.scope == protected_ns
    }

    /// Format the canonical `<kind>:<scope>` specifier string.
    #[must_use]
    pub fn canonical(&self) -> String {
        self.to_string()
    }

    /// Format the category-level wildcard `<kind>:*` specifier string.
    #[must_use]
    pub fn wildcard(&self) -> String {
        format!("{}:*", self.kind.prefix())
    }
}

impl fmt::Display for ParsedAclResource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}", self.kind.prefix(), self.scope)
    }
}

impl FromStr for ParsedAclResource {
    type Err = WebApiError;

    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        let trimmed = raw.trim();
        let Some((prefix, scope)) = trimmed.split_once(':') else {
            return Err(WebApiError::invalid_argument(format!(
                "Invalid ACL resource '{raw}': expected '<persist|memory|topic>:<scope>'"
            )));
        };
        let kind = match prefix {
            "persist" => AclResourceKind::Persist,
            "memory" => AclResourceKind::Memory,
            "topic" => AclResourceKind::Topic,
            _ => {
                return Err(WebApiError::invalid_argument(format!(
                    "Invalid ACL resource prefix '{prefix}' in '{raw}'"
                )));
            }
        };
        if scope != "*" && !is_valid_ns_or_topic(scope) {
            return Err(WebApiError::invalid_argument(format!(
                "Invalid ACL scope '{scope}' in '{raw}'"
            )));
        }
        Ok(Self {
            kind,
            scope: scope.to_string(),
        })
    }
}

/// Parse and validate an ACL resource specifier (`persist:<ns|*>`, `memory:<ns|*>`, `topic:<name|*>`).
///
/// # Errors
///
/// Returns `INVALID_ARGUMENT` [`WebApiError`] when `raw` does not match `<persist|memory|topic>:<scope|*>`.
pub fn parse_acl_resource(raw: &str) -> Result<ParsedAclResource, WebApiError> {
    raw.parse()
}

/// Six orthogonal JSON-compatible data types supported by storage & memory.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum DataType {
    /// Finite JSON number (optionally constrained by `min`, `max`, `step`, `integer`/`slider`).
    Number,
    /// UTF-8 JSON string (optionally constrained by `max_length` or `url`/`color`/`textarea` format).
    String,
    /// JSON boolean.
    Bool,
    /// Constrained string enumeration backed by `meta.options`.
    Enum,
    /// JSON array with optional element schema (`meta.item`) and `max_items`.
    List,
    /// JSON object with optional field schemas (`meta.fields`).
    Struct,
}

impl DataType {
    /// Return the lowercase JSON schema name of this type.
    #[must_use]
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Number => "number",
            Self::String => "string",
            Self::Bool => "bool",
            Self::Enum => "enum",
            Self::List => "list",
            Self::Struct => "struct",
        }
    }
}

impl AsRef<str> for DataType {
    fn as_ref(&self) -> &str {
        self.as_str()
    }
}

impl fmt::Display for DataType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for DataType {
    type Err = WebApiError;

    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        match raw.trim() {
            "number" => Ok(Self::Number),
            "string" => Ok(Self::String),
            "bool" => Ok(Self::Bool),
            "enum" => Ok(Self::Enum),
            "list" => Ok(Self::List),
            "struct" => Ok(Self::Struct),
            other => Err(WebApiError::invalid_data_type(format!(
                "Invalid data type '{other}'"
            ))),
        }
    }
}

/// Option definition inside `DataMeta.options` for `enum` entries.
#[non_exhaustive]
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(untagged)]
pub enum EnumOption {
    /// Plain string option where value and label coincide.
    Plain(String),
    /// Option carrying an explicit machine value and optional UI label.
    Labeled {
        /// Option value stored in the entry.
        value: String,
        /// Optional human-friendly display label.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        label: Option<String>,
    },
}

impl EnumOption {
    /// Return the stored option value string.
    #[must_use]
    pub fn value(&self) -> &str {
        match self {
            Self::Plain(v) => v.as_str(),
            Self::Labeled { value, .. } => value.as_str(),
        }
    }
}

impl AsRef<str> for EnumOption {
    fn as_ref(&self) -> &str {
        self.value()
    }
}

impl fmt::Display for EnumOption {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.value())
    }
}

/// Element schema for typed `list` entries (`meta.item`).
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct ItemSchema {
    /// Declared data type of list elements.
    #[serde(rename = "type")]
    pub data_type: DataType,
    /// Optional nested validation and UI metadata.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub meta: Option<Box<DataMeta>>,
    /// Whether `null` elements are allowed in the array.
    #[serde(default, skip_serializing_if = "is_false")]
    pub nullable: bool,
}

/// Member field schema for typed `struct` entries (`meta.fields`).
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct FieldSchema {
    /// Declared data type of this struct member.
    #[serde(rename = "type")]
    pub data_type: DataType,
    /// Optional nested validation and UI metadata.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub meta: Option<Box<DataMeta>>,
    /// Whether the field may be omitted from objects.
    #[serde(default, skip_serializing_if = "is_false")]
    pub optional: bool,
    /// Whether the field value may be JSON `null`.
    #[serde(default, skip_serializing_if = "is_false")]
    pub nullable: bool,
}

/// Serde `skip_serializing_if` predicate returning `true` when `b` is `false`.
#[must_use]
pub fn is_false(b: &bool) -> bool {
    !*b
}

/// Validation & fallback UI metadata attached to a typed entry.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq)]
pub struct DataMeta {
    /// Inclusive lower bound for numeric entries.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min: Option<f64>,
    /// Inclusive upper bound for numeric entries.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max: Option<f64>,
    /// Numeric increment step hint for UI controls.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub step: Option<f64>,
    /// Maximum character count for string entries.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_length: Option<usize>,
    /// Placeholder text hint for string inputs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub placeholder: Option<String>,
    /// Format hint/validator (`integer`, `slider`, `color`, `textarea`, `url`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub format: Option<String>,
    /// Allowed choices for `enum` entries.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub options: Option<Vec<EnumOption>>,
    /// Element schema for `list` entries.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub item: Option<Box<ItemSchema>>,
    /// Maximum array length for `list` entries.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_items: Option<usize>,
    /// Member field schemas for `struct` entries.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fields: Option<BTreeMap<String, FieldSchema>>,
    /// Optional human-readable field label.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    /// Optional description displayed in management UIs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
}

/// Self-describing typed storage envelope `{ type, value, meta? }`.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct TypedEntry {
    /// Entry value type.
    #[serde(rename = "type")]
    pub data_type: DataType,
    /// Stored JSON payload.
    pub value: serde_json::Value,
    /// Optional schema and UI metadata.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub meta: Option<DataMeta>,
}

/// Write payload accepted by KV put/mset calls.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct WriteEntryInput {
    /// Optional explicit type when defining or updating schema.
    #[serde(rename = "type", default)]
    pub data_type: Option<DataType>,
    /// JSON value to write.
    pub value: serde_json::Value,
    /// Optional metadata when defining or updating schema.
    #[serde(default)]
    pub meta: Option<DataMeta>,
}

impl WriteEntryInput {
    /// Return `true` when this write explicitly supplies `type` or `meta`.
    #[must_use]
    pub fn is_define_mode(&self) -> bool {
        self.data_type.is_some() || self.meta.is_some()
    }
}

/// Infer the platform `DataType` from a raw JSON value (rejecting top-level `null`).
///
/// # Errors
///
/// Returns `INVALID_DATA_TYPE` [`WebApiError`] for `null` or non-finite numeric values.
pub fn infer_data_type(value: &serde_json::Value) -> Result<DataType, WebApiError> {
    match value {
        serde_json::Value::Null => Err(WebApiError::invalid_data_type(
            "Top-level null values are not allowed; use DELETE to clear a key",
        )),
        serde_json::Value::Number(n) => {
            if n.as_f64().is_some_and(f64::is_finite) {
                Ok(DataType::Number)
            } else {
                Err(WebApiError::invalid_data_type(
                    "Non-finite numeric values are not supported",
                ))
            }
        }
        serde_json::Value::String(_) => Ok(DataType::String),
        serde_json::Value::Bool(_) => Ok(DataType::Bool),
        serde_json::Value::Array(_) => Ok(DataType::List),
        serde_json::Value::Object(_) => Ok(DataType::Struct),
    }
}

fn validate_number_schema(meta: Option<&DataMeta>) -> Result<(), WebApiError> {
    let Some(m) = meta else {
        return Ok(());
    };
    for (name, v) in [("min", m.min), ("max", m.max), ("step", m.step)] {
        if let Some(num) = v
            && !num.is_finite()
        {
            return Err(WebApiError::invalid_argument(format!(
                "Meta '{name}' must be a finite number"
            )));
        }
    }
    if let (Some(min), Some(max)) = (m.min, m.max)
        && min > max
    {
        return Err(WebApiError::invalid_argument(format!(
            "Invalid number bounds: min ({min}) > max ({max})"
        )));
    }
    if let Some(step) = m.step
        && step <= 0.0
    {
        return Err(WebApiError::invalid_argument(
            "Meta 'step' must be greater than 0",
        ));
    }
    if let Some(ref fmt) = m.format
        && fmt != "integer"
        && fmt != "slider"
    {
        return Err(WebApiError::invalid_argument(format!(
            "Unsupported number format '{fmt}': expected 'integer' or 'slider'"
        )));
    }
    Ok(())
}

fn validate_enum_schema(meta: Option<&DataMeta>) -> Result<(), WebApiError> {
    let opts = meta.and_then(|m| m.options.as_ref()).ok_or_else(|| {
        WebApiError::invalid_enum_value("Enum type requires non-empty meta.options")
    })?;
    if opts.is_empty() {
        return Err(WebApiError::invalid_enum_value(
            "Enum meta.options must contain at least one choice",
        ));
    }
    let mut seen = HashSet::new();
    for opt in opts {
        let v = opt.value();
        if v.is_empty() {
            return Err(WebApiError::invalid_enum_value(
                "Enum option value must not be empty",
            ));
        }
        if !seen.insert(v) {
            return Err(WebApiError::invalid_enum_value(format!(
                "Duplicate enum option value '{v}'"
            )));
        }
    }
    Ok(())
}

/// Validate that `(data_type, meta)` forms a coherent schema definition.
///
/// # Errors
///
/// Returns `INVALID_ARGUMENT` or `INVALID_ENUM_VALUE` [`WebApiError`] on invalid bounds, formats,
/// duplicate/empty enum choices, or exceeding [`MAX_SCHEMA_DEPTH`].
pub fn validate_schema_definition(
    data_type: DataType,
    meta: Option<&DataMeta>,
    depth: usize,
) -> Result<(), WebApiError> {
    if depth > MAX_SCHEMA_DEPTH {
        return Err(WebApiError::invalid_argument(format!(
            "Schema nesting exceeds maximum depth of {MAX_SCHEMA_DEPTH}"
        )));
    }

    match data_type {
        DataType::Number => validate_number_schema(meta)?,
        DataType::String => {
            if let Some(m) = meta
                && let Some(ref fmt) = m.format
                && !matches!(fmt.as_str(), "color" | "textarea" | "url")
            {
                return Err(WebApiError::invalid_argument(format!(
                    "Unsupported string format '{fmt}': expected 'color', 'textarea', or 'url'"
                )));
            }
        }
        DataType::Bool => {}
        DataType::Enum => validate_enum_schema(meta)?,
        DataType::List => {
            if let Some(m) = meta
                && let Some(ref item) = m.item
            {
                validate_schema_definition(item.data_type, item.meta.as_deref(), depth + 1)?;
            }
        }
        DataType::Struct => {
            if let Some(m) = meta
                && let Some(ref fields) = m.fields
            {
                for (fname, fschema) in fields {
                    if fname.is_empty() {
                        return Err(WebApiError::invalid_argument(
                            "Struct field name must not be empty",
                        ));
                    }
                    validate_schema_definition(
                        fschema.data_type,
                        fschema.meta.as_deref(),
                        depth + 1,
                    )?;
                }
            }
        }
    }

    Ok(())
}

fn validate_url_string(s: &str) -> bool {
    if s.is_empty() {
        return true;
    }
    let lower = s.to_ascii_lowercase();
    lower.starts_with("http://") || lower.starts_with("https://") || s.starts_with('/')
}

fn is_integral_number(n: &serde_json::Number, as_f64: f64) -> bool {
    n.as_i64().is_some() || n.as_u64().is_some() || (as_f64.is_finite() && as_f64.fract() == 0.0)
}

fn validate_number_value(
    meta: Option<&DataMeta>,
    value: &serde_json::Value,
    path: &str,
) -> Result<(), WebApiError> {
    let serde_json::Value::Number(n) = value else {
        let kind = json_kind_name(value);
        return Err(WebApiError::type_mismatch(format!(
            "Expected 'number' at '{path}', got {kind}"
        )));
    };
    let Some(num) = n.as_f64().filter(|v| v.is_finite()) else {
        return Err(WebApiError::type_mismatch(format!(
            "Non-finite number at '{path}'"
        )));
    };
    if let Some(m) = meta {
        if m.format.as_deref() == Some("integer") && !is_integral_number(n, num) {
            return Err(WebApiError::out_of_range(format!(
                "Value {num} at '{path}' must be an integer"
            )));
        }
        if let Some(min) = m.min
            && num < min
        {
            return Err(WebApiError::out_of_range(format!(
                "Value {num} at '{path}' is less than minimum {min}"
            )));
        }
        if let Some(max) = m.max
            && num > max
        {
            return Err(WebApiError::out_of_range(format!(
                "Value {num} at '{path}' exceeds maximum {max}"
            )));
        }
    }
    Ok(())
}

fn validate_string_value(
    meta: Option<&DataMeta>,
    value: &serde_json::Value,
    path: &str,
) -> Result<(), WebApiError> {
    let serde_json::Value::String(s) = value else {
        let kind = json_kind_name(value);
        return Err(WebApiError::type_mismatch(format!(
            "Expected 'string' at '{path}', got {kind}"
        )));
    };
    if let Some(m) = meta {
        if let Some(max_len) = m.max_length {
            let len = s.chars().count();
            if len > max_len {
                return Err(WebApiError::out_of_range(format!(
                    "String at '{path}' exceeds max_length {max_len} (got {len})"
                )));
            }
        }
        if m.format.as_deref() == Some("url") && !validate_url_string(s) {
            return Err(WebApiError::invalid_argument(format!(
                "Invalid URL at '{path}': expected http://, https://, or relative path"
            )));
        }
    }
    Ok(())
}

fn validate_enum_value(
    meta: Option<&DataMeta>,
    value: &serde_json::Value,
    path: &str,
) -> Result<(), WebApiError> {
    let serde_json::Value::String(s) = value else {
        let kind = json_kind_name(value);
        return Err(WebApiError::type_mismatch(format!(
            "Expected enum string at '{path}', got {kind}"
        )));
    };
    let opts = meta.and_then(|m| m.options.as_ref()).ok_or_else(|| {
        WebApiError::invalid_enum_value(format!("Enum at '{path}' has no defined options"))
    })?;
    if !opts.iter().any(|o| o.value() == s) {
        return Err(WebApiError::invalid_enum_value(format!(
            "Invalid enum value '{s}' at '{path}'"
        ))
        .with_details(serde_json::json!({
            "allowed": opts.iter().map(EnumOption::value).collect::<Vec<_>>()
        })));
    }
    Ok(())
}

fn validate_list_value(
    meta: Option<&DataMeta>,
    value: &serde_json::Value,
    depth: usize,
    path: &str,
) -> Result<(), WebApiError> {
    let serde_json::Value::Array(arr) = value else {
        let kind = json_kind_name(value);
        return Err(WebApiError::type_mismatch(format!(
            "Expected 'list' array at '{path}', got {kind}"
        )));
    };
    if let Some(m) = meta {
        if let Some(max_items) = m.max_items
            && arr.len() > max_items
        {
            return Err(WebApiError::out_of_range(format!(
                "List at '{path}' exceeds max_items {max_items} (got {})",
                arr.len()
            )));
        }
        if let Some(ref item_schema) = m.item {
            for (idx, elem) in arr.iter().enumerate() {
                let elem_path = format!("{path}[{idx}]");
                if elem.is_null() {
                    if !item_schema.nullable {
                        return Err(WebApiError::type_mismatch(format!(
                            "List element '{elem_path}' cannot be null"
                        )));
                    }
                    continue;
                }
                validate_value_against(
                    item_schema.data_type,
                    item_schema.meta.as_deref(),
                    elem,
                    depth + 1,
                    &elem_path,
                )?;
            }
        }
    }
    Ok(())
}

fn validate_struct_value(
    meta: Option<&DataMeta>,
    value: &serde_json::Value,
    depth: usize,
    path: &str,
) -> Result<(), WebApiError> {
    let serde_json::Value::Object(map) = value else {
        let kind = json_kind_name(value);
        return Err(WebApiError::type_mismatch(format!(
            "Expected 'struct' object at '{path}', got {kind}"
        )));
    };
    if let Some(m) = meta
        && let Some(ref fields) = m.fields
    {
        for (fname, fschema) in fields {
            let child_path = format!("{path}.{fname}");
            match map.get(fname) {
                None => {
                    if !fschema.optional {
                        return Err(WebApiError::struct_field_invalid(format!(
                            "Missing required struct field '{child_path}'"
                        )));
                    }
                }
                Some(serde_json::Value::Null) => {
                    if !fschema.nullable && !fschema.optional {
                        return Err(WebApiError::struct_field_invalid(format!(
                            "Struct field '{child_path}' cannot be null"
                        )));
                    }
                }
                Some(field_val) => {
                    if let Err(err) = validate_value_against(
                        fschema.data_type,
                        fschema.meta.as_deref(),
                        field_val,
                        depth + 1,
                        &child_path,
                    ) {
                        return Err(WebApiError::struct_field_invalid(format!(
                            "Invalid struct field '{child_path}': {}",
                            err.message
                        ))
                        .with_details(serde_json::json!({
                            "field": child_path,
                            "cause_code": err.code
                        })));
                    }
                }
            }
        }
    }
    Ok(())
}

/// Validate a JSON value against a declared `(data_type, meta)` schema.
///
/// # Errors
///
/// Returns `INVALID_DATA_TYPE`, `TYPE_MISMATCH`, `OUT_OF_RANGE`, `INVALID_ENUM_VALUE`,
/// `STRUCT_FIELD_INVALID`, or `INVALID_ARGUMENT` [`WebApiError`] when `value` violates the
/// declared schema or nesting limit.
pub fn validate_value_against(
    data_type: DataType,
    meta: Option<&DataMeta>,
    value: &serde_json::Value,
    depth: usize,
    path: &str,
) -> Result<(), WebApiError> {
    if depth > MAX_SCHEMA_DEPTH {
        return Err(WebApiError::invalid_argument(format!(
            "Value at '{path}' exceeds maximum nesting depth of {MAX_SCHEMA_DEPTH}"
        )));
    }
    if value.is_null() {
        return Err(WebApiError::invalid_data_type(format!(
            "Value at '{path}' cannot be null"
        )));
    }

    match data_type {
        DataType::Number => validate_number_value(meta, value, path),
        DataType::String => validate_string_value(meta, value, path),
        DataType::Bool => {
            if value.is_boolean() {
                Ok(())
            } else {
                let kind = json_kind_name(value);
                Err(WebApiError::type_mismatch(format!(
                    "Expected 'bool' at '{path}', got {kind}"
                )))
            }
        }
        DataType::Enum => validate_enum_value(meta, value, path),
        DataType::List => validate_list_value(meta, value, depth, path),
        DataType::Struct => validate_struct_value(meta, value, depth, path),
    }
}

fn json_kind_name(v: &serde_json::Value) -> &'static str {
    match v {
        serde_json::Value::Null => "null",
        serde_json::Value::Bool(_) => "bool",
        serde_json::Value::Number(_) => "number",
        serde_json::Value::String(_) => "string",
        serde_json::Value::Array(_) => "array",
        serde_json::Value::Object(_) => "object",
    }
}

/// Validate and serialize size check helper returning serialized UTF-8 bytes under [`MAX_VALUE_BYTES`].
///
/// # Errors
///
/// Returns `QUOTA_EXCEEDED` [`WebApiError`] if serialization exceeds [`MAX_VALUE_BYTES`].
pub fn serialize_and_check_entry_size(entry: &TypedEntry) -> Result<Vec<u8>, WebApiError> {
    serialize_and_check_entry_size_with_limit(entry, MAX_VALUE_BYTES)
}

/// Validate and serialize size check helper with an explicit byte limit.
///
/// # Errors
///
/// Returns `QUOTA_EXCEEDED` or `INTERNAL_ERROR` [`WebApiError`] if serialization fails or exceeds `max_bytes`.
pub fn serialize_and_check_entry_size_with_limit(
    entry: &TypedEntry,
    max_bytes: usize,
) -> Result<Vec<u8>, WebApiError> {
    let bytes = serde_json::to_vec(entry)
        .map_err(|e| WebApiError::internal(format!("Failed to serialize entry: {e}")))?;
    if bytes.len() > max_bytes {
        return Err(WebApiError::quota_exceeded(format!(
            "Serialized entry size {} bytes exceeds maximum {max_bytes} bytes",
            bytes.len()
        )));
    }
    Ok(bytes)
}

/// Parse a single default entry declared under host manifest `"defaults"`.
///
/// # Errors
///
/// Returns [`WebApiError`] if `raw` is null, invalid typed envelope JSON, violates its own schema,
/// or exceeds [`MAX_VALUE_BYTES`].
pub fn parse_default_entry(raw: &serde_json::Value) -> Result<TypedEntry, WebApiError> {
    if let serde_json::Value::Object(map) = raw {
        let only_envelope_keys = !map.is_empty()
            && map
                .keys()
                .all(|k| k == "type" || k == "value" || k == "meta");
        if only_envelope_keys
            && let Some(raw_type) = map.get("type")
            && serde_json::from_value::<DataType>(raw_type.clone()).is_ok()
        {
            if !map.contains_key("value") {
                return Err(WebApiError::invalid_argument(
                    "Default typed entry must include 'value'",
                ));
            }
            let entry: TypedEntry = serde_json::from_value(raw.clone()).map_err(|e| {
                WebApiError::invalid_argument(format!("Invalid default typed entry: {e}"))
            })?;
            validate_schema_definition(entry.data_type, entry.meta.as_ref(), 0)?;
            validate_value_against(entry.data_type, entry.meta.as_ref(), &entry.value, 0, "$")?;
            serialize_and_check_entry_size(&entry)?;
            return Ok(entry);
        }
    }

    let inferred = infer_data_type(raw)?;
    let entry = TypedEntry {
        data_type: inferred,
        value: raw.clone(),
        meta: None,
    };
    validate_value_against(entry.data_type, None, &entry.value, 0, "$")?;
    serialize_and_check_entry_size(&entry)?;
    Ok(entry)
}

/// Parse valid entries from raw JSON `"defaults"`, warning and skipping malformed items.
#[must_use]
pub fn parse_defaults_map(
    raw_defaults: &BTreeMap<String, serde_json::Value>,
    owner_domain: &str,
) -> BTreeMap<String, TypedEntry> {
    let mut out = BTreeMap::new();
    for (k, raw_v) in raw_defaults {
        if !is_valid_key(k) {
            log::warn!("Skipping invalid default config key '{k}' in '{owner_domain}'");
            continue;
        }
        match parse_default_entry(raw_v) {
            Ok(entry) => {
                out.insert(k.clone(), entry);
            }
            Err(e) => {
                log::warn!("Ignoring invalid default entry '{k}' for '{owner_domain}': {e}");
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::{
        AclResourceKind, DataMeta, DataType, EnumOption, FieldSchema, ItemSchema,
        ParsedAclResource, infer_data_type, is_valid_key, is_valid_namespace, parse_acl_resource,
        parse_default_entry, validate_schema_definition, validate_value_against,
    };
    use serde_json::json;
    use std::collections::BTreeMap;

    #[test]
    fn test_identifier_and_acl_resource_validation() {
        assert!(is_valid_namespace("scores"));
        assert!(is_valid_namespace("game24.v1_scores-top"));
        assert!(!is_valid_namespace(""));
        assert!(!is_valid_namespace("."));
        assert!(!is_valid_namespace(".."));
        assert!(!is_valid_namespace("*"));
        assert!(!is_valid_namespace("a:b"));
        assert!(!is_valid_namespace("a/b"));

        assert!(is_valid_key("uid:123"));
        assert!(is_valid_key("你好_世界"));
        assert!(!is_valid_key(""));
        assert!(!is_valid_key(".."));
        assert!(!is_valid_key("a/b"));
        assert!(!is_valid_key("bad\0key"));

        let res: ParsedAclResource = "persist:scores"
            .parse()
            .expect("valid ACL resource should parse");
        assert_eq!(res.kind, AclResourceKind::Persist);
        assert_eq!(res.scope, "scores");
        assert!(!res.is_wildcard());
        assert_eq!(res.wildcard(), "persist:*");
        assert_eq!(res.to_string(), "persist:scores");

        let cfg_res = parse_acl_resource("persist:config").expect("valid config ACL");
        assert!(cfg_res.is_persist_config());

        let wild = parse_acl_resource("topic:*").expect("valid topic wildcard");
        assert!(wild.is_wildcard());

        assert!(parse_acl_resource("p2p:all").is_err());
        assert!(parse_acl_resource("persist:bad/ns").is_err());
    }

    #[test]
    fn test_primitive_and_enum_validation() {
        assert_eq!(
            infer_data_type(&json!(null))
                .expect_err("null disallowed")
                .code,
            "INVALID_DATA_TYPE"
        );
        assert_eq!(
            "number".parse::<DataType>().expect("valid"),
            DataType::Number
        );
        assert_eq!(DataType::Struct.as_ref(), "struct");

        let num_meta = DataMeta {
            min: Some(1.0),
            max: Some(10.0),
            format: Some("integer".to_string()),
            ..Default::default()
        };
        validate_schema_definition(DataType::Number, Some(&num_meta), 0).expect("valid num schema");
        validate_value_against(DataType::Number, Some(&num_meta), &json!(5), 0, "$")
            .expect("valid int");
        assert_eq!(
            validate_value_against(DataType::Number, Some(&num_meta), &json!(5.5), 0, "$")
                .expect_err("fractional int rejected")
                .code,
            "OUT_OF_RANGE"
        );
        assert_eq!(
            validate_value_against(DataType::Number, Some(&num_meta), &json!(11), 0, "$")
                .expect_err("over max rejected")
                .code,
            "OUT_OF_RANGE"
        );

        let url_meta = DataMeta {
            format: Some("url".to_string()),
            max_length: Some(32),
            ..Default::default()
        };
        validate_value_against(
            DataType::String,
            Some(&url_meta),
            &json!("https://example.com/a"),
            0,
            "$",
        )
        .expect("valid url");
        assert_eq!(
            validate_value_against(
                DataType::String,
                Some(&url_meta),
                &json!("javascript:alert(1)"),
                0,
                "$",
            )
            .expect_err("unsafe scheme rejected")
            .code,
            "INVALID_ARGUMENT"
        );

        let enum_meta = DataMeta {
            options: Some(vec![
                EnumOption::Plain("light".to_string()),
                EnumOption::Labeled {
                    value: "dark".to_string(),
                    label: Some("深色".to_string()),
                },
            ]),
            ..Default::default()
        };
        validate_schema_definition(DataType::Enum, Some(&enum_meta), 0).expect("valid enum schema");
        validate_value_against(DataType::Enum, Some(&enum_meta), &json!("dark"), 0, "$")
            .expect("valid enum choice");
        assert_eq!(
            validate_value_against(DataType::Enum, Some(&enum_meta), &json!("neon"), 0, "$")
                .expect_err("invalid enum choice rejected")
                .code,
            "INVALID_ENUM_VALUE"
        );
    }

    #[test]
    fn test_list_and_struct_validation() {
        let list_meta = DataMeta {
            max_items: Some(2),
            item: Some(Box::new(ItemSchema {
                data_type: DataType::Number,
                meta: None,
                nullable: true,
            })),
            ..Default::default()
        };
        validate_schema_definition(DataType::List, Some(&list_meta), 0).expect("valid list schema");
        validate_value_against(DataType::List, Some(&list_meta), &json!([1, null]), 0, "$")
            .expect("valid list");
        assert_eq!(
            validate_value_against(DataType::List, Some(&list_meta), &json!([1, 2, 3]), 0, "$")
                .expect_err("oversized list rejected")
                .code,
            "OUT_OF_RANGE"
        );

        validate_value_against(
            DataType::Struct,
            None,
            &json!({"any": null, "nested": [1, 2]}),
            0,
            "$",
        )
        .expect("schemaless struct accepted");

        let mut fields = BTreeMap::new();
        fields.insert(
            "columns".to_string(),
            FieldSchema {
                data_type: DataType::Number,
                meta: Some(Box::new(DataMeta {
                    min: Some(1.0),
                    max: Some(4.0),
                    ..Default::default()
                })),
                optional: false,
                nullable: false,
            },
        );
        fields.insert(
            "subtitle".to_string(),
            FieldSchema {
                data_type: DataType::String,
                meta: None,
                optional: true,
                nullable: true,
            },
        );
        let struct_meta = DataMeta {
            fields: Some(fields),
            ..Default::default()
        };
        validate_schema_definition(DataType::Struct, Some(&struct_meta), 0)
            .expect("valid struct schema");
        validate_value_against(
            DataType::Struct,
            Some(&struct_meta),
            &json!({"columns": 2, "subtitle": null}),
            0,
            "$",
        )
        .expect("valid struct value");
        assert_eq!(
            validate_value_against(DataType::Struct, Some(&struct_meta), &json!({}), 0, "$")
                .expect_err("missing required field rejected")
                .code,
            "STRUCT_FIELD_INVALID"
        );
        assert_eq!(
            validate_value_against(
                DataType::Struct,
                Some(&struct_meta),
                &json!({"columns": 9}),
                0,
                "$",
            )
            .expect_err("out of range struct field rejected")
            .code,
            "STRUCT_FIELD_INVALID"
        );
    }

    #[test]
    fn test_parse_default_entry_full_and_shorthand() {
        let full = json!({
            "type": "enum",
            "value": "dark",
            "meta": { "options": ["light", "dark"], "label": "主题" }
        });
        let parsed_full = parse_default_entry(&full).expect("valid full default entry");
        assert_eq!(parsed_full.data_type, DataType::Enum);
        assert_eq!(parsed_full.value, json!("dark"));

        let shorthand_num = parse_default_entry(&json!(300)).expect("valid shorthand number");
        assert_eq!(shorthand_num.data_type, DataType::Number);
        assert_eq!(shorthand_num.value, json!(300));

        let shorthand_struct = parse_default_entry(&json!({ "columns": 2, "compact": true }))
            .expect("valid shorthand struct");
        assert_eq!(shorthand_struct.data_type, DataType::Struct);
    }
}
