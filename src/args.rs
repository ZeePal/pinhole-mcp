use crate::manifest::{ArgSpec, ArgType, ItemSpec, ToolSpec};
use anyhow::{bail, Context, Result};
use regex::Regex;
use serde_json::{json, Map, Value};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ValidatedValue {
    Bool(bool),
    Scalar(String),
    List(Vec<String>),
}

/// Validates a single argument value against its manifest `ArgSpec`.
pub fn validate_arg_value(name: &str, spec: &ArgSpec, value: &Value) -> Result<ValidatedValue> {
    match spec.arg_type {
        ArgType::Boolean => {
            let b = value
                .as_bool()
                .with_context(|| format!("Argument '{name}' must be a boolean"))?;
            Ok(ValidatedValue::Bool(b))
        }
        ArgType::Integer => {
            let n = validate_integer(name, value, spec.min, spec.max)?;
            Ok(ValidatedValue::Scalar(n.to_string()))
        }
        ArgType::Enum => {
            let s = validate_enum(name, value, spec.values.as_deref().unwrap_or(&[]))?;
            Ok(ValidatedValue::Scalar(s))
        }
        ArgType::String => {
            let s = validate_string(
                name,
                value,
                &StringRules {
                    pattern: spec.pattern.as_deref(),
                    max_len: spec.max_len,
                    allow_newlines: spec.allow_newlines,
                    allow_leading_dash: spec.allow_leading_dash,
                },
            )?;
            Ok(ValidatedValue::Scalar(s))
        }
        ArgType::Array => {
            let items = validate_array(name, spec, value)?;
            Ok(ValidatedValue::List(items))
        }
    }
}

/// Validates all provided tool arguments and constructs the exact argv vector for `execve`.
pub fn build_argv(tool: &ToolSpec, provided: &Map<String, Value>) -> Result<Vec<String>> {
    for key in provided.keys() {
        if !tool.args.contains_key(key) {
            bail!("Unknown argument '{key}'");
        }
    }

    let mut flag_argv = Vec::new();
    let mut positional: Vec<(usize, Vec<String>)> = Vec::new();

    for (name, spec) in &tool.args {
        let Some(raw) = provided.get(name).or(spec.default.as_ref()) else {
            if spec.required {
                bail!("Missing required argument '{name}'");
            }
            continue;
        };

        let validated = validate_arg_value(name, spec, raw)?;
        if let Some(flag) = &spec.flag {
            append_flag_arg(&mut flag_argv, flag, spec.repeat_flag, validated);
        } else if let Some(pos) = spec.position {
            let vals = match validated {
                ValidatedValue::Scalar(s) => vec![s],
                ValidatedValue::List(v) => v,
                ValidatedValue::Bool(_) => bail!("Boolean argument '{name}' cannot be positional"),
            };
            positional.push((pos, vals));
        }
    }

    positional.sort_by_key(|(pos, _)| *pos);
    if !positional.is_empty() {
        flag_argv.push("--".to_string());
        for (_, vals) in positional {
            flag_argv.extend(vals);
        }
    }

    Ok(flag_argv)
}

fn append_flag_arg(out: &mut Vec<String>, flag: &str, repeat_flag: bool, val: ValidatedValue) {
    match val {
        ValidatedValue::Bool(true) => out.push(flag.to_string()),
        ValidatedValue::Bool(false) => {}
        ValidatedValue::Scalar(s) => {
            out.push(flag.to_string());
            out.push(s);
        }
        ValidatedValue::List(items) => {
            if items.is_empty() {
                return;
            }
            if repeat_flag {
                for item in items {
                    out.push(flag.to_string());
                    out.push(item);
                }
            } else {
                out.push(flag.to_string());
                out.extend(items);
            }
        }
    }
}

struct StringRules<'a> {
    pattern: Option<&'a str>,
    max_len: Option<usize>,
    allow_newlines: bool,
    allow_leading_dash: bool,
}

fn validate_integer(name: &str, value: &Value, min: Option<i64>, max: Option<i64>) -> Result<i64> {
    let Some(n) = value.as_i64() else {
        bail!("Argument '{name}' must be an integer");
    };
    if let Some(lo) = min {
        if n < lo {
            bail!("Argument '{name}' ({n}) is below minimum {lo}");
        }
    }
    if let Some(hi) = max {
        if n > hi {
            bail!("Argument '{name}' ({n}) exceeds maximum {hi}");
        }
    }
    Ok(n)
}

fn validate_enum(name: &str, value: &Value, allowed: &[String]) -> Result<String> {
    let Some(s) = value.as_str() else {
        bail!("Argument '{name}' must be a string matching one of {allowed:?}");
    };
    if s.contains('\0') {
        bail!("Argument '{name}' must not contain NUL bytes");
    }
    if !allowed.iter().any(|v| v == s) {
        bail!("Argument '{name}' value '{s}' is not in allowed enum values {allowed:?}");
    }
    Ok(s.to_string())
}

fn validate_string(name: &str, value: &Value, rules: &StringRules<'_>) -> Result<String> {
    let Some(s) = value.as_str() else {
        bail!("Argument '{name}' must be a string");
    };
    if s.contains('\0') {
        bail!("Argument '{name}' must not contain NUL bytes");
    }
    check_control_chars(name, s, rules.allow_newlines)?;
    if !rules.allow_leading_dash && s.starts_with('-') {
        bail!("Argument '{name}' must not start with '-' (allow_leading_dash is false)");
    }
    let max_len = rules
        .max_len
        .with_context(|| format!("Argument '{name}' missing max_len in manifest"))?;
    if s.len() > max_len {
        bail!(
            "Argument '{name}' length ({}) exceeds max_len ({max_len})",
            s.len()
        );
    }
    let pat = rules
        .pattern
        .with_context(|| format!("Argument '{name}' missing pattern in manifest"))?;
    let regex = Regex::new(pat).with_context(|| format!("Invalid regex '{pat}'"))?;
    if !regex.is_match(s) {
        bail!("Argument '{name}' does not match required pattern '{pat}'");
    }
    Ok(s.to_string())
}

fn check_control_chars(name: &str, s: &str, allow_newlines: bool) -> Result<()> {
    for ch in s.chars() {
        if !ch.is_control() {
            continue;
        }
        if allow_newlines && (ch == '\n' || ch == '\r') {
            continue;
        }
        bail!(
            "Argument '{name}' contains disallowed control character (U+{:04X})",
            ch as u32
        );
    }
    Ok(())
}

fn validate_array(name: &str, spec: &ArgSpec, value: &Value) -> Result<Vec<String>> {
    let Some(arr) = value.as_array() else {
        bail!("Argument '{name}' must be an array");
    };
    let max_items = spec
        .max_items
        .with_context(|| format!("Argument '{name}' missing max_items in manifest"))?;
    if arr.len() > max_items {
        bail!(
            "Argument '{name}' has {} items, exceeding max_items ({max_items})",
            arr.len()
        );
    }
    let item_spec = spec
        .items
        .as_deref()
        .with_context(|| format!("Argument '{name}' missing items spec in manifest"))?;

    let mut out = Vec::with_capacity(arr.len());
    for (idx, item) in arr.iter().enumerate() {
        let item_name = format!("{name}[{idx}]");
        out.push(validate_array_item(&item_name, item_spec, item)?);
    }
    Ok(out)
}

fn validate_array_item(name: &str, spec: &ItemSpec, value: &Value) -> Result<String> {
    match spec.item_type {
        ArgType::Integer => Ok(validate_integer(name, value, spec.min, spec.max)?.to_string()),
        ArgType::Enum => validate_enum(name, value, spec.values.as_deref().unwrap_or(&[])),
        ArgType::String => validate_string(
            name,
            value,
            &StringRules {
                pattern: spec.pattern.as_deref(),
                max_len: spec.max_len,
                allow_newlines: spec.allow_newlines,
                allow_leading_dash: spec.allow_leading_dash,
            },
        ),
        ArgType::Boolean | ArgType::Array => {
            bail!("Unsupported array item type for '{name}'")
        }
    }
}

/// Generates an MCP JSON Schema `inputSchema` object from a `ToolSpec`.
pub fn tool_input_schema(tool: &ToolSpec) -> Value {
    let mut properties = Map::new();
    let mut required = Vec::new();

    for (name, spec) in &tool.args {
        properties.insert(name.clone(), arg_to_json_schema(spec));
        if spec.required && spec.default.is_none() {
            required.push(Value::String(name.clone()));
        }
    }

    let mut schema = Map::new();
    schema.insert("type".to_string(), Value::String("object".to_string()));
    schema.insert("properties".to_string(), Value::Object(properties));
    if !required.is_empty() {
        schema.insert("required".to_string(), Value::Array(required));
    }
    schema.insert("additionalProperties".to_string(), Value::Bool(false));
    Value::Object(schema)
}

fn arg_to_json_schema(spec: &ArgSpec) -> Value {
    let mut obj = Map::new();
    if let Some(desc) = format_arg_description(spec.description.as_deref(), spec.default.as_ref()) {
        obj.insert("description".to_string(), Value::String(desc));
    }
    if let Some(default) = &spec.default {
        obj.insert("default".to_string(), default.clone());
    }

    match spec.arg_type {
        ArgType::Boolean => {
            obj.insert("type".to_string(), json!("boolean"));
        }
        ArgType::Integer => {
            obj.insert("type".to_string(), json!("integer"));
            if let Some(min) = spec.min {
                obj.insert("minimum".to_string(), json!(min));
            }
            if let Some(max) = spec.max {
                obj.insert("maximum".to_string(), json!(max));
            }
        }
        ArgType::Enum => {
            obj.insert("type".to_string(), json!("string"));
            if let Some(vals) = &spec.values {
                obj.insert("enum".to_string(), json!(vals));
            }
        }
        ArgType::String => {
            obj.insert("type".to_string(), json!("string"));
            if let Some(pat) = &spec.pattern {
                obj.insert("pattern".to_string(), json!(pat));
            }
            if let Some(max) = spec.max_len {
                obj.insert("maxLength".to_string(), json!(max));
            }
        }
        ArgType::Array => {
            obj.insert("type".to_string(), json!("array"));
            if let Some(max) = spec.max_items {
                obj.insert("maxItems".to_string(), json!(max));
            }
            if let Some(items) = &spec.items {
                obj.insert("items".to_string(), item_to_json_schema(items));
            }
        }
    }

    Value::Object(obj)
}

fn item_to_json_schema(item: &ItemSpec) -> Value {
    let mut obj = Map::new();
    match item.item_type {
        ArgType::Integer => {
            obj.insert("type".to_string(), json!("integer"));
            if let Some(min) = item.min {
                obj.insert("minimum".to_string(), json!(min));
            }
            if let Some(max) = item.max {
                obj.insert("maximum".to_string(), json!(max));
            }
        }
        ArgType::Enum => {
            obj.insert("type".to_string(), json!("string"));
            if let Some(vals) = &item.values {
                obj.insert("enum".to_string(), json!(vals));
            }
        }
        ArgType::String => {
            obj.insert("type".to_string(), json!("string"));
            if let Some(pat) = &item.pattern {
                obj.insert("pattern".to_string(), json!(pat));
            }
            if let Some(max) = item.max_len {
                obj.insert("maxLength".to_string(), json!(max));
            }
        }
        ArgType::Boolean | ArgType::Array => {}
    }
    Value::Object(obj)
}

fn format_arg_description(description: Option<&str>, default: Option<&Value>) -> Option<String> {
    let trimmed = description.map(str::trim).filter(|s| !s.is_empty());
    let Some(default_val) = default else {
        return description.map(str::to_string);
    };

    // Many LLM tool-calling harnesses (e.g. Gemini) strip JSON Schema `default` before the model sees it.
    let default_str = default_val.to_string();
    match trimmed {
        None => Some(format!("Default: {default_str}")),
        Some(desc) if mentions_default(desc) => Some(desc.to_string()),
        Some(desc) => Some(format!("{desc} (default: {default_str})")),
    }
}

fn mentions_default(desc: &str) -> bool {
    let lower = desc.to_ascii_lowercase();
    lower.contains("default:") || lower.contains("defaults to") || lower.contains("(default ")
}
