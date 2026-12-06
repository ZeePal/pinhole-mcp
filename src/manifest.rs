use crate::args::validate_arg_value;
use crate::security::{open_file_strictly_inside, validate_relative_path};
use anyhow::{bail, Context, Result};
use regex::Regex;
use serde::Deserialize;
use std::collections::{BTreeMap, BTreeSet};
use std::io::Read;
use std::path::{Path, PathBuf};

pub const MANIFEST_FILENAME: &str = "manifest.yaml";
pub const SUPPORTED_SCHEMA_VERSION: u32 = 1;

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Manifest {
    pub schema_version: u32,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub workspace: WorkspaceSpec,
    #[serde(default)]
    pub environment: EnvironmentSpec,
    #[serde(default)]
    pub tools: BTreeMap<String, ToolSpec>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkspaceSpec {
    #[serde(default = "default_true")]
    pub required: bool,
    #[serde(default)]
    pub allow_prefixes: Vec<String>,
}

impl Default for WorkspaceSpec {
    fn default() -> Self {
        Self {
            required: true,
            allow_prefixes: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum EnvDefault {
    #[default]
    Baseline,
    Clear,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EnvironmentSpec {
    #[serde(default)]
    pub default: EnvDefault,
    #[serde(default, alias = "pass-add")]
    pub pass_add: Vec<String>,
    #[serde(default, alias = "pass-remove")]
    pub pass_remove: Vec<String>,
    #[serde(default)]
    pub set: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ToolEnvironmentOverride {
    pub default: Option<EnvDefault>,
    #[serde(default, alias = "pass-add")]
    pub pass_add: Vec<String>,
    #[serde(default, alias = "pass-remove")]
    pub pass_remove: Vec<String>,
    #[serde(default)]
    pub set: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ToolSpec {
    pub description: String,
    pub script: String,
    #[serde(default = "default_timeout_seconds")]
    pub timeout_seconds: u64,
    #[serde(default)]
    pub confirm: bool,
    pub environment: Option<ToolEnvironmentOverride>,
    #[serde(default)]
    pub args: BTreeMap<String, ArgSpec>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ArgType {
    Enum,
    Boolean,
    Integer,
    String,
    Array,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ArgSpec {
    #[serde(rename = "type")]
    pub arg_type: ArgType,
    #[serde(default)]
    pub required: bool,
    pub default: Option<serde_json::Value>,
    pub description: Option<String>,
    pub flag: Option<String>,
    pub position: Option<usize>,
    pub values: Option<Vec<String>>,
    pub min: Option<i64>,
    pub max: Option<i64>,
    pub pattern: Option<String>,
    pub max_len: Option<usize>,
    #[serde(default)]
    pub allow_newlines: bool,
    #[serde(default)]
    pub allow_leading_dash: bool,
    pub items: Option<Box<ItemSpec>>,
    pub max_items: Option<usize>,
    #[serde(default)]
    pub repeat_flag: bool,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ItemSpec {
    #[serde(rename = "type")]
    pub item_type: ArgType,
    pub values: Option<Vec<String>>,
    pub min: Option<i64>,
    pub max: Option<i64>,
    pub pattern: Option<String>,
    pub max_len: Option<usize>,
    #[serde(default)]
    pub allow_newlines: bool,
    #[serde(default)]
    pub allow_leading_dash: bool,
}

/// A validated manifest paired with resolved script paths inside `profile_dir`.
#[derive(Debug, Clone)]
pub struct LoadedManifest {
    pub profile_dir: PathBuf,
    pub manifest: Manifest,
    pub script_paths: BTreeMap<String, PathBuf>,
}

fn default_true() -> bool {
    true
}

fn default_timeout_seconds() -> u64 {
    60
}

/// Loads and validates `manifest.yaml` and all referenced scripts under `profile_dir`.
/// Set `strict_perms = true` at runtime (`run`) and `false` when validating a repo `.pinhole` dir (`promote`).
pub fn load_and_validate_manifest(
    profile_dir: &Path,
    strict_perms: bool,
) -> Result<LoadedManifest> {
    let rel_manifest = Path::new(MANIFEST_FILENAME);
    let (mut file, _) = open_file_strictly_inside(profile_dir, rel_manifest, strict_perms)
        .with_context(|| format!("Failed to open {MANIFEST_FILENAME}"))?;

    let mut raw = String::new();
    file.read_to_string(&mut raw)
        .with_context(|| format!("Failed to read {MANIFEST_FILENAME}"))?;

    let manifest: Manifest = serde_yaml::from_str(&raw)
        .with_context(|| format!("Invalid YAML in {MANIFEST_FILENAME}"))?;

    validate_manifest_schema(&manifest)?;

    let mut script_paths = BTreeMap::new();
    for (tool_name, tool) in &manifest.tools {
        let rel = validate_relative_path(&tool.script)
            .with_context(|| format!("Tool '{tool_name}' has invalid script path"))?;
        let (_, canonical) = open_file_strictly_inside(profile_dir, &rel, strict_perms)
            .with_context(|| {
                format!(
                    "Tool '{tool_name}' script '{}' failed security checks",
                    tool.script
                )
            })?;
        script_paths.insert(tool_name.clone(), canonical);
    }

    Ok(LoadedManifest {
        profile_dir: profile_dir.to_path_buf(),
        manifest,
        script_paths,
    })
}

/// Validates manifest schema invariants independent of the filesystem.
pub fn validate_manifest_schema(manifest: &Manifest) -> Result<()> {
    if manifest.schema_version != SUPPORTED_SCHEMA_VERSION {
        bail!(
            "Unsupported manifest schema_version {}; expected {SUPPORTED_SCHEMA_VERSION}",
            manifest.schema_version
        );
    }

    for (tool_name, tool) in &manifest.tools {
        validate_tool_spec(tool_name, tool)
            .with_context(|| format!("Invalid definition for tool '{tool_name}'"))?;
    }
    Ok(())
}

fn validate_tool_spec(tool_name: &str, tool: &ToolSpec) -> Result<()> {
    if tool_name.is_empty()
        || !tool_name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
    {
        bail!("Tool name '{tool_name}' must match ^[a-zA-Z0-9_-]+$");
    }
    if tool.description.trim().is_empty() {
        bail!("Tool description must not be empty");
    }
    if tool.timeout_seconds == 0 {
        bail!("timeout_seconds must be > 0");
    }
    validate_relative_path(&tool.script)?;

    let mut used_positions = BTreeSet::new();
    for (arg_name, arg) in &tool.args {
        validate_arg_spec(arg_name, arg, &mut used_positions)
            .with_context(|| format!("Invalid arg '{arg_name}'"))?;
    }
    Ok(())
}

fn validate_arg_spec(
    arg_name: &str,
    arg: &ArgSpec,
    used_positions: &mut BTreeSet<usize>,
) -> Result<()> {
    if arg_name.is_empty() || arg_name.contains('\0') {
        bail!("Argument name must be non-empty and contain no NUL bytes");
    }
    validate_arg_mapping(arg, used_positions)?;
    validate_arg_type_fields(arg)?;

    if let Some(default_val) = &arg.default {
        validate_arg_value(arg_name, arg, default_val)
            .context("Default value does not satisfy argument schema")?;
    }
    Ok(())
}

fn validate_arg_mapping(arg: &ArgSpec, used_positions: &mut BTreeSet<usize>) -> Result<()> {
    match (&arg.flag, arg.position) {
        (Some(flag), None) => {
            if flag.is_empty() || flag.chars().any(|c| c.is_whitespace() || c == '\0') {
                bail!("flag '{flag}' must be non-empty without whitespace or NUL bytes");
            }
        }
        (None, Some(pos)) => {
            if arg.arg_type == ArgType::Boolean {
                bail!("boolean arguments must use `flag`, not `position`");
            }
            if !used_positions.insert(pos) {
                bail!("Duplicate positional index {pos}");
            }
        }
        (Some(_), Some(_)) => bail!("Argument cannot specify both `flag` and `position`"),
        (None, None) => bail!("Argument must specify either `flag` or `position`"),
    }
    Ok(())
}

fn validate_arg_type_fields(arg: &ArgSpec) -> Result<()> {
    match arg.arg_type {
        ArgType::Enum => validate_enum_values(arg.values.as_deref()),
        ArgType::Boolean => Ok(()),
        ArgType::Integer => validate_int_bounds(arg.min, arg.max),
        ArgType::String => validate_string_constraints(arg.pattern.as_deref(), arg.max_len),
        ArgType::Array => {
            let max_items = arg
                .max_items
                .filter(|&n| n > 0)
                .context("type: array requires max_items > 0")?;
            let _ = max_items;
            let items = arg
                .items
                .as_deref()
                .context("type: array requires `items` specification")?;
            validate_item_spec(items)
        }
    }
}

fn validate_item_spec(item: &ItemSpec) -> Result<()> {
    match item.item_type {
        ArgType::Array => bail!("Nested arrays are not supported"),
        ArgType::Boolean => bail!("Boolean array items are not supported"),
        ArgType::Enum => validate_enum_values(item.values.as_deref()),
        ArgType::Integer => validate_int_bounds(item.min, item.max),
        ArgType::String => validate_string_constraints(item.pattern.as_deref(), item.max_len),
    }
}

fn validate_enum_values(values: Option<&[String]>) -> Result<()> {
    let vals = values.context("type: enum requires `values`")?;
    if vals.is_empty() {
        bail!("type: enum `values` must not be empty");
    }
    for v in vals {
        if v.contains('\0') {
            bail!("enum value must not contain NUL bytes");
        }
    }
    Ok(())
}

fn validate_int_bounds(min: Option<i64>, max: Option<i64>) -> Result<()> {
    if let (Some(lo), Some(hi)) = (min, max) {
        if lo > hi {
            bail!("integer min ({lo}) must be <= max ({hi})");
        }
    }
    Ok(())
}

fn validate_string_constraints(pattern: Option<&str>, max_len: Option<usize>) -> Result<()> {
    let pat = pattern.context("type: string requires `pattern` (regex)")?;
    Regex::new(pat).with_context(|| format!("Invalid regex pattern '{pat}'"))?;
    let max = max_len.context("type: string requires `max_len`")?;
    if max == 0 {
        bail!("type: string `max_len` must be > 0");
    }
    Ok(())
}
