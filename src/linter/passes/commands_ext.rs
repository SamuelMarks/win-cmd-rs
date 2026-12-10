//! `FOR /F` option/quoting hazards, forward-slash built-in switch misparses, `START /B` `stdin`
//! deadlock checks, and `MKDIR` / `MKLINK` / `PATH` idempotency rules (`CMD4011`–`CMD4016`).

use alloc::borrow::ToOwned;
use alloc::format;
use alloc::vec::Vec;

use crate::linter::passes::expansion_ext::ExistGuardScope;
use crate::linter::rules::{Diagnostic, RuleId, Severity, SuggestedFix};
use crate::parser::ast::{ForFOptions, ForStatement, ForVariant, SimpleCommand};
use crate::span::Span;

/// Checks `CMD4011` and `CMD4012` on a `FOR /F` [`ForStatement`].
///
/// # Arguments
/// * `for_stmt` - [`ForStatement`] AST node.
/// * `script_text` - Full script source text.
/// * `diags` - Destination diagnostic buffer.
pub fn check_for_f_extended_rules(
    for_stmt: &ForStatement,
    script_text: &str,
    diags: &mut Vec<Diagnostic>,
) {
    let ForVariant::ParsedLines(ref opts) = for_stmt.variant else {
        return;
    };

    let header_slice = script_text
        .get(for_stmt.span.start.0..for_stmt.variable_span.start.0)
        .unwrap_or("");
    if has_non_trailing_space_in_for_f_delims(header_slice) {
        diags.push(Diagnostic {
            rule_id: RuleId::new("CMD4011"),
            severity: Severity::Warning,
            message: r"`FOR /F` `delims=` option contains a non-trailing space that `cmd.exe` drops or misparses.".to_owned(),
            primary_span: for_stmt.span,
            help: Some(
                r#"Place `delims= ` at the very end of the quoted options string right before `"` (e.g., `"tokens=1,2 delims= "`)."#
                    .to_owned(),
            ),
            fix: None,
        });
    }

    check_for_f_cmd_c_outer_quote_stripping(for_stmt, opts, diags);
}

/// Checks whether a `FOR /F` header before `%%I` contains a quoted `"..."` options string where
/// `delims=` has a space followed by additional characters before the closing `"`.
///
/// # Arguments
/// * `header_slice` - Raw `FOR /F ...` source slice prior to the loop variable token.
///
/// # Returns
/// `true` if `delims=` contains a non-trailing space hazard.
#[must_use]
fn has_non_trailing_space_in_for_f_delims(header_slice: &str) -> bool {
    let Some((_, after_first_q)) = header_slice.split_once('"') else {
        return false;
    };
    let opts_inner = after_first_q.split('"').next().unwrap_or("");
    let lower = opts_inner.to_ascii_lowercase();
    let Some(delims_idx) = lower.find("delims=") else {
        return false;
    };
    let after_delims = opts_inner.get(delims_idx.saturating_add(7)..).unwrap_or("");
    if let Some(after_leading_sp) = after_delims.strip_prefix(' ') {
        return !after_leading_sp.is_empty();
    }
    let Some((_, after_sp)) = after_delims.split_once(' ') else {
        return false;
    };
    let rest = after_sp.trim_start();
    !rest.is_empty() && !starts_with_for_f_option_keyword(rest)
}

/// Checks whether `rest` starts with a recognized `FOR /F` option keyword (`tokens=`, `eol=`, `skip=`, `usebackq`).
///
/// # Arguments
/// * `rest` - Trimmed substring following a space inside `FOR /F "..."`.
///
/// # Returns
/// `true` if `rest` begins a new `FOR /F` option clause.
#[must_use]
fn starts_with_for_f_option_keyword(rest: &str) -> bool {
    let lower = rest.to_ascii_lowercase();
    lower.starts_with("tokens=")
        || lower.starts_with("eol=")
        || lower.starts_with("skip=")
        || lower.starts_with("usebackq")
}

/// Checks `CMD4012`: flags `FOR /F` command sets `IN ('"prog" ... "arg"')` or ``IN (`"prog" ... "arg"`)``
/// where `cmd.exe /c` Rule 2 strips the first and last `"` characters.
///
/// # Arguments
/// * `for_stmt` - [`ForStatement`] AST node.
/// * `opts` - Parsed [`ForFOptions`].
/// * `diags` - Destination diagnostic buffer.
fn check_for_f_cmd_c_outer_quote_stripping(
    for_stmt: &ForStatement,
    opts: &ForFOptions,
    diags: &mut Vec<Diagnostic>,
) {
    let trimmed = for_stmt.in_set_raw.trim();
    let delim = if opts.use_backq { '`' } else { '\'' };
    let Some(inner_raw) = trimmed
        .strip_prefix(delim)
        .and_then(|s| s.strip_suffix(delim))
    else {
        return;
    };
    let inner = inner_raw.trim();
    let quote_count = inner.bytes().filter(|&b| b == b'"').count();
    if inner.starts_with('"')
        && inner.ends_with('"')
        && !inner.starts_with("\"\"")
        && quote_count > 2
    {
        diags.push(Diagnostic {
            rule_id: RuleId::new("CMD4012"),
            severity: Severity::Error,
            message: format!(
                "`FOR /F` command `{trimmed}` starts and ends with `\"` and has {quote_count} quotes; `cmd.exe /c` strips the outer quotes and breaks the command."
            ),
            primary_span: for_stmt.in_set_span,
            help: Some(format!(
                "Wrap the command inside an extra pair of double quotes: `({delim}\"{inner}\"{delim})`."
            )),
            fix: Some(SuggestedFix {
                description: "Wrap `FOR /F` command in protective outer quotes".to_owned(),
                span: for_stmt.in_set_span,
                replacement: format!("({delim}\"{inner}\"{delim})"),
            }),
        });
    }
}

/// Checks `CMD4013`: flags forward slashes `/` inside path arguments to `cmd.exe` file/directory
/// built-ins (`COPY`, `MOVE`, `DEL`, `ERASE`, `REN`, `RENAME`, `RD`, `RMDIR`, `MD`, `MKDIR`,
/// `TYPE`, `DIR`) and `FINDSTR`.
///
/// # Arguments
/// * `simple` - [`SimpleCommand`] AST node.
/// * `prog_upper` - Uppercase program name.
/// * `diags` - Destination diagnostic buffer.
pub fn check_forward_slash_in_builtin_paths(
    simple: &SimpleCommand,
    prog_upper: &str,
    diags: &mut Vec<Diagnostic>,
) {
    let is_target_cmd = matches!(
        prog_upper,
        "COPY"
            | "MOVE"
            | "DEL"
            | "ERASE"
            | "REN"
            | "RENAME"
            | "RD"
            | "RMDIR"
            | "MD"
            | "MKDIR"
            | "TYPE"
            | "DIR"
            | "FINDSTR"
    );
    if !is_target_cmd {
        return;
    }

    let skip_count =
        usize::from(prog_upper == "FINDSTR" && !findstr_has_explicit_pattern_switch(simple));

    for arg in simple
        .arguments
        .iter()
        .filter(|a| !a.unquoted().starts_with('/'))
        .skip(skip_count)
    {
        if has_forward_slash_outside_var_modifiers(&arg.text) {
            diags.push(Diagnostic {
                rule_id: RuleId::new("CMD4013"),
                severity: Severity::Warning,
                message: format!(
                    "Forward slash `/` in `{}` path operand `{prog_upper}` is misparsed as an option switch by `cmd.exe`.",
                    arg.text
                ),
                primary_span: arg.span,
                help: Some(
                    r"Use Windows backslashes `\` in path operands (e.g., `!VAR:/=\!`)."
                        .to_owned(),
                ),
                fix: None,
            });
        }
    }
}

/// Checks whether a `FINDSTR` invocation specifies its search pattern via `/C:...` or `/G:...`
/// (meaning every non-switch positional argument is a target file path).
///
/// # Arguments
/// * `simple` - `FINDSTR` [`SimpleCommand`].
///
/// # Returns
/// `true` if `/C:` or `/G:` is present among arguments.
#[must_use]
fn findstr_has_explicit_pattern_switch(simple: &SimpleCommand) -> bool {
    simple.arguments.iter().any(|a| {
        let upper = a.unquoted().to_ascii_uppercase();
        upper.starts_with("/C:") || upper.starts_with("/G:")
    })
}

/// Checks whether `text` contains a forward slash `/` outside `%...%` and `!...!` variable
/// expansion tokens (so `%VAR:/=\%` normalization expressions are not falsely flagged).
///
/// # Arguments
/// * `text` - Raw argument token text.
///
/// # Returns
/// `true` if a literal `/` appears outside `%...%` / `!...!`.
#[must_use]
fn has_forward_slash_outside_var_modifiers(text: &str) -> bool {
    let bytes = text.as_bytes();
    let mut idx = 0usize;
    while let Some(&b) = bytes.get(idx) {
        if matches!(b, b'%' | b'!')
            && let Some(rel_end) = bytes
                .get(idx.saturating_add(1)..)
                .and_then(|tail| tail.iter().position(|&c| c == b))
        {
            idx = idx.saturating_add(rel_end).saturating_add(2);
            continue;
        }
        if b == b'/' {
            return true;
        }
        idx = idx.saturating_add(1);
    }
    false
}

/// Checks `CMD4014`: flags `START /B` commands lacking an explicit `<NUL` (or handle-0) `stdin` redirection.
///
/// # Arguments
/// * `simple` - `START` [`SimpleCommand`] AST node.
/// * `script_text` - Full script source text.
/// * `diags` - Destination diagnostic buffer.
pub fn check_start_b_missing_stdin_nul(
    simple: &SimpleCommand,
    script_text: &str,
    diags: &mut Vec<Diagnostic>,
) {
    let has_b_switch = simple
        .arguments
        .iter()
        .any(|a| a.unquoted().eq_ignore_ascii_case("/B"));
    if !has_b_switch {
        return;
    }
    let has_stdin_redir = simple
        .redirections
        .iter()
        .any(|r| r.source_handle.index() == 0);
    if !has_stdin_redir {
        let raw_cmd = script_text
            .get(simple.span.start.0..simple.span.end.0)
            .unwrap_or("START /B");
        diags.push(Diagnostic {
            rule_id: RuleId::new("CMD4014"),
            severity: Severity::Info,
            message: "`START /B` without `<NUL` inherits parent `stdin`, which can deadlock background workers.".to_owned(),
            primary_span: simple.span,
            help: Some("Redirect standard input from `NUL`: append ` <NUL`.".to_owned()),
            fix: Some(SuggestedFix {
                description: "Append `<NUL` to `START /B` command".to_owned(),
                span: simple.span,
                replacement: format!("{raw_cmd} <NUL"),
            }),
        });
    }
}

/// Checks `CMD4015`: flags unguarded `MD` / `MKDIR` (lacking `IF [NOT] EXIST` or `2>NUL`) and
/// `IF NOT EXIST ... MKLINK /J` (or `/D`) dangling-junction hazards.
///
/// # Arguments
/// * `simple` - [`SimpleCommand`] AST node.
/// * `prog_upper` - Uppercase command name.
/// * `exist_guard` - Enclosing [`ExistGuardScope`].
/// * `diags` - Destination diagnostic buffer.
pub fn check_mkdir_and_mklink_idempotency(
    simple: &SimpleCommand,
    prog_upper: &str,
    exist_guard: ExistGuardScope,
    diags: &mut Vec<Diagnostic>,
) {
    if matches!(prog_upper, "MD" | "MKDIR") {
        let has_stderr_redir = simple
            .redirections
            .iter()
            .any(|r| r.source_handle.index() == 2);
        if exist_guard == ExistGuardScope::Unguarded && !has_stderr_redir {
            diags.push(Diagnostic {
                rule_id: RuleId::new("CMD4015"),
                severity: Severity::Info,
                message: format!(
                    "Unguarded `{prog_upper}` fails with `ERRORLEVEL 1` if the target directory already exists."
                ),
                primary_span: simple.span,
                help: Some(format!(
                    r#"Guard with `IF NOT EXIST "dir" {prog_upper} "dir"` or suppress stderr via `2>NUL`."#
                )),
                fix: None,
            });
        }
    } else if prog_upper == "MKLINK"
        && exist_guard == ExistGuardScope::InsideIfNotExist
        && simple
            .arguments
            .iter()
            .any(|a| matches!(a.unquoted().to_ascii_uppercase().as_str(), "/J" | "/D"))
    {
        diags.push(Diagnostic {
            rule_id: RuleId::new("CMD4015"),
            severity: Severity::Info,
            message: "`IF NOT EXIST ... MKLINK /J` (or `/D`) is not idempotent: `IF EXIST` returns false for dangling junctions while `MKLINK` fails.".to_owned(),
            primary_span: simple.span,
            help: Some(r#"Remove any pre-existing junction/link with `RD "link" 2>NUL` before calling `MKLINK`."#.to_owned()),
            fix: None,
        });
    }
}

/// Checks `CMD4016`: flags unguarded top-level `SET "PATH=...;%PATH%"` mutations that duplicate
/// `PATH` entries on repeated execution.
///
/// # Arguments
/// * `var_upper` - Uppercase target variable name of `SET`.
/// * `raw_val` - Raw right-hand-side value assigned by `SET`.
/// * `set_span` - Bounding [`Span`] of the `SET` command.
/// * `if_branch_depth` - Nesting depth inside `IF` conditional branches (`0` when unguarded).
/// * `diags` - Destination diagnostic buffer.
pub fn check_unguarded_path_append(
    var_upper: &str,
    raw_val: &str,
    set_span: Span,
    if_branch_depth: usize,
    diags: &mut Vec<Diagnostic>,
) {
    if var_upper != "PATH" || if_branch_depth > 0 {
        return;
    }
    let trimmed_upper = raw_val.trim().to_ascii_uppercase();
    let embeds_path = trimmed_upper.contains("%PATH%") || trimmed_upper.contains("!PATH!");
    let is_pure_passthrough = matches!(trimmed_upper.as_str(), "%PATH%" | "!PATH!");
    if embeds_path && !is_pure_passthrough {
        diags.push(Diagnostic {
            rule_id: RuleId::new("CMD4016"),
            severity: Severity::Info,
            message: r#"Unguarded `SET "PATH=..."` appends or prepends to `PATH` unconditionally, duplicating entries on repeated runs."#.to_owned(),
            primary_span: set_span,
            help: Some(
                r"Check whether the directory is already present in `PATH` before mutating `PATH`."
                    .to_owned(),
            ),
            fix: None,
        });
    }
}
