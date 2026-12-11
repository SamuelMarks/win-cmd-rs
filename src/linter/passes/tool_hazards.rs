//! Built-in and external tool hazard detectors (`CMD4017`–`CMD4023`).
//!
//! Covers `FINDSTR`, `FOR /F` escapes, `awk -v`, `.tmp` atomic `MOVE`, `START /B` `%RANDOM%`,
//! unguarded `%TEMP%\`, and POSIX `sh -c "$(jq ...)"` `CRLF` pitfalls.

use alloc::borrow::ToOwned;
use alloc::collections::BTreeSet;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use crate::linter::passes::batch_hazards::{
    IfGuardBranch, expr_terminates, extract_if_guard_var, extract_program_stem_upper,
    if_condition_reads_errorlevel, sub_span,
};
use crate::linter::rules::{Diagnostic, RuleId, Severity, SuggestedFix};
use crate::parser::ast::{
    CommandExpr, ForStatement, ForVariant, IfStatement, ParsedScript, Redirection, RedirectionKind,
    SimpleCommand, Statement,
};
use crate::parser::modifiers::strip_set_outer_quotes;
use crate::span::Span;
use crate::types::{BS_CHAR, TAB_CHAR};

/// Whether a command is chained directly into an `&&` or `||` failure handler.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ChainCheckMode {
    /// Standalone command or `&` sequence without `&&`/`||` status handling.
    Unchecked,
    /// Left operand of `&&` or `||` where exit status is observed.
    Checked,
}

/// Mutable state tracked across `parsed` for `CMD4017`–`CMD4023`.
struct ToolHazardState<'a> {
    /// Full decoded script text.
    script_text: &'a str,
    /// Current `IF` branch nesting depth.
    if_depth: usize,
    /// Current `FOR /L` retry-loop nesting depth (`CMD4020`).
    for_l_depth: usize,
    /// Whether the active command's exit status is checked via `&&` or `||` (`CMD4020`).
    chain_check: ChainCheckMode,
    /// Uppercase `TEMP`/`TMP` variables known to be defined or guarded (`CMD4022`).
    guarded_temp_vars: BTreeSet<String>,
    /// Uppercase `.tmp` / staging file paths written by redirections (`CMD4020`).
    staged_tmp_files: BTreeSet<String>,
    /// Whether `START /B` or background batch worker spawning appears in the script (`CMD4021`).
    has_start_worker: bool,
    /// Spans of single-`%RANDOM%` / `!RANDOM!` temp-path constructions (`CMD4021`).
    single_random_spans: Vec<Span>,
    /// Destination diagnostic accumulator.
    diags: &'a mut Vec<Diagnostic>,
}

/// Runs built-in and external tool hazard rules (`CMD4017`–`CMD4023`) on `parsed`.
///
/// # Arguments
/// * `parsed` - Lowered [`ParsedScript`] AST.
/// * `script_text` - Full decoded script source text.
/// * `external_vars` - Uppercase variable names imported via `REM wincheck source-path=...`.
/// * `diags` - Destination diagnostic accumulator.
pub fn analyze_tool_hazards(
    parsed: &ParsedScript,
    script_text: &str,
    external_vars: &BTreeSet<String>,
    diags: &mut Vec<Diagnostic>,
) {
    let mut guarded_temp_vars = BTreeSet::new();
    for v in ["TEMP", "TMP"] {
        if external_vars.contains(v) {
            guarded_temp_vars.insert(v.to_owned());
        }
    }
    let mut state = ToolHazardState {
        script_text,
        if_depth: 0,
        for_l_depth: 0,
        chain_check: ChainCheckMode::Unchecked,
        guarded_temp_vars,
        staged_tmp_files: BTreeSet::new(),
        has_start_worker: false,
        single_random_spans: Vec::new(),
        diags,
    };
    check_tool_stmt_sequence(&parsed.statements, &mut state);
    if state.has_start_worker {
        for span in state.single_random_spans {
            state.diags.push(Diagnostic {
                rule_id: RuleId::new("CMD4021"),
                severity: Severity::Info,
                message: "Single `%RANDOM%` / `!RANDOM!` temporary path in a script using `START /B` collides when workers spawn within the same second.".to_owned(),
                primary_span: span,
                help: Some(
                    "Disambiguate concurrent temp paths with `%TIME%` centiseconds, a loop counter, or a worker ID alongside `%RANDOM%`."
                        .to_owned(),
                ),
                fix: None,
            });
        }
    }
}

/// Walks a sequence of statements checking per-statement tool hazards and `CMD4020` lookahead.
///
/// # Arguments
/// * `stmts` - Slice of [`Statement`]s.
/// * `state` - Mutable [`ToolHazardState`].
fn check_tool_stmt_sequence(stmts: &[Statement], state: &mut ToolHazardState<'_>) {
    for (idx, stmt) in stmts.iter().enumerate() {
        let Statement::Command(expr) = stmt else {
            continue;
        };
        let next_checks_err = stmts
            .get(idx.saturating_add(1)..)
            .unwrap_or(&[])
            .iter()
            .find_map(|s| match s {
                Statement::Empty(_) | Statement::Rem(_) => None,
                Statement::Command(CommandExpr::If(if_st)) => {
                    Some(if_condition_reads_errorlevel(&if_st.condition))
                }
                Statement::Label(_) | Statement::Command(_) => Some(false),
            })
            .unwrap_or(false);

        let prev_mode = state.chain_check;
        if next_checks_err {
            state.chain_check = ChainCheckMode::Checked;
        }
        check_tool_expr(expr, state);
        state.chain_check = prev_mode;
    }
}

/// Recursively evaluates a [`CommandExpr`] for `CMD4017`–`CMD4023`.
///
/// # Arguments
/// * `expr` - Command expression node.
/// * `state` - Mutable [`ToolHazardState`].
fn check_tool_expr(expr: &CommandExpr, state: &mut ToolHazardState<'_>) {
    match expr {
        CommandExpr::Simple(simple) => check_tool_simple_cmd(simple, state),
        CommandExpr::Block(blk) => {
            check_redirections(&blk.redirections, state);
            check_tool_stmt_sequence(&blk.body, state);
        }
        CommandExpr::If(if_stmt) => check_tool_if_stmt(if_stmt, state),
        CommandExpr::For(for_stmt) => check_tool_for_stmt(for_stmt, state),
        CommandExpr::And { left, right, .. } | CommandExpr::Or { left, right, .. } => {
            let prev = state.chain_check;
            state.chain_check = ChainCheckMode::Checked;
            check_tool_expr(left, state);
            state.chain_check = prev;
            check_tool_expr(right, state);
        }
        CommandExpr::Seq { left, right, .. } | CommandExpr::Pipe { left, right, .. } => {
            check_tool_expr(left, state);
            check_tool_expr(right, state);
        }
    }
}

/// Tracks `TEMP`/`TMP` `IF` guards across `then` and `else` branches (`CMD4022`).
///
/// # Arguments
/// * `if_stmt` - [`IfStatement`] AST node.
/// * `state` - Mutable [`ToolHazardState`].
fn check_tool_if_stmt(if_stmt: &IfStatement, state: &mut ToolHazardState<'_>) {
    let guard = extract_if_guard_var(if_stmt);
    let saved = state.guarded_temp_vars.clone();
    if let Some((ref v, IfGuardBranch::DefinedInThen)) = guard
        && matches!(v.as_str(), "TEMP" | "TMP")
    {
        state.guarded_temp_vars.insert(v.clone());
    }
    state.if_depth = state.if_depth.saturating_add(1);
    check_tool_expr(&if_stmt.then_branch, state);
    state.guarded_temp_vars.clone_from(&saved);
    if let Some(ref else_br) = if_stmt.else_branch {
        if let Some((ref v, IfGuardBranch::DefinedInElse)) = guard
            && matches!(v.as_str(), "TEMP" | "TMP")
        {
            state.guarded_temp_vars.insert(v.clone());
        }
        check_tool_expr(else_br, state);
        state.guarded_temp_vars = saved;
    }
    state.if_depth = state.if_depth.saturating_sub(1);

    if let Some((v, IfGuardBranch::DefinedInElse)) = guard
        && matches!(v.as_str(), "TEMP" | "TMP")
        && if_stmt.else_branch.is_none()
        && expr_terminates(&if_stmt.then_branch)
    {
        state.guarded_temp_vars.insert(v);
    }
}

/// Checks `CMD4018` (`for-f-backslash-escape-in-options`) and tracks `FOR /L` retry scope (`CMD4020`).
///
/// # Arguments
/// * `for_stmt` - [`ForStatement`] AST node.
/// * `state` - Mutable [`ToolHazardState`].
fn check_tool_for_stmt(for_stmt: &ForStatement, state: &mut ToolHazardState<'_>) {
    if matches!(for_stmt.variant, ForVariant::ParsedLines(_)) {
        check_for_f_backslash_escape_options(for_stmt, state.script_text, state.diags);
    }
    let is_numeric_loop = matches!(for_stmt.variant, ForVariant::NumericSequence);
    if is_numeric_loop {
        state.for_l_depth = state.for_l_depth.saturating_add(1);
    }
    check_tool_expr(&for_stmt.body, state);
    if is_numeric_loop {
        state.for_l_depth = state.for_l_depth.saturating_sub(1);
    }
}

/// Checks `CMD4018`: flags `\t`, `\n`, `\r`, or `\0` inside `FOR /F` `delims=` or `eol=` option strings.
///
/// # Arguments
/// * `for_stmt` - `FOR /F` [`ForStatement`] AST node.
/// * `script_text` - Full decoded script source text.
/// * `diags` - Destination diagnostic accumulator.
fn check_for_f_backslash_escape_options(
    for_stmt: &ForStatement,
    script_text: &str,
    diags: &mut Vec<Diagnostic>,
) {
    let header = script_text
        .get(for_stmt.span.start.0..for_stmt.variable_span.start.0)
        .unwrap_or("");
    let Some(open_q) = header.find('"') else {
        return;
    };
    let after_open = open_q.saturating_add(1);
    let opts_inner = header
        .get(after_open..)
        .and_then(|s| s.split('"').next())
        .unwrap_or("");
    let close_q = after_open.saturating_add(opts_inner.len());
    let lower = opts_inner.to_ascii_lowercase();
    let has_delim_or_eol = lower.contains("delims=") || lower.contains("eol=");
    let has_c_escape = [r"\t", r"\n", r"\r", r"\0"]
        .into_iter()
        .any(|esc| lower.contains(esc));
    if !has_delim_or_eol || !has_c_escape {
        return;
    }

    let opt_span = sub_span(for_stmt.span, open_q, close_q.saturating_add(1));
    let fix = build_clean_for_f_tab_escape_fix(opts_inner, opt_span);
    diags.push(Diagnostic {
        rule_id: RuleId::new("CMD4018"),
        severity: Severity::Error,
        message: format!(
            r#"C-style backslash escape in `FOR /F "{opts_inner}"` is not interpreted by `cmd.exe` and splits on literal `\` and escape letters."#
        ),
        primary_span: opt_span,
        help: Some(
            r"Omit `delims= \t` to use `FOR /F`'s default space-and-TAB delimiters, or use a literal delimiter character."
                .to_owned(),
        ),
        fix,
    });
}

/// Builds a [`SuggestedFix`] removing `delims=\t` / `delims= \t` C-escape clauses from `opts_inner`.
///
/// # Arguments
/// * `opts_inner` - Interior text of the `FOR /F "..."` option string.
/// * `opt_span` - [`Span`] of the quoted `"..."` option token.
///
/// # Returns
/// `Some(SuggestedFix)` when the invalid `\t` delimiter clause can be cleanly normalized.
#[must_use]
pub(super) fn build_clean_for_f_tab_escape_fix(
    opts_inner: &str,
    opt_span: Span,
) -> Option<SuggestedFix> {
    let lower = opts_inner.to_ascii_lowercase();
    let delims_pos = lower.find("delims=")?;
    let tail = lower.get(delims_pos.saturating_add(7)..).unwrap_or("");
    let only_space_and_tab_esc =
        !tail.is_empty() && tail.replace(r"\t", "").chars().all(|c| c == ' ');
    if !only_space_and_tab_esc {
        return None;
    }
    let prefix = opts_inner.get(..delims_pos).unwrap_or("").trim();
    let replacement = if prefix.is_empty() {
        r#""tokens=1""#.to_owned()
    } else {
        format!(r#""{prefix}""#)
    };
    Some(SuggestedFix {
        description: r"Remove C-style `\t` from `FOR /F` `delims=` (use native space+TAB defaults)"
            .to_owned(),
        span: opt_span,
        replacement,
    })
}

/// Inspects a [`SimpleCommand`] for `CMD4017`, `CMD4019`, `CMD4020`, `CMD4021`, `CMD4022`, and `CMD4023`.
///
/// # Arguments
/// * `simple` - [`SimpleCommand`] AST node.
/// * `state` - Mutable [`ToolHazardState`].
fn check_tool_simple_cmd(simple: &SimpleCommand, state: &mut ToolHazardState<'_>) {
    check_redirections(&simple.redirections, state);
    let stem = extract_program_stem_upper(&simple.program.text);

    match stem.as_str() {
        "SET" => check_tool_set_cmd(simple, state),
        "START" => {
            check_start_worker_spawn(simple, state);
            check_cmd_args_for_temp_and_random(simple, state);
        }
        "FINDSTR" => {
            check_findstr_unanchored_pattern(simple, state.diags);
            check_cmd_args_for_temp_and_random(simple, state);
        }
        "AWK" | "GAWK" | "MAWK" | "NAWK" => {
            check_awk_minus_v_hazards(simple, state.script_text, state.diags);
            check_cmd_args_for_temp_and_random(simple, state);
        }
        "MOVE" => {
            check_unchecked_atomic_tmp_move(simple, state);
            check_cmd_args_for_temp_and_random(simple, state);
        }
        "SH" | "BASH" | "DASH" | "ASH" | "ZSH" => {
            check_posix_shell_crlf_bridge(simple, state.diags);
            check_cmd_args_for_temp_and_random(simple, state);
        }
        "ECHO" | "REM" => {}
        _ => {
            check_cmd_args_for_temp_and_random(simple, state);
        }
    }
}

/// Inspects redirection targets for `.tmp` staging writes (`CMD4020`), `%RANDOM%` (`CMD4021`), and `%TEMP%\` (`CMD4022`).
///
/// # Arguments
/// * `redirs` - Slice of [`Redirection`]s.
/// * `state` - Mutable [`ToolHazardState`].
fn check_redirections(redirs: &[Redirection], state: &mut ToolHazardState<'_>) {
    for redir in redirs {
        match &redir.kind {
            RedirectionKind::WriteTruncate(target) | RedirectionKind::WriteAppend(target) => {
                let unq = target.unquoted();
                let upper = unq.to_ascii_uppercase();
                if has_staging_temp_extension(&upper) {
                    state.staged_tmp_files.insert(upper);
                }
                check_text_for_temp_and_random(unq, target.span, state);
            }
            RedirectionKind::ReadFromFile(target) => {
                check_text_for_temp_and_random(target.unquoted(), target.span, state);
            }
            RedirectionKind::DuplicateOutput(_) | RedirectionKind::DuplicateInput(_) => {}
        }
    }
}

/// Updates `TEMP`/`TMP` definiteness and scans `SET` RHS values for `%TEMP%\` and `%RANDOM%`.
///
/// # Arguments
/// * `simple` - `SET` [`SimpleCommand`].
/// * `state` - Mutable [`ToolHazardState`].
fn check_tool_set_cmd(simple: &SimpleCommand, state: &mut ToolHazardState<'_>) {
    let trimmed = simple.raw_tail.trim_start();
    let unquoted = strip_set_outer_quotes(trimmed);
    let Some((lhs, rhs)) = unquoted.split_once('=') else {
        return;
    };
    let var_upper = lhs.trim().to_ascii_uppercase();
    let val_trimmed = rhs.trim();
    check_text_for_temp_and_random(val_trimmed, simple.raw_tail_span, state);

    if matches!(var_upper.as_str(), "TEMP" | "TMP") {
        if val_trimmed.is_empty() {
            state.guarded_temp_vars.remove(&var_upper);
        } else if state.if_depth == 0 {
            state.guarded_temp_vars.insert(var_upper);
        }
    }
}

/// Scans arguments of `simple` for unguarded `%TEMP%\` (`CMD4022`) and single `%RANDOM%` paths (`CMD4021`).
///
/// # Arguments
/// * `simple` - [`SimpleCommand`] AST node.
/// * `state` - Mutable [`ToolHazardState`].
fn check_cmd_args_for_temp_and_random(simple: &SimpleCommand, state: &mut ToolHazardState<'_>) {
    for arg in &simple.arguments {
        check_text_for_temp_and_random(arg.unquoted(), arg.span, state);
    }
}

/// Checks `text` for unguarded `%TEMP%\` / `%TMP%\` prefixes (`CMD4022`) and single `%RANDOM%` temp paths (`CMD4021`).
///
/// # Arguments
/// * `text` - Unquoted path or value string.
/// * `span` - Source [`Span`] of `text`.
/// * `state` - Mutable [`ToolHazardState`].
fn check_text_for_temp_and_random(text: &str, span: Span, state: &mut ToolHazardState<'_>) {
    let upper = text.trim_matches('"').to_ascii_uppercase();
    for (var_name, prefixes) in [
        ("TEMP", ["%TEMP%\\", "!TEMP!\\", "%TEMP%/", "!TEMP!/"]),
        ("TMP", ["%TMP%\\", "!TMP!\\", "%TMP%/", "!TMP!/"]),
    ] {
        if prefixes.into_iter().any(|p| upper.starts_with(p))
            && !state.guarded_temp_vars.contains(var_name)
        {
            state.diags.push(Diagnostic {
                rule_id: RuleId::new("CMD4022"),
                severity: Severity::Warning,
                message: format!(
                    "Path `{text}` expands `{var_name}` without verifying `{var_name}` is defined; unset `{var_name}` resolves to drive root `\\...`."
                ),
                primary_span: span,
                help: Some(format!(
                    r#"Guard or initialize `IF NOT DEFINED {var_name} SET "{var_name}=..."` before using `%{var_name}%\...`."#
                )),
                fix: None,
            });
        }
    }

    let random_hits = upper
        .matches("%RANDOM%")
        .count()
        .saturating_add(upper.matches("!RANDOM!").count());
    let looks_like_temp_path = upper.contains([BS_CHAR, '/'])
        || [".TMP", ".TEMP", ".LOG"]
            .into_iter()
            .any(|ext| upper.contains(ext));
    let has_disambiguator = upper.contains("TIME")
        || upper.contains("%%")
        || ["%1", "%2", "%3", "%~1", "%~2", "%~3"]
            .into_iter()
            .any(|p| upper.contains(p));
    if random_hits == 1 && looks_like_temp_path && !has_disambiguator {
        state.single_random_spans.push(span);
    }
}

/// Marks `state.has_start_worker = true` when `START` uses `/B` or spawns a batch/cmd worker (`CMD4021`).
///
/// # Arguments
/// * `simple` - `START` [`SimpleCommand`].
/// * `state` - Mutable [`ToolHazardState`].
fn check_start_worker_spawn(simple: &SimpleCommand, state: &mut ToolHazardState<'_>) {
    let spawns_bg = simple.arguments.iter().any(|a| {
        let low = a.unquoted().to_ascii_lowercase();
        matches!(low.as_str(), "/b" | "cmd" | "cmd.exe")
            || [".cmd", ".bat"].into_iter().any(|ext| low.ends_with(ext))
    });
    if spawns_bg {
        state.has_start_worker = true;
    }
}

/// Checks `CMD4017`: flags `FINDSTR` patterns without `/C:` or `/G:` that contain spaces or `%VAR%` / `!VAR!`.
///
/// # Arguments
/// * `simple` - `FINDSTR` [`SimpleCommand`].
/// * `diags` - Destination diagnostic accumulator.
fn check_findstr_unanchored_pattern(simple: &SimpleCommand, diags: &mut Vec<Diagnostic>) {
    let has_c_or_g = simple.arguments.iter().any(|a| {
        let up = a.unquoted().to_ascii_uppercase();
        up.starts_with("/C:") || up.starts_with("/G:")
    });
    if has_c_or_g {
        return;
    }
    let has_r = simple
        .arguments
        .iter()
        .any(|a| a.unquoted().eq_ignore_ascii_case("/R"));
    let Some(pat_arg) = simple
        .arguments
        .iter()
        .find(|a| !a.unquoted().starts_with('/'))
    else {
        return;
    };
    let unq = pat_arg.unquoted();
    if unq.contains([' ', TAB_CHAR]) || pat_arg.text.contains(['%', '!']) {
        let fix = (!has_r && pat_arg.quoted).then(|| SuggestedFix {
            description: "Prefix `FINDSTR` pattern with `/C:` for literal space-safe matching"
                .to_owned(),
            span: pat_arg.span,
            replacement: format!("/C:{}", pat_arg.text),
        });
        diags.push(Diagnostic {
            rule_id: RuleId::new("CMD4017"),
            severity: Severity::Warning,
            message: format!(
                "`FINDSTR` pattern `{}` without `/C:` splits on spaces into disjunctive `OR` search terms.",
                pat_arg.text
            ),
            primary_span: pat_arg.span,
            help: Some(format!(
                "Use `/C:{}` so spaces inside the pattern or expanded variable are matched literally.",
                pat_arg.text
            )),
            fix,
        });
    }
}

/// Checks `CMD4019`: flags `awk`/`gawk` `-v name=val` reserved built-in names (`exp`, `log`, ...)
/// and unnormalized Windows backslash path variables.
///
/// # Arguments
/// * `simple` - `awk` / `gawk` [`SimpleCommand`].
/// * `script_text` - Full decoded script source text.
/// * `diags` - Destination diagnostic accumulator.
fn check_awk_minus_v_hazards(
    simple: &SimpleCommand,
    script_text: &str,
    diags: &mut Vec<Diagnostic>,
) {
    let raw_cmd = script_text
        .get(simple.span.start.0..simple.span.end.0)
        .unwrap_or(&simple.raw_tail);
    let tokens = split_awk_tokens(&simple.raw_tail);
    let mut idx = 0usize;
    while let Some(tok) = tokens.get(idx) {
        let clean = tok.trim_matches('"');
        let kv_opt = if clean == "-v" {
            idx = idx.saturating_add(1);
            tokens.get(idx).map(|s| s.trim_matches('"'))
        } else {
            clean.strip_prefix("-v").filter(|rest| rest.contains('='))
        };
        if let Some(kv) = kv_opt
            && let Some((raw_k, raw_v)) = kv.split_once('=')
        {
            let key = raw_k.trim_matches('"').trim();
            let val = raw_v.trim_matches('"');
            if is_gawk_reserved_builtin(key) {
                diags.push(Diagnostic {
                    rule_id: RuleId::new("CMD4019"),
                    severity: Severity::Warning,
                    message: format!(
                        "`gawk` rejects `-v {key}=...` because `{key}` is a reserved built-in function name."
                    ),
                    primary_span: simple.span,
                    help: Some(format!(
                        "Rename the AWK variable (e.g., `-v {key}_val=...`) so it does not collide with `{key}()`."
                    )),
                    fix: None,
                });
            } else if let Some((raw_var_tok, norm_tok)) = find_unnormalized_awk_path_var(val) {
                let fix = (raw_cmd.matches(&raw_var_tok).count() == 1).then(|| SuggestedFix {
                    description: format!(
                        "Normalize Windows backslashes via `{norm_tok}` for `awk -v`"
                    ),
                    span: simple.span,
                    replacement: raw_cmd.replacen(&raw_var_tok, &norm_tok, 1),
                });
                diags.push(Diagnostic {
                    rule_id: RuleId::new("CMD4019"),
                    severity: Severity::Warning,
                    message: format!(
                        r"`awk -v {key}={val}` passes unnormalized Windows backslashes (`\t`, `\n`, trailing `\`), which `awk` interprets as C escapes."
                    ),
                    primary_span: simple.span,
                    help: Some(format!(
                        r#"Normalize backslashes to forward slashes (`{norm_tok}`) or read `ENVIRON["{}"]` inside AWK."#,
                        key.to_ascii_uppercase()
                    )),
                    fix,
                });
            }
        }
        idx = idx.saturating_add(1);
    }
}

/// Splits an `awk` command tail on whitespace outside `"..."` quotes while keeping `key="val"` together.
///
/// # Arguments
/// * `tail` - Raw `SimpleCommand.raw_tail` string.
///
/// # Returns
/// Whitespace-separated argument strings.
#[must_use]
fn split_awk_tokens(tail: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut in_q = false;
    for ch in tail.chars() {
        if ch == '"' {
            in_q = !in_q;
            cur.push(ch);
        } else if ch.is_ascii_whitespace() && !in_q {
            if !cur.is_empty() {
                out.push(core::mem::take(&mut cur));
            }
        } else {
            cur.push(ch);
        }
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

/// Checks whether `name` is a reserved `gawk` built-in function identifier rejected by `gawk -v`.
///
/// # Arguments
/// * `name` - Candidate AWK `-v` variable identifier.
///
/// # Returns
/// `true` if `gawk` forbids `-v <name>=...`.
#[must_use]
fn is_gawk_reserved_builtin(name: &str) -> bool {
    matches!(
        name,
        "and"
            | "atan2"
            | "close"
            | "compl"
            | "cos"
            | "exp"
            | "fflush"
            | "gsub"
            | "index"
            | "int"
            | "length"
            | "log"
            | "lshift"
            | "match"
            | "mktime"
            | "or"
            | "rand"
            | "rshift"
            | "sin"
            | "split"
            | "sprintf"
            | "sqrt"
            | "srand"
            | "strftime"
            | "strtonum"
            | "sub"
            | "substr"
            | "system"
            | "systime"
            | "tolower"
            | "toupper"
            | "xor"
    )
}

/// Finds an unnormalized Windows path variable expansion inside `val` (`%...DIR%`, `!...PATH!`, `%~dp0`),
/// returning `(original_token, normalized_suggestion)`.
///
/// # Arguments
/// * `val` - Right-hand-side value of `-v key=val`.
///
/// # Returns
/// `Some((orig_token, slash_normalized_token))` if a path expansion lacks `:\=/`.
#[must_use]
pub(super) fn find_unnormalized_awk_path_var(val: &str) -> Option<(String, String)> {
    let lower = val.to_ascii_lowercase();
    for tilde in ["%~dp0", "%~f0", "%~dp1", "%~f1"] {
        if lower.contains(tilde) {
            return Some((tilde.to_owned(), String::from("!VAR:\\=/!")));
        }
    }
    for delim in ['!', '%'] {
        let bytes = val.as_bytes();
        let mut i = 0usize;
        while let Some(&b) = bytes.get(i) {
            if char::from(b) == delim
                && let Some(rel_end) = bytes
                    .get(i.saturating_add(1)..)
                    .and_then(|s| s.iter().position(|&c| char::from(c) == delim))
                && rel_end > 0
            {
                let close = i.saturating_add(1).saturating_add(rel_end);
                let inner = val.get(i.saturating_add(1)..close).unwrap_or("");
                if !inner.contains(':')
                    && inner.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
                    && is_likely_win_path_var_name(&inner.to_ascii_uppercase())
                {
                    let orig = format!("{delim}{inner}{delim}");
                    let norm = format!(r"{delim}{inner}:\=/{delim}");
                    return Some((orig, norm));
                }
                i = close.saturating_add(1);
                continue;
            }
            i = i.saturating_add(1);
        }
    }
    None
}

/// Heuristic identifying environment variable names that hold Windows filesystem paths.
///
/// # Arguments
/// * `upper` - Uppercase variable identifier.
///
/// # Returns
/// `true` if `upper` conventionally holds a directory or file path.
#[must_use]
fn is_likely_win_path_var_name(upper: &str) -> bool {
    matches!(
        upper,
        "CD" | "TEMP"
            | "TMP"
            | "USERPROFILE"
            | "APPDATA"
            | "LOCALAPPDATA"
            | "SYSTEMROOT"
            | "WINDIR"
    ) || ["DIR", "ROOT", "PATH", "HOME", "PREFIX", "FILE"]
        .into_iter()
        .any(|suf| upper.ends_with(suf))
}

/// Checks `CMD4020`: flags unchecked `MOVE` commands promoting `.tmp` staging files outside retry/error guards.
///
/// # Arguments
/// * `simple` - `MOVE` [`SimpleCommand`].
/// * `state` - Mutable [`ToolHazardState`].
fn check_unchecked_atomic_tmp_move(simple: &SimpleCommand, state: &mut ToolHazardState<'_>) {
    if state.chain_check == ChainCheckMode::Checked || state.for_l_depth > 0 {
        return;
    }
    let Some(src_arg) = simple
        .arguments
        .iter()
        .find(|a| !a.unquoted().starts_with('/'))
    else {
        return;
    };
    let src_upper = src_arg.unquoted().to_ascii_uppercase();
    if state.staged_tmp_files.contains(&src_upper) || has_staging_temp_extension(&src_upper) {
        state.diags.push(Diagnostic {
            rule_id: RuleId::new("CMD4020"),
            severity: Severity::Info,
            message: format!(
                "Unchecked `MOVE` from staging file `{}` can fail transiently with `Access is denied.` under Windows file scanners.",
                src_arg.text
            ),
            primary_span: simple.span,
            help: Some(
                "Check `MOVE` exit status (`MOVE /Y ... || ...`) or wrap atomic staging moves in a short `FOR /L` retry loop."
                    .to_owned(),
            ),
            fix: None,
        });
    }
}

/// Checks whether `upper_path` ends with a temporary staging extension (`.TMP`, `.TEMP`, `.STAGING`, `.NEW`, `.PART`).
///
/// # Arguments
/// * `upper_path` - Uppercase unquoted file path.
///
/// # Returns
/// `true` if `upper_path` has a staging suffix.
#[must_use]
fn has_staging_temp_extension(upper_path: &str) -> bool {
    [".TMP", ".TEMP", ".STAGING", ".NEW", ".PART"]
        .into_iter()
        .any(|ext| upper_path.ends_with(ext))
}

/// Checks `CMD4023`: flags POSIX shell `-c "..."` invocations capturing `$(jq ...)` without stripping `\r`.
///
/// # Arguments
/// * `simple` - `sh`/`bash`/`dash` [`SimpleCommand`].
/// * `diags` - Destination diagnostic accumulator.
fn check_posix_shell_crlf_bridge(simple: &SimpleCommand, diags: &mut Vec<Diagnostic>) {
    for (idx, arg) in simple.arguments.iter().enumerate() {
        let sw = arg.unquoted();
        let is_dash_c = sw.starts_with('-') && !sw.starts_with("--") && sw.ends_with('c');
        if is_dash_c && let Some(cmd_arg) = simple.arguments.get(idx.saturating_add(1)) {
            let body = cmd_arg.unquoted();
            let captures_jq = body.contains("$(jq") || body.contains("`jq");
            let strips_cr = body.contains("tr -d") || body.contains(r"\r");
            if captures_jq && !strips_cr {
                diags.push(Diagnostic {
                    rule_id: RuleId::new("CMD4023"),
                    severity: Severity::Info,
                    message: r"POSIX shell `-c` command captures `$(jq ...)` stdout from Win32 `jq.exe` without stripping `CRLF` (`\r`).".to_owned(),
                    primary_span: cmd_arg.span,
                    help: Some(
                        r"Pipe `jq` output through `| tr -d '\r'` inside `$(...)` so trailing `0x0D` bytes are not stored in shell variables."
                            .to_owned(),
                    ),
                    fix: None,
                });
            }
        }
    }
}
