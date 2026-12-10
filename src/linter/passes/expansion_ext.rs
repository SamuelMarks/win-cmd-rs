//! Extended variable expansion, `SHIFT`, delayed expansion, `ENDLOCAL`, path-join, numeric `IF`,
//! and `=` delimiter-splitting analysis rules (`CMD2015`–`CMD2025`).

use alloc::borrow::ToOwned;
use alloc::collections::BTreeSet;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use crate::linter::rules::{Diagnostic, RuleId, Severity, SuggestedFix};
use crate::parser::ast::{
    ComparisonOp, ForStatement, ForVariant, SimpleCommand, SpannedWord, WordPartKind,
};
use crate::parser::cst::{CstNode, SyntaxKind};
use crate::span::Span;
use crate::types::{BS_CHAR, DelayedExpansionMode, QuoteMode};

/// Resident `cmd.exe` built-ins that parse their own raw command line rather than using Win32 `CommandLineToArgvW`.
const CMD_INTERNAL_BUILTINS: &[&str] = &[
    "ASSOC", "BREAK", "CALL", "CD", "CHCP", "CHDIR", "CLS", "COLOR", "COPY", "CTTY", "DATE", "DEL",
    "DIR", "ECHO", "ENDLOCAL", "ERASE", "EXIT", "FOR", "FTYPE", "GOTO", "IF", "LH", "LOADHIGH",
    "MD", "MKDIR", "MKLINK", "MOVE", "PATH", "PAUSE", "POPD", "PROMPT", "PUSHD", "RD", "REM",
    "REN", "RENAME", "RMDIR", "SET", "SETLOCAL", "SHIFT", "START", "TIME", "TITLE", "TRUENAME",
    "TYPE", "VER", "VERIFY", "VOL",
];

/// Tracks whether `SHIFT` has executed within the current parse-time positional-parameter scope.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ShiftScopeState {
    /// No `SHIFT` has executed in the current parse-time unit.
    #[default]
    Clean,
    /// `SHIFT` has executed in the current block or `&` chain; subsequent `%0`–`%9` / `%*` reads are stale.
    ShiftedInCurrentUnit,
}

/// Whether `ENDLOCAL` transitioned delayed expansion from `Enabled` back to `Disabled`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PoppedDelayedState {
    /// Delayed expansion remained unchanged or still active in an outer `SETLOCAL`.
    UnchangedOrStillEnabled,
    /// `ENDLOCAL` popped `EnableDelayedExpansion` back to `Disabled`.
    DisabledByEndlocal,
}

/// Snapshot of scope state pushed onto the static analyzer stack by `SETLOCAL`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SetlocalFrame {
    /// `DelayedExpansionMode` active prior to this `SETLOCAL` command.
    pub previous_delayed_expansion: DelayedExpansionMode,
    /// Uppercase variable names modified via `SET` while inside this `SETLOCAL` frame.
    pub local_modified_vars: BTreeSet<String>,
}

/// Static initialization certainty of an environment variable at the current program point.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VarDefiniteness {
    /// Variable has been unconditionally assigned a non-empty value.
    DefinitelyNonEmpty,
    /// Variable was cleared (`SET "VAR="`) or only conditionally assigned inside a branch.
    PossiblyUnset,
}

/// Tracks whether a statement executes inside an `IF EXIST` or `IF NOT EXIST` conditional branch.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ExistGuardScope {
    /// Not enclosed by an `IF [NOT] EXIST` branch.
    #[default]
    Unguarded,
    /// Inside an `IF EXIST` branch (or `ELSE` of `IF NOT EXIST`).
    InsideIfExist,
    /// Inside an `IF NOT EXIST` branch (or `ELSE` of `IF EXIST`).
    InsideIfNotExist,
}

/// Checks `CMD2015`: flags positional parameter (`%0`–`%9`, `%~1`, `%*`) reads occurring after
/// `SHIFT` inside the same compound block or `&`-chained command line.
///
/// # Arguments
/// * `word` - [`SpannedWord`] being read.
/// * `shift_state` - Current [`ShiftScopeState`].
/// * `diags` - Destination diagnostic buffer.
pub fn check_word_positional_after_shift(
    word: &SpannedWord,
    shift_state: ShiftScopeState,
    diags: &mut Vec<Diagnostic>,
) {
    if shift_state != ShiftScopeState::ShiftedInCurrentUnit {
        return;
    }
    for part in &word.parts {
        if part.kind == WordPartKind::PositionalParam {
            diags.push(Diagnostic {
                rule_id: RuleId::new("CMD2015"),
                severity: Severity::Error,
                message: format!(
                    "Positional parameter `{}` is expanded when the enclosing block or line is parsed, before `SHIFT` executes (and `%*` is never updated by `SHIFT`).",
                    part.text
                ),
                primary_span: part.span,
                help: Some(
                    "Move post-`SHIFT` positional parameter reads after a top-level `:label` outside `( ... )`."
                        .to_owned(),
                ),
                fix: None,
            });
        }
    }
}

/// Checks `CMD2016`: flags `FOR /R` root directory operands containing `!VAR!` delayed expansion.
///
/// # Arguments
/// * `for_stmt` - [`ForStatement`] AST node.
/// * `diags` - Destination diagnostic buffer.
pub fn check_for_r_delayed_root(for_stmt: &ForStatement, diags: &mut Vec<Diagnostic>) {
    if let ForVariant::Recursive {
        root_path: Some(root_word),
    } = &for_stmt.variant
        && root_word
            .parts
            .iter()
            .any(|p| p.kind == WordPartKind::DelayedVar)
    {
        diags.push(Diagnostic {
            rule_id: RuleId::new("CMD2016"),
            severity: Severity::Error,
            message: format!(
                "`FOR /R` root path `{}` uses `!VAR!` delayed expansion, which `cmd.exe` binds at parse time before `!VAR!` expands.",
                root_word.text
            ),
            primary_span: root_word.span,
            help: Some(
                r#"Use `PUSHD "!VAR!"`, run a rootless `FOR /R %%I IN (...) DO ...`, and `POPD`."#
                    .to_owned(),
            ),
            fix: None,
        });
    }
}

/// Checks `CMD2017`: scans a raw statement source slice for `"^^!"` inside double quotes while
/// `EnableDelayedExpansion` is active.
///
/// Models `cmd.exe` Pass-1 quote tracking (`^` escapes the next byte outside quotes; `"` toggles
/// quote state; inside quotes `^^!` preserves both carets in Pass 1 so Pass 2 unescapes `!`).
///
/// # Arguments
/// * `raw_slice` - Raw source slice corresponding to `base_span`.
/// * `base_span` - Source [`Span`] of `raw_slice`.
/// * `delayed_mode` - Active [`DelayedExpansionMode`].
/// * `diags` - Destination diagnostic buffer.
pub fn check_quoted_double_caret_bang_in_slice(
    raw_slice: &str,
    base_span: Span,
    delayed_mode: DelayedExpansionMode,
    diags: &mut Vec<Diagnostic>,
) {
    if delayed_mode != DelayedExpansionMode::Enabled {
        return;
    }
    let bytes = raw_slice.as_bytes();
    let mut quote_mode = QuoteMode::Unquoted;
    let mut idx = 0usize;

    while let Some(&b) = bytes.get(idx) {
        match quote_mode {
            QuoteMode::Unquoted => {
                if b == b'^' {
                    idx = idx.saturating_add(2);
                } else {
                    if b == b'"' {
                        quote_mode = QuoteMode::InQuotes;
                    }
                    idx = idx.saturating_add(1);
                }
            }
            QuoteMode::InQuotes => {
                if b == b'"' {
                    quote_mode = QuoteMode::Unquoted;
                    idx = idx.saturating_add(1);
                } else if b == b'^'
                    && bytes.get(idx.saturating_add(1)) == Some(&b'^')
                    && bytes.get(idx.saturating_add(2)) == Some(&b'!')
                {
                    let hit_span = Span::new(
                        base_span.source_id,
                        base_span.start.saturating_add(idx),
                        base_span.start.saturating_add(idx.saturating_add(3)),
                    );
                    diags.push(Diagnostic {
                        rule_id: RuleId::new("CMD2017"),
                        severity: Severity::Error,
                        message: "Double-caret `^^!` inside double quotes under `EnableDelayedExpansion` collapses `^^` to `^` and leaves `!` unescaped.".to_owned(),
                        primary_span: hit_span,
                        help: Some("Use a single caret `^!` inside double quotes to escape `!`.".to_owned()),
                        fix: Some(SuggestedFix {
                            description: "Replace quoted `^^!` with `^!`".to_owned(),
                            span: hit_span,
                            replacement: "^!".to_owned(),
                        }),
                    });
                    idx = idx.saturating_add(3);
                } else {
                    idx = idx.saturating_add(1);
                }
            }
        }
    }
}

/// Checks `CMD2018`: flags unescaped literal `!` (odd `!` or non-identifier `!= ... !` pairs) in
/// non-`ECHO` command arguments when `EnableDelayedExpansion` is active.
///
/// # Arguments
/// * `simple` - [`SimpleCommand`] AST node.
/// * `prog_upper` - Uppercase program name.
/// * `script_text` - Full script source text.
/// * `delayed_mode` - Active [`DelayedExpansionMode`].
/// * `diags` - Destination diagnostic buffer.
pub fn check_unescaped_bang_in_command_args(
    simple: &SimpleCommand,
    prog_upper: &str,
    script_text: &str,
    delayed_mode: DelayedExpansionMode,
    diags: &mut Vec<Diagnostic>,
) {
    if delayed_mode != DelayedExpansionMode::Enabled
        || matches!(prog_upper, "ECHO" | "REM" | "SETLOCAL" | "ENDLOCAL")
    {
        return;
    }
    for arg in &simple.arguments {
        let raw_arg = script_text
            .get(arg.span.start.0..arg.span.end.0)
            .unwrap_or(&arg.text);
        if argument_has_corrupting_unescaped_bang(raw_arg) {
            diags.push(Diagnostic {
                rule_id: RuleId::new("CMD2018"),
                severity: Severity::Warning,
                message: format!(
                    "Unescaped `!` in argument `{}` will be stripped or expanded under `EnableDelayedExpansion`.",
                    arg.text
                ),
                primary_span: arg.span,
                help: Some(
                    "Escape literal `!` as `^!` inside quotes (`^^!` outside quotes), or wrap in `SETLOCAL DisableDelayedExpansion`."
                        .to_owned(),
                ),
                fix: None,
            });
        }
    }
}

/// Determines whether `raw_arg` contains an unmatched unescaped `!` or a paired `!inner!` token
/// whose base name before `:` is not a valid environment variable identifier (such as `!= 1 and .b !`).
///
/// # Arguments
/// * `raw_arg` - Raw source slice of a single command argument.
///
/// # Returns
/// `true` if delayed expansion will corrupt literal `!` characters in `raw_arg`.
#[must_use]
fn argument_has_corrupting_unescaped_bang(raw_arg: &str) -> bool {
    let bytes = raw_arg.as_bytes();
    let mut quote_mode = QuoteMode::Unquoted;
    let mut bang_offsets = Vec::new();
    let mut idx = 0usize;

    while let Some(&b) = bytes.get(idx) {
        match quote_mode {
            QuoteMode::Unquoted => {
                if b == b'^' {
                    if bytes.get(idx.saturating_add(1)) == Some(&b'^')
                        && bytes.get(idx.saturating_add(2)) == Some(&b'!')
                    {
                        idx = idx.saturating_add(3);
                    } else {
                        idx = idx.saturating_add(2);
                    }
                } else {
                    if b == b'"' {
                        quote_mode = QuoteMode::InQuotes;
                    } else if b == b'!' {
                        bang_offsets.push(idx);
                    }
                    idx = idx.saturating_add(1);
                }
            }
            QuoteMode::InQuotes => {
                if b == b'"' {
                    quote_mode = QuoteMode::Unquoted;
                    idx = idx.saturating_add(1);
                } else if b == b'^' && bytes.get(idx.saturating_add(1)) == Some(&b'!') {
                    idx = idx.saturating_add(2);
                } else if b == b'^'
                    && bytes.get(idx.saturating_add(1)) == Some(&b'^')
                    && bytes.get(idx.saturating_add(2)) == Some(&b'!')
                {
                    // Handled by `CMD2017`; skip here to avoid duplicate diagnostics.
                    idx = idx.saturating_add(3);
                } else {
                    if b == b'!' {
                        bang_offsets.push(idx);
                    }
                    idx = idx.saturating_add(1);
                }
            }
        }
    }

    if bang_offsets.len() % 2 == 1 {
        return true;
    }

    let mut pair_idx = 0usize;
    while let (Some(&open_pos), Some(&close_pos)) = (
        bang_offsets.get(pair_idx),
        bang_offsets.get(pair_idx.saturating_add(1)),
    ) {
        let inner = raw_arg
            .get(open_pos.saturating_add(1)..close_pos)
            .unwrap_or("");
        let base = inner.split(':').next().unwrap_or("");
        let valid_var = !base.is_empty()
            && !base.starts_with(['=', '/', ' ', '\t'])
            && !base.contains([' ', '\t']);
        if !valid_var {
            return true;
        }
        pair_idx = pair_idx.saturating_add(2);
    }
    false
}

/// Checks `CMD2022`: flags quoted arguments passed to external Win32 executables that end with a
/// literal `\` or `%~dp0` / `%%~dpI` modifier (escaping the closing `"` in `CommandLineToArgvW`).
///
/// # Arguments
/// * `simple` - [`SimpleCommand`] AST node.
/// * `prog_upper` - Uppercase program name.
/// * `diags` - Destination diagnostic buffer.
pub fn check_trailing_backslash_in_external_quoted_arg(
    simple: &SimpleCommand,
    prog_upper: &str,
    diags: &mut Vec<Diagnostic>,
) {
    let is_batch_script = prog_upper
        .rsplit_once('.')
        .is_some_and(|(_, ext)| ext.eq_ignore_ascii_case("bat") || ext.eq_ignore_ascii_case("cmd"));
    if CMD_INTERNAL_BUILTINS.contains(&prog_upper) || is_batch_script {
        return;
    }

    for arg in simple.arguments.iter().filter(|a| a.quoted) {
        let trimmed = arg.text.trim();
        if let Some(inner) = trimmed
            .strip_prefix('"')
            .and_then(|s| s.strip_suffix('"'))
            .filter(|s| !s.is_empty())
            && (inner.ends_with(BS_CHAR) || ends_with_dp_modifier(inner))
        {
            diags.push(Diagnostic {
                rule_id: RuleId::new("CMD2022"),
                severity: Severity::Warning,
                message: format!(
                    r#"Quoted argument `{}` passed to external command `{}` ends with `\`, which escapes the closing `"` under Win32 `CommandLineToArgvW`."#,
                    arg.text, simple.program.text
                ),
                primary_span: arg.span,
                help: Some(
                    r#"Append `.` (`"%~dp0."`) or strip the trailing backslash before the closing quote."#
                        .to_owned(),
                ),
                fix: None,
            });
        }
    }
}

/// Checks whether `inner` ends with a `%~...p<0-9>` or `%%~...p<A-Za-z>` path modifier (which
/// always expands with a trailing backslash in `cmd.exe`).
///
/// # Arguments
/// * `inner` - Unquoted interior string of a double-quoted argument.
///
/// # Returns
/// `true` if `inner` ends with a `~...p` batch parameter or `FOR`-variable modifier.
#[must_use]
fn ends_with_dp_modifier(inner: &str) -> bool {
    let Some(tilde_pos) = inner.rfind("%~") else {
        return false;
    };
    let after_tilde = inner.get(tilde_pos.saturating_add(2)..).unwrap_or("");
    if after_tilde.len() < 2 {
        return false;
    }
    let mods = after_tilde
        .get(..after_tilde.len().saturating_sub(1))
        .unwrap_or("");
    mods.chars().all(|c| {
        matches!(
            c.to_ascii_lowercase(),
            'f' | 'd' | 'p' | 'n' | 'x' | 's' | 'a' | 't' | 'z'
        )
    }) && mods.chars().any(|c| c.eq_ignore_ascii_case(&'p'))
}

/// Checks `CMD2023`: detects `%~dp0\...` / `%%~dpI\...` double-backslash path joins and missing
/// `\` separators after `:~0,-1`-stripped directory variables (`!SCRIPT_DIR!..`, `%SCRIPT_DIR%sub`).
///
/// # Arguments
/// * `text` - Raw word or assignment RHS text.
/// * `span` - Source [`Span`] of `text`.
/// * `stripped_dir_vars` - Uppercase variable names currently stripped via `:~0,-1`.
/// * `diags` - Destination diagnostic buffer.
pub fn check_malformed_dir_path_join(
    text: &str,
    span: Span,
    stripped_dir_vars: &BTreeSet<String>,
    diags: &mut Vec<Diagnostic>,
) {
    if let Some(bs_offset) = find_dp_modifier_double_backslash_offset(text) {
        let bs_span = Span::new(
            span.source_id,
            span.start.saturating_add(bs_offset),
            span.start.saturating_add(bs_offset.saturating_add(1)),
        );
        diags.push(Diagnostic {
            rule_id: RuleId::new("CMD2023"),
            severity: Severity::Warning,
            message: r"Redundant `\` after `%~dp` / `%%~dp` modifier produces a double backslash (`\\`).".to_owned(),
            primary_span: span,
            help: Some(r"`%~dp0` already includes a trailing `\`; write `%~dp0sub` instead of `%~dp0\sub`.".to_owned()),
            fix: Some(SuggestedFix {
                description: r"Remove redundant `\` after `%~dp` modifier".to_owned(),
                span: bs_span,
                replacement: String::new(),
            }),
        });
    }

    for var_upper in stripped_dir_vars {
        if has_unseparated_var_join(text, var_upper) {
            diags.push(Diagnostic {
                rule_id: RuleId::new("CMD2023"),
                severity: Severity::Warning,
                message: format!(
                    r"Missing `\` path separator after `{var_upper}` (whose trailing backslash was stripped via `:~0,-1`)."
                ),
                primary_span: span,
                help: Some(format!(
                    r"Insert an explicit backslash separator: `%{var_upper}%\...` or `!{var_upper}!\...`."
                )),
                fix: None,
            });
            return;
        }
    }
}

/// Locates the byte offset of a redundant `\` immediately following `%~...p<0-9>` or `%%~...p<A-Za-z>`.
///
/// # Arguments
/// * `text` - Raw token text.
///
/// # Returns
/// `Some(byte_offset)` of the redundant `\` within `text`, or `None`.
#[must_use]
fn find_dp_modifier_double_backslash_offset(text: &str) -> Option<usize> {
    let bytes = text.as_bytes();
    let mut idx = 0usize;
    while let Some(&b) = bytes.get(idx) {
        if b == b'%' && bytes.get(idx.saturating_add(1)) == Some(&b'~') {
            let mut cur = idx.saturating_add(2);
            let mut saw_p = false;
            while let Some(&mc) = bytes.get(cur) {
                let lower = mc.to_ascii_lowercase();
                if matches!(
                    lower,
                    b'f' | b'd' | b'p' | b'n' | b'x' | b's' | b'a' | b't' | b'z'
                ) {
                    if lower == b'p' {
                        saw_p = true;
                    }
                    cur = cur.saturating_add(1);
                } else {
                    break;
                }
            }
            if saw_p
                && bytes.get(cur).is_some_and(u8::is_ascii_alphanumeric)
                && bytes.get(cur.saturating_add(1)) == Some(&b'\\')
            {
                return Some(cur.saturating_add(1));
            }
        }
        idx = idx.saturating_add(1);
    }
    None
}

/// Checks whether `text` contains `%VAR%` or `!VAR!` (matching `var_upper` case-insensitively)
/// immediately followed by `.` or an identifier character without a `\` or `/` separator.
///
/// # Arguments
/// * `text` - Raw token text.
/// * `var_upper` - Uppercase stripped-directory variable name.
///
/// # Returns
/// `true` if `%VAR%<ch>` or `!VAR!<ch>` lacks a path separator.
#[must_use]
fn has_unseparated_var_join(text: &str, var_upper: &str) -> bool {
    let upper_text = text.to_ascii_uppercase();
    for delim in ['%', '!'] {
        let needle = format!("{delim}{var_upper}{delim}");
        let mut search_from = 0usize;
        while let Some(rel) = upper_text.get(search_from..).and_then(|s| s.find(&needle)) {
            let after_idx = search_from.saturating_add(rel).saturating_add(needle.len());
            if let Some(next_ch) = text.get(after_idx..).and_then(|s| s.chars().next())
                && (next_ch == '.' || next_ch.is_ascii_alphanumeric() || next_ch == '_')
            {
                return true;
            }
            search_from = after_idx;
        }
    }
    false
}

/// Checks `CMD2024`: flags quoted operands in numeric ordering `IF` comparisons (`LSS`, `LEQ`, `GTR`, `GEQ`).
///
/// # Arguments
/// * `left` - Left [`SpannedWord`] operand.
/// * `op` - [`ComparisonOp`].
/// * `right` - Right [`SpannedWord`] operand.
/// * `if_span` - Bounding [`Span`] of the `IF` condition/statement.
/// * `arith_vars` - Uppercase variable names known to hold numeric values (`SET /A`, `ERRORLEVEL`, `RANDOM`).
/// * `diags` - Destination diagnostic buffer.
pub fn check_quoted_numeric_if_comparison(
    left: &SpannedWord,
    op: ComparisonOp,
    right: &SpannedWord,
    if_span: Span,
    arith_vars: &BTreeSet<String>,
    diags: &mut Vec<Diagnostic>,
) {
    if !matches!(
        op,
        ComparisonOp::Lss | ComparisonOp::Leq | ComparisonOp::Gtr | ComparisonOp::Geq
    ) {
        return;
    }
    if (!left.quoted && !right.quoted)
        || (!is_numeric_if_operand(left, arith_vars) && !is_numeric_if_operand(right, arith_vars))
    {
        return;
    }
    diags.push(Diagnostic {
        rule_id: RuleId::new("CMD2024"),
        severity: Severity::Warning,
        message: format!(
            "Quoted operands in `IF {} {op} {}` force lexicographic ASCII string comparison instead of 32-bit integer ordering.",
            left.text, right.text
        ),
        primary_span: if_span,
        help: Some(format!(
            "Remove quotes for numeric `{op}` comparisons: `IF {} {op} {}`.",
            left.unquoted(),
            right.unquoted()
        )),
        fix: None,
    });
}

/// Checks whether an `IF` comparison operand is an integer literal or a numeric variable reference.
///
/// # Arguments
/// * `word` - Candidate [`SpannedWord`].
/// * `arith_vars` - Uppercase variable names assigned via `SET /A` or numeric pseudo-variables.
///
/// # Returns
/// `true` if `word` represents a numeric operand.
#[must_use]
fn is_numeric_if_operand(word: &SpannedWord, arith_vars: &BTreeSet<String>) -> bool {
    let unq = word.unquoted().trim();
    if crate::parser::var_ops::parse_cmd_int(unq).is_some() {
        return true;
    }
    if let Some(inner) = unq
        .strip_prefix('%')
        .and_then(|s| s.strip_suffix('%'))
        .or_else(|| unq.strip_prefix('!').and_then(|s| s.strip_suffix('!')))
    {
        let upper = inner.to_ascii_uppercase();
        return arith_vars.contains(&upper)
            || matches!(upper.as_str(), "ERRORLEVEL" | "RANDOM" | "CMDEXTVERSION");
    }
    false
}

/// Checks `CMD2025` across a CST root: detects unquoted `key=value` / `--flag=value` arguments
/// in `SimpleCommand`s where `cmd.exe` silently splits on `=` into two positional arguments.
///
/// # Arguments
/// * `cst_root` - Lossless [`CstNode`] script root.
/// * `diags` - Destination diagnostic buffer.
pub fn check_cst_unquoted_equals_arg_split(cst_root: &CstNode, diags: &mut Vec<Diagnostic>) {
    for node in cst_root
        .descendant_nodes()
        .into_iter()
        .filter(|n| n.kind == SyntaxKind::SimpleCommand)
    {
        check_simple_command_cst_equals_split(node, diags);
    }
}

/// Inspects a single [`SyntaxKind::SimpleCommand`] CST node for `WordNode` + `Whitespace("=")` + `WordNode`
/// triples after the command name.
///
/// # Arguments
/// * `node` - [`SyntaxKind::SimpleCommand`] CST node.
/// * `diags` - Destination diagnostic buffer.
fn check_simple_command_cst_equals_split(node: &CstNode, diags: &mut Vec<Diagnostic>) {
    let prog_idx = node
        .children
        .iter()
        .position(|el| {
            matches!(
                el.kind(),
                SyntaxKind::WordNode | SyntaxKind::SetAssignmentNode
            )
        })
        .unwrap_or(node.children.len());
    let prog_upper = node.children.get(prog_idx).map_or_else(String::new, |el| {
        el.to_source_string().trim_matches('"').to_ascii_uppercase()
    });
    if matches!(
        prog_upper.as_str(),
        "SET" | "DOSKEY" | "ASSOC" | "FTYPE" | "MODE" | "ECHO" | "REM"
    ) {
        return;
    }

    let args_slice = node
        .children
        .get(prog_idx.saturating_add(1)..)
        .unwrap_or(&[]);
    for ((first, mid), third) in args_slice
        .iter()
        .zip(args_slice.iter().skip(1))
        .zip(args_slice.iter().skip(2))
    {
        let is_bare_eq = mid.as_token().is_some_and(|t| t.text == "=");
        if first.kind() == SyntaxKind::WordNode
            && is_bare_eq
            && third.kind() == SyntaxKind::WordNode
        {
            let lhs_src = first.to_source_string();
            let rhs_src = third.to_source_string();
            if lhs_src.contains('"') || rhs_src.contains('"') {
                continue;
            }
            let merged_span = first.span().merge(third.span());
            let combined = format!("{lhs_src}={rhs_src}");
            diags.push(Diagnostic {
                rule_id: RuleId::new("CMD2025"),
                severity: Severity::Warning,
                message: format!(
                    "Unquoted `{combined}` argument is split on `=` by `cmd.exe` into two separate arguments (`{lhs_src}` and `{rhs_src}`)."
                ),
                primary_span: merged_span,
                help: Some(format!(
                    r#"Wrap the argument in double quotes to preserve `=`: `"{combined}"`."#
                )),
                fix: Some(SuggestedFix {
                    description: format!(r#"Quote `{combined}` as `"{combined}"`"#),
                    span: merged_span,
                    replacement: format!(r#""{combined}""#),
                }),
            });
        }
    }
}
