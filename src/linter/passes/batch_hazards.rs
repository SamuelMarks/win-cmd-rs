//! Extended syntax, variable-expansion, and control-flow hazard detectors
//! (`CMD1020`, `CMD2026`–`CMD2031`, `CMD3014`–`CMD3017`).

use alloc::borrow::ToOwned;
use alloc::collections::{BTreeMap, BTreeSet};
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use crate::linter::rules::{Diagnostic, RuleId, Severity, SuggestedFix};
use crate::parser::ast::{
    CommandExpr, ComparisonOp, ForStatement, ForVariant, IfCondition, IfStatement, ParsedScript,
    SimpleCommand, SpannedWord, Statement,
};
use crate::parser::cst::{CstElement, CstNode, SyntaxKind};
use crate::parser::modifiers::strip_set_outer_quotes;
use crate::span::{ByteOffset, Span};
use crate::types::{BS_CHAR, DelayedExpansionMode, NegationMode, TAB_CHAR};

/// CST traversal context distinguishing `FOR` headers and regex/script commands from normal words.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CstHazardScope {
    /// Standard batch command arguments and expressions.
    Normal,
    /// `FOR` header switches and `"delims=..."` options prior to `ForSetNode`.
    ForHeader,
    /// Command whose quoted strings carry regexes or embedded foreign script code (`FINDSTR`, `AWK`, etc.).
    RegexOrScriptCommand,
}

/// Runs syntax, variable-delimiter, slice, call-quoting, and scope/loop hazard checks
/// (`CMD1020`, `CMD2026`–`CMD2031`, `CMD3014`–`CMD3017`).
///
/// # Arguments
/// * `file_name` - Display name or path of the linted batch script.
/// * `script_text` - Full decoded script source text.
/// * `cst_root` - Lossless [`CstNode`] script root.
/// * `parsed` - Lowered [`ParsedScript`] AST.
/// * `diags` - Destination diagnostic accumulator.
pub fn analyze_batch_hazards(
    file_name: &str,
    script_text: &str,
    cst_root: &CstNode,
    parsed: &ParsedScript,
    diags: &mut Vec<Diagnostic>,
) {
    let mut cst_delayed = DelayedExpansionMode::Disabled;
    check_cst_node_hazards(
        cst_root,
        script_text,
        CstHazardScope::Normal,
        &mut cst_delayed,
        diags,
    );

    let mut ast_state = HazardFlowState::new(file_name, script_text, diags);
    check_hazard_stmt_sequence(&parsed.statements, &mut ast_state);
    finalize_hazard_flow(&mut ast_state);
}

/// Recursively inspects CST nodes for `CMD1020`, `CMD2026`, `CMD2027`, `CMD2028`, and `CMD2029`.
///
/// # Arguments
/// * `node` - Current [`CstNode`].
/// * `script_text` - Full decoded script source text.
/// * `scope` - Active [`CstHazardScope`].
/// * `delayed` - Mutable [`DelayedExpansionMode`] tracked across `SETLOCAL`/`ENDLOCAL`.
/// * `diags` - Destination diagnostic accumulator.
fn check_cst_node_hazards(
    node: &CstNode,
    script_text: &str,
    scope: CstHazardScope,
    delayed: &mut DelayedExpansionMode,
    diags: &mut Vec<Diagnostic>,
) {
    if node.kind == SyntaxKind::SimpleCommand {
        update_cst_delayed_mode(node, delayed);
        let next_scope = classify_simple_command_cst_scope(node);
        for child in node.child_nodes() {
            check_cst_node_hazards(child, script_text, next_scope, delayed, diags);
        }
        return;
    }

    if node.kind == SyntaxKind::ForStatement {
        let mut seen_set = false;
        for child in node.child_nodes() {
            if child.kind == SyntaxKind::ForSetNode {
                seen_set = true;
            }
            let child_scope = if seen_set {
                CstHazardScope::Normal
            } else {
                CstHazardScope::ForHeader
            };
            check_cst_node_hazards(child, script_text, child_scope, delayed, diags);
        }
        return;
    }

    if matches!(
        node.kind,
        SyntaxKind::WordNode | SyntaxKind::SetAssignmentNode
    ) {
        let raw_word = script_text
            .get(node.span.start.0..node.span.end.0)
            .unwrap_or("");
        scan_word_var_delimiter_hazards(raw_word, node.span, *delayed, diags);
        check_for_var_colon_slice_in_children(&node.children, diags);
        if node.kind == SyntaxKind::WordNode && scope == CstHazardScope::Normal {
            check_word_literal_tab_in_path(raw_word, node.span, diags);
        }
    }

    if node.kind == SyntaxKind::QuotedStringNode {
        check_for_var_colon_slice_in_children(&node.children, diags);
        if scope == CstHazardScope::Normal {
            let raw_q = script_text
                .get(node.span.start.0..node.span.end.0)
                .unwrap_or("");
            check_spurious_caret_in_quoted_string(raw_q, node.span, diags);
        }
    }

    for child in node.child_nodes() {
        check_cst_node_hazards(child, script_text, scope, delayed, diags);
    }
}

/// Updates `delayed` when `cmd_node` is a `SETLOCAL` or `ENDLOCAL` [`SyntaxKind::SimpleCommand`].
///
/// # Arguments
/// * `cmd_node` - [`SyntaxKind::SimpleCommand`] CST node.
/// * `delayed` - Mutable [`DelayedExpansionMode`].
fn update_cst_delayed_mode(cmd_node: &CstNode, delayed: &mut DelayedExpansionMode) {
    let mut words = cmd_node
        .child_nodes()
        .filter(|n| n.kind == SyntaxKind::WordNode);
    if let Some(prog) = words.next() {
        let prog_unq = prog.to_source_string();
        let prog_clean = prog_unq.trim_matches('"');
        if prog_clean.eq_ignore_ascii_case("SETLOCAL") {
            for arg in words {
                let arg_s = arg.to_source_string();
                let arg_clean = arg_s.trim_matches('"');
                if arg_clean.eq_ignore_ascii_case("ENABLEDELAYEDEXPANSION") {
                    *delayed = DelayedExpansionMode::Enabled;
                } else if arg_clean.eq_ignore_ascii_case("DISABLEDELAYEDEXPANSION") {
                    *delayed = DelayedExpansionMode::Disabled;
                }
            }
        } else if prog_clean.eq_ignore_ascii_case("ENDLOCAL") {
            *delayed = DelayedExpansionMode::Disabled;
        }
    }
}

/// Classifies whether a `SimpleCommand`'s quoted arguments carry regexes or foreign scripts.
///
/// # Arguments
/// * `cmd_node` - [`SyntaxKind::SimpleCommand`] CST node.
///
/// # Returns
/// [`CstHazardScope::RegexOrScriptCommand`] for regex/interpreter tools, else [`CstHazardScope::Normal`].
#[must_use]
fn classify_simple_command_cst_scope(cmd_node: &CstNode) -> CstHazardScope {
    let prog_base = cmd_node
        .child_nodes()
        .find(|n| n.kind == SyntaxKind::WordNode)
        .map(|w| extract_program_stem_upper(&w.to_source_string()))
        .unwrap_or_default();
    if matches!(
        prog_base.as_str(),
        "FINDSTR"
            | "AWK"
            | "GAWK"
            | "MAWK"
            | "NAWK"
            | "SED"
            | "GREP"
            | "EGREP"
            | "RG"
            | "PERL"
            | "PYTHON"
            | "PYTHON3"
            | "JQ"
            | "POWERSHELL"
            | "PWSH"
            | "SH"
            | "BASH"
            | "DASH"
            | "ASH"
            | "ZSH"
    ) {
        CstHazardScope::RegexOrScriptCommand
    } else {
        CstHazardScope::Normal
    }
}

/// Extracts the uppercase executable basename without directory components or `.exe` suffix.
///
/// # Arguments
/// * `raw_prog` - Raw program token string.
///
/// # Returns
/// Uppercase program stem (e.g., `"GAWK"` from `"\"C:\\bin\\gawk.exe\""`).
#[must_use]
pub(super) fn extract_program_stem_upper(raw_prog: &str) -> String {
    let unq = raw_prog.trim_matches('"');
    let base = unq
        .rsplit([BS_CHAR, '/'])
        .next()
        .unwrap_or(unq)
        .to_ascii_uppercase();
    base.strip_suffix(".EXE").unwrap_or(&base).to_owned()
}

/// Checks `CMD1020` on non-`SET` word tokens containing literal `0x09` TAB adjacent to path separators
/// or variable expansions (`"%SCRIPT_DIR%\tfoo"`).
///
/// # Arguments
/// * `raw_word` - Raw word slice.
/// * `span` - Word [`Span`].
/// * `diags` - Destination diagnostic accumulator.
fn check_word_literal_tab_in_path(raw_word: &str, span: Span, diags: &mut Vec<Diagnostic>) {
    if raw_word.contains(TAB_CHAR) && raw_word.contains([BS_CHAR, '/', '%', '!']) {
        diags.push(Diagnostic {
            rule_id: RuleId::new("CMD1020"),
            severity: Severity::Warning,
            message: "Literal TAB (`0x09`) character embedded inside path or expansion argument."
                .to_owned(),
            primary_span: span,
            help: Some(
                r"Replace accidental literal TAB bytes with spaces or explicit `\` path separators."
                    .to_owned(),
            ),
            fix: None,
        });
    }
}

/// Checks `CMD2028`: detects `%%A:~0,1%` or `%%A:old=new%` colon modifiers attached to `ForVarToken`.
///
/// # Arguments
/// * `children` - Child [`CstElement`] slice of a word or quoted string node.
/// * `diags` - Destination diagnostic accumulator.
fn check_for_var_colon_slice_in_children(children: &[CstElement], diags: &mut Vec<Diagnostic>) {
    let mut idx = 0usize;
    while let Some(cur_el) = children.get(idx) {
        if let Some(for_tok) = cur_el
            .as_token()
            .filter(|t| t.kind == SyntaxKind::ForVarToken && !t.text.contains('~'))
            && let Some(lit_tok) = children
                .get(idx.saturating_add(1))
                .and_then(CstElement::as_token)
                .filter(|t| {
                    t.kind == SyntaxKind::LiteralToken && is_for_var_colon_modifier(&t.text)
                })
        {
            let mut full_span = for_tok.span.merge(lit_tok.span);
            if let Some(pct_tok) = children
                .get(idx.saturating_add(2))
                .and_then(CstElement::as_token)
                .filter(|t| t.kind == SyntaxKind::PercentLiteralToken)
            {
                full_span = full_span.merge(pct_tok.span);
            }
            diags.push(Diagnostic {
                rule_id: RuleId::new("CMD2028"),
                severity: Severity::Error,
                message: format!(
                    "Colon modifier `{}` on `FOR` variable `{}` is not supported by `cmd.exe`.",
                    lit_tok.text, for_tok.text
                ),
                primary_span: full_span,
                help: Some(format!(
                    r#"Assign `SET "_TMP={}"` inside the loop and apply the modifier to `!_TMP{}!` under `EnableDelayedExpansion`."#,
                    for_tok.text, lit_tok.text
                )),
                fix: None,
            });
            idx = idx.saturating_add(2);
            continue;
        }
        idx = idx.saturating_add(1);
    }
}

/// Checks whether a literal suffix immediately following `%%A` is an attempted `:` substring/replacement modifier
/// (excluding `%%D:\` drive roots and `::`).
///
/// # Arguments
/// * `text` - Literal token text immediately following a `ForVarToken`.
///
/// # Returns
/// `true` if `text` starts with `:~` or `:<pattern>=<replacement>`.
#[must_use]
fn is_for_var_colon_modifier(text: &str) -> bool {
    if text.starts_with(":~") {
        return true;
    }
    let Some(rest) = text.strip_prefix(':') else {
        return false;
    };
    if rest.is_empty() || rest.starts_with([BS_CHAR, '/', ':']) {
        return false;
    }
    let head = rest
        .split([' ', TAB_CHAR, '"', BS_CHAR, '/'])
        .next()
        .unwrap_or("");
    head.contains('=')
}

/// Checks `CMD2029`: flags spurious `^(`, `^)`, `^&`, `^|`, `^<`, `^>` inside double-quoted strings.
///
/// # Arguments
/// * `raw_quoted` - Raw `"..."` source slice.
/// * `q_span` - Source [`Span`] of `raw_quoted`.
/// * `diags` - Destination diagnostic accumulator.
fn check_spurious_caret_in_quoted_string(
    raw_quoted: &str,
    q_span: Span,
    diags: &mut Vec<Diagnostic>,
) {
    let bytes = raw_quoted.as_bytes();
    let end_limit = bytes.len().saturating_sub(1);
    let mut idx = 1usize;
    while idx < end_limit {
        if bytes.get(idx) == Some(&b'^') {
            if bytes.get(idx.saturating_add(1)) == Some(&b'^') {
                idx = idx.saturating_add(2);
                continue;
            }
            let prev = bytes.get(idx.saturating_sub(1)).copied().unwrap_or(b'"');
            if !matches!(prev, b'/' | b'[')
                && let Some(&escaped) = bytes
                    .get(idx.saturating_add(1))
                    .filter(|c| matches!(**c, b'(' | b')' | b'&' | b'|' | b'<' | b'>'))
            {
                let ch = char::from(escaped);
                let pair_span = Span::new(
                    q_span.source_id,
                    ByteOffset(q_span.start.0.saturating_add(idx)),
                    ByteOffset(q_span.start.0.saturating_add(idx).saturating_add(2)),
                );
                diags.push(Diagnostic {
                    rule_id: RuleId::new("CMD2029"),
                    severity: Severity::Warning,
                    message: format!(
                        "Caret escape `^{ch}` inside double quotes preserves a literal `^` character in `cmd.exe`."
                    ),
                    primary_span: pair_span,
                    help: Some(format!(
                        r#"Remove the redundant `^` inside quotes (`{ch}` is already literal inside `"..."`)."#
                    )),
                    fix: Some(SuggestedFix {
                        description: format!("Replace `^{ch}` with `{ch}` inside quotes"),
                        span: pair_span,
                        replacement: String::from(ch),
                    }),
                });
                idx = idx.saturating_add(2);
                continue;
            }
        }
        idx = idx.saturating_add(1);
    }
}

/// Scans `raw_word` for leading-digit `%7VAR%` (`CMD2026`) and mismatched `%VAR!` / `!VAR%` (`CMD2027`).
///
/// # Arguments
/// * `raw_word` - Raw word or `SET` assignment source slice.
/// * `word_span` - Source [`Span`] of `raw_word`.
/// * `delayed` - Active [`DelayedExpansionMode`].
/// * `diags` - Destination diagnostic accumulator.
fn scan_word_var_delimiter_hazards(
    raw_word: &str,
    word_span: Span,
    delayed: DelayedExpansionMode,
    diags: &mut Vec<Diagnostic>,
) {
    let bytes = raw_word.as_bytes();
    let mut idx = 0usize;
    while let Some(&b) = bytes.get(idx) {
        if b == b'^' {
            idx = idx.saturating_add(2);
            continue;
        }
        if b == b'%' {
            idx = scan_percent_delimiter_at(raw_word, bytes, idx, word_span, delayed, diags);
            continue;
        }
        if b == b'!' {
            idx = scan_bang_delimiter_at(raw_word, bytes, idx, word_span, delayed, diags);
            continue;
        }
        idx = idx.saturating_add(1);
    }
}

/// Scans a `%`-prefixed candidate in `raw_word` at `idx` for `CMD2026` (`%7VAR%`) or `CMD2027` (`%VAR!`).
///
/// # Arguments
/// * `raw_word` - Raw word text.
/// * `bytes` - UTF-8 bytes of `raw_word`.
/// * `idx` - Byte index of `'%'`.
/// * `word_span` - Source [`Span`] of `raw_word`.
/// * `delayed` - Active [`DelayedExpansionMode`].
/// * `diags` - Destination diagnostic accumulator.
///
/// # Returns
/// Next byte cursor after consuming the `%` construct.
fn scan_percent_delimiter_at(
    raw_word: &str,
    bytes: &[u8],
    idx: usize,
    word_span: Span,
    delayed: DelayedExpansionMode,
    diags: &mut Vec<Diagnostic>,
) -> usize {
    let next_idx = idx.saturating_add(1);
    let Some(&next_b) = bytes.get(next_idx) else {
        return next_idx;
    };
    if next_b == b'%' || next_b == b'*' {
        return idx.saturating_add(2);
    }
    if next_b == b'~' {
        return skip_tilde_param_bytes(bytes, idx.saturating_add(2));
    }
    if next_b.is_ascii_digit() {
        let after_digit = idx.saturating_add(2);
        if bytes
            .get(after_digit)
            .is_some_and(|c| c.is_ascii_alphabetic() || *c == b'_')
            && let Some((end_inner, close_delim)) = scan_var_inner_until_delim(bytes, next_idx)
        {
            let tok_end = end_inner.saturating_add(1);
            let span = sub_span(word_span, idx, tok_end);
            let inner_str = raw_word.get(next_idx..end_inner).unwrap_or("");
            if close_delim == b'%' {
                let fix = (delayed == DelayedExpansionMode::Enabled).then(|| SuggestedFix {
                    description: format!("Rewrite `%{inner_str}%` to `!{inner_str}!`"),
                    span,
                    replacement: format!("!{inner_str}!"),
                });
                diags.push(Diagnostic {
                    rule_id: RuleId::new("CMD2026"),
                    severity: Severity::Error,
                    message: format!(
                        "`%{inner_str}%` starts with digit `{}`: `cmd.exe` expands `%{}` as a positional argument and leaks `{}`.",
                        char::from(next_b),
                        char::from(next_b),
                        raw_word.get(after_digit..tok_end).unwrap_or("")
                    ),
                    primary_span: span,
                    help: Some(format!(
                        "Enable `SETLOCAL EnableDelayedExpansion` and reference `!{inner_str}!`."
                    )),
                    fix,
                });
            } else {
                emit_mismatched_var_diag(
                    raw_word, idx, tok_end, inner_str, word_span, delayed, diags,
                );
            }
            return tok_end;
        }
        return after_digit;
    }
    if (next_b.is_ascii_alphabetic() || next_b == b'_')
        && let Some((end_inner, close_delim)) = scan_var_inner_until_delim(bytes, next_idx)
    {
        let tok_end = end_inner.saturating_add(1);
        if close_delim == b'!' {
            let inner_str = raw_word.get(next_idx..end_inner).unwrap_or("");
            emit_mismatched_var_diag(raw_word, idx, tok_end, inner_str, word_span, delayed, diags);
        }
        return tok_end;
    }
    next_idx
}

/// Scans a `!`-prefixed candidate in `raw_word` at `idx` for `CMD2027` (`!VAR%`).
///
/// # Arguments
/// * `raw_word` - Raw word text.
/// * `bytes` - UTF-8 bytes of `raw_word`.
/// * `idx` - Byte index of `'!'`.
/// * `word_span` - Source [`Span`] of `raw_word`.
/// * `delayed` - Active [`DelayedExpansionMode`].
/// * `diags` - Destination diagnostic accumulator.
///
/// # Returns
/// Next byte cursor after consuming the `!` construct.
fn scan_bang_delimiter_at(
    raw_word: &str,
    bytes: &[u8],
    idx: usize,
    word_span: Span,
    delayed: DelayedExpansionMode,
    diags: &mut Vec<Diagnostic>,
) -> usize {
    let next_idx = idx.saturating_add(1);
    if bytes
        .get(next_idx)
        .is_some_and(|c| c.is_ascii_alphanumeric() || *c == b'_')
        && let Some((end_inner, close_delim)) = scan_var_inner_until_delim(bytes, next_idx)
    {
        let tok_end = end_inner.saturating_add(1);
        if close_delim == b'!' {
            return tok_end;
        }
        if !starts_valid_percent_var_at(bytes, end_inner) {
            let inner_str = raw_word.get(next_idx..end_inner).unwrap_or("");
            emit_mismatched_var_diag(raw_word, idx, tok_end, inner_str, word_span, delayed, diags);
            return tok_end;
        }
        return end_inner;
    }
    next_idx
}

/// Emits a `CMD2027` (`mismatched-var-delimiters`) diagnostic with a normalized `%VAR%` or `!VAR!` fix.
///
/// # Arguments
/// * `raw_word` - Raw word text.
/// * `start` - Start byte offset within `raw_word`.
/// * `end` - Exclusive end byte offset within `raw_word`.
/// * `inner` - Variable name (plus optional `:modifier`) between the mismatched delimiters.
/// * `word_span` - Source [`Span`] of `raw_word`.
/// * `delayed` - Active [`DelayedExpansionMode`].
/// * `diags` - Destination diagnostic accumulator.
fn emit_mismatched_var_diag(
    raw_word: &str,
    start: usize,
    end: usize,
    inner: &str,
    word_span: Span,
    delayed: DelayedExpansionMode,
    diags: &mut Vec<Diagnostic>,
) {
    let raw_tok = raw_word.get(start..end).unwrap_or(inner);
    let span = sub_span(word_span, start, end);
    let starts_digit = inner.as_bytes().first().is_some_and(u8::is_ascii_digit);
    let normalized = if delayed == DelayedExpansionMode::Enabled || starts_digit {
        format!("!{inner}!")
    } else {
        format!("%{inner}%")
    };
    diags.push(Diagnostic {
        rule_id: RuleId::new("CMD2027"),
        severity: Severity::Error,
        message: format!(
            "Mismatched variable expansion delimiters in `{raw_tok}`; opening and closing delimiters must match."
        ),
        primary_span: span,
        help: Some(format!("Rewrite `{raw_tok}` as `{normalized}`.")),
        fix: Some(SuggestedFix {
            description: format!("Normalize `{raw_tok}` to `{normalized}`"),
            span,
            replacement: normalized,
        }),
    });
}

/// Advances past `%~[flags][$VAR:]<param>` modifier bytes so `%~1!` is not misread as `%~1` mismatched var.
///
/// # Arguments
/// * `bytes` - Word byte slice.
/// * `start` - Index immediately following `%~`.
///
/// # Returns
/// Byte index immediately after the `%~...` parameter reference.
#[must_use]
fn skip_tilde_param_bytes(bytes: &[u8], start: usize) -> usize {
    let mut cur = start;
    while let Some(&b) = bytes.get(cur) {
        if matches!(
            b.to_ascii_lowercase(),
            b'f' | b'd' | b'p' | b'n' | b'x' | b's' | b'a' | b't' | b'z'
        ) {
            cur = cur.saturating_add(1);
        } else {
            break;
        }
    }
    if bytes.get(cur) == Some(&b'$')
        && let Some(rel_colon) = bytes
            .get(cur.saturating_add(1)..)
            .and_then(|s| s.iter().position(|&c| c == b':'))
    {
        cur = cur.saturating_add(rel_colon).saturating_add(2);
    }
    if bytes.get(cur).is_some_and(u8::is_ascii_alphanumeric) {
        cur.saturating_add(1)
    } else {
        cur
    }
}

/// Scans `<IDENT>[:modifier]` starting at `start` up to a closing `%` or `!` delimiter.
///
/// # Arguments
/// * `bytes` - Word byte slice.
/// * `start` - Start of the variable identifier.
///
/// # Returns
/// `Some((delim_idx, delim_byte))` when terminated by `%` or `!`, else `None`.
#[must_use]
fn scan_var_inner_until_delim(bytes: &[u8], start: usize) -> Option<(usize, u8)> {
    let mut cur = start;
    while let Some(&b) = bytes.get(cur) {
        if b.is_ascii_alphanumeric() || b == b'_' {
            cur = cur.saturating_add(1);
        } else {
            break;
        }
    }
    if bytes.get(cur) == Some(&b':') {
        let mod_start = cur.saturating_add(1);
        cur = mod_start;
        while let Some(&b) = bytes.get(cur) {
            if matches!(b, b'%' | b'!' | b'"' | b'\r' | b'\n') {
                break;
            }
            cur = cur.saturating_add(1);
        }
        if cur == mod_start {
            return None;
        }
    }
    let delim = *bytes.get(cur)?;
    matches!(delim, b'%' | b'!').then_some((cur, delim))
}

/// Checks whether `pct_idx` starts a valid `%IDENT%` expansion (preventing false `CMD2027` on `!prefix%VAR%`).
///
/// # Arguments
/// * `bytes` - Word byte slice.
/// * `pct_idx` - Index of `'%'`.
///
/// # Returns
/// `true` if `bytes[pct_idx..]` begins `%<IDENT>[:mod]%` or `%%`.
#[must_use]
fn starts_valid_percent_var_at(bytes: &[u8], pct_idx: usize) -> bool {
    let next_idx = pct_idx.saturating_add(1);
    let Some(&next_b) = bytes.get(next_idx) else {
        return false;
    };
    if next_b == b'%' || next_b == b'~' || next_b.is_ascii_digit() {
        return true;
    }
    (next_b.is_ascii_alphabetic() || next_b == b'_')
        && scan_var_inner_until_delim(bytes, next_idx).is_some_and(|(_, d)| d == b'%')
}

/// Computes a sub-[`Span`] within `base` for relative byte offsets `rel_start..rel_end`.
///
/// # Arguments
/// * `base` - Enclosing token [`Span`].
/// * `rel_start` - Relative start byte offset.
/// * `rel_end` - Relative exclusive end byte offset.
///
/// # Returns
/// Computed sub-[`Span`].
#[must_use]
pub(super) const fn sub_span(base: Span, rel_start: usize, rel_end: usize) -> Span {
    Span::new(
        base.source_id,
        ByteOffset(base.start.0.saturating_add(rel_start)),
        ByteOffset(base.start.0.saturating_add(rel_end)),
    )
}

/// Flow-sensitive AST state for `CMD1020` (`SET`), `CMD2030`, `CMD2031`, and `CMD3014`–`CMD3017`.
struct HazardFlowState<'a> {
    /// Script display name or path.
    file_name: &'a str,
    /// Full decoded script text.
    script_text: &'a str,
    /// Whether `SETLOCAL` has been seen.
    has_setlocal: bool,
    /// Whether `ENDLOCAL` has been seen anywhere in the script.
    has_endlocal: bool,
    /// Current `IF` branch nesting depth.
    if_depth: usize,
    /// Current `FOR` loop nesting depth.
    for_depth: usize,
    /// Variables currently holding `<command> <embedded_flags>` (`CMD2031`).
    embedded_arg_vars: BTreeSet<String>,
    /// Span of the most recent `PATH` mutation while `has_setlocal && !has_endlocal` with no subsequent external command.
    unobserved_path_span: Option<Span>,
    /// Span of the first `SET` mutation after `SETLOCAL` in an `env.cmd` script (`CMD3014`).
    first_env_export_span: Option<Span>,
    /// Loop-appended variables `UPPER_NAME -> SET span` not cleared inside their `FOR` loop (`CMD3016`).
    loop_accum_vars: BTreeMap<String, Span>,
    /// Variables cleared via `SET "VAR="` inside the active `FOR` loop body.
    active_loop_cleared_vars: BTreeSet<String>,
    /// Whether a `STACK` self-recursion guard is currently active without being cleared (`CMD3017`).
    active_stack_guard: bool,
    /// Destination diagnostic accumulator.
    diags: &'a mut Vec<Diagnostic>,
}

impl<'a> HazardFlowState<'a> {
    /// Creates an initialized [`HazardFlowState`].
    ///
    /// # Arguments
    /// * `file_name` - Script display name or path.
    /// * `script_text` - Full decoded script text.
    /// * `diags` - Destination diagnostic accumulator.
    ///
    /// # Returns
    /// Fresh [`HazardFlowState`].
    const fn new(file_name: &'a str, script_text: &'a str, diags: &'a mut Vec<Diagnostic>) -> Self {
        Self {
            file_name,
            script_text,
            has_setlocal: false,
            has_endlocal: false,
            if_depth: 0,
            for_depth: 0,
            embedded_arg_vars: BTreeSet::new(),
            unobserved_path_span: None,
            first_env_export_span: None,
            loop_accum_vars: BTreeMap::new(),
            active_loop_cleared_vars: BTreeSet::new(),
            active_stack_guard: false,
            diags,
        }
    }
}

/// Evaluates a slice of [`Statement`]s for `CMD3015` (`FOR /F` followed by `IF ERRORLEVEL`) and per-command hazards.
///
/// # Arguments
/// * `stmts` - Statement sequence.
/// * `state` - Mutable [`HazardFlowState`].
fn check_hazard_stmt_sequence(stmts: &[Statement], state: &mut HazardFlowState<'_>) {
    let mut prev_for_f_cmd = false;
    for stmt in stmts {
        match stmt {
            Statement::Empty(_) | Statement::Rem(_) => {}
            Statement::Label(_) => {
                prev_for_f_cmd = false;
            }
            Statement::Command(expr) => {
                if prev_for_f_cmd
                    && let CommandExpr::If(if_stmt) = expr
                    && if_condition_reads_errorlevel(&if_stmt.condition)
                {
                    state.diags.push(Diagnostic {
                        rule_id: RuleId::new("CMD3015"),
                        severity: Severity::Warning,
                        message: "Checking `ERRORLEVEL` immediately after `FOR /F ... IN ('cmd')` misses command failures when `'cmd'` produces no stdout.".to_owned(),
                        primary_span: if_stmt.span,
                        help: Some(
                            "Redirect `'cmd'` output to a temporary file, check `IF ERRORLEVEL 1` immediately, and then parse the file with `FOR /F`."
                                .to_owned(),
                        ),
                        fix: None,
                    });
                }
                prev_for_f_cmd = match expr {
                    CommandExpr::For(for_stmt) => is_for_f_command_capture(for_stmt),
                    CommandExpr::Simple(_)
                    | CommandExpr::Block(_)
                    | CommandExpr::If(_)
                    | CommandExpr::Seq { .. }
                    | CommandExpr::And { .. }
                    | CommandExpr::Or { .. }
                    | CommandExpr::Pipe { .. } => false,
                };
                check_hazard_expr(expr, state);
            }
        }
    }
}

/// Recursively inspects a [`CommandExpr`] for batch hazards.
///
/// # Arguments
/// * `expr` - Command expression node.
/// * `state` - Mutable [`HazardFlowState`].
fn check_hazard_expr(expr: &CommandExpr, state: &mut HazardFlowState<'_>) {
    match expr {
        CommandExpr::Simple(simple) => check_hazard_simple_cmd(simple, state),
        CommandExpr::Block(blk) => check_hazard_stmt_sequence(&blk.body, state),
        CommandExpr::If(if_stmt) => check_hazard_if_stmt(if_stmt, state),
        CommandExpr::For(for_stmt) => check_hazard_for_stmt(for_stmt, state),
        CommandExpr::Seq { left, right, .. }
        | CommandExpr::And { left, right, .. }
        | CommandExpr::Or { left, right, .. }
        | CommandExpr::Pipe { left, right, .. } => {
            check_hazard_expr(left, state);
            check_hazard_expr(right, state);
        }
    }
}

/// Checks `CMD2030` (`impossible-var-slice-comparison`) and tracks `IF` variable guards.
///
/// # Arguments
/// * `if_stmt` - [`IfStatement`] AST node.
/// * `state` - Mutable [`HazardFlowState`].
fn check_hazard_if_stmt(if_stmt: &IfStatement, state: &mut HazardFlowState<'_>) {
    check_impossible_var_slice_compare(if_stmt, state.script_text, state.diags);
    state.if_depth = state.if_depth.saturating_add(1);
    check_hazard_expr(&if_stmt.then_branch, state);
    if let Some(ref else_br) = if_stmt.else_branch {
        check_hazard_expr(else_br, state);
    }
    state.if_depth = state.if_depth.saturating_sub(1);
}

/// Checks `CMD2030`: fixed-width `%VAR:~...%` slices compared against longer literals or empty-var stripping.
///
/// # Arguments
/// * `if_stmt` - [`IfStatement`] AST node.
/// * `script_text` - Full decoded script source text.
/// * `diags` - Destination diagnostic accumulator.
fn check_impossible_var_slice_compare(
    if_stmt: &IfStatement,
    script_text: &str,
    diags: &mut Vec<Diagnostic>,
) {
    let IfCondition::Compare {
        left, op, right, ..
    } = &if_stmt.condition
    else {
        return;
    };
    if !matches!(
        op,
        ComparisonOp::DoubleEquals | ComparisonOp::Equ | ComparisonOp::Neq
    ) {
        return;
    }

    let left_slice = parse_fixed_max_len_var_slice(left.unquoted());
    let right_slice = parse_fixed_max_len_var_slice(right.unquoted());
    let pair = left_slice.map_or_else(|| right_slice.map(|rs| (rs, left)), |ls| Some((ls, right)));
    let Some(((var_upper, max_len), lit_word)) = pair else {
        return;
    };
    let lit_unq = lit_word.unquoted();
    if lit_unq.contains(['%', '!']) {
        return;
    }
    let lit_chars = lit_unq.chars().count();
    if lit_chars > max_len {
        let fix = (max_len == 1 && lit_unq == r"\\").then(|| SuggestedFix {
            description: r#"Replace C-escaped `"\\"` with single backslash `"\""`"#.to_owned(),
            span: lit_word.span,
            replacement: if lit_word.quoted {
                r#""\""#.to_owned()
            } else {
                r"\".to_owned()
            },
        });
        diags.push(Diagnostic {
            rule_id: RuleId::new("CMD2030"),
            severity: Severity::Warning,
            message: format!(
                "`IF` compares `{var_upper}` slice of max length {max_len} against {lit_chars}-character literal `{}` (condition can never match).",
                lit_word.text
            ),
            primary_span: lit_word.span,
            help: Some(
                r#"In `cmd.exe`, `\` does not escape `\`: compare single-character trailing-slash slices against `"\"`, not `"\\"`."#
                    .to_owned(),
            ),
            fix,
        });
    } else if lit_unq.is_empty()
        && if_stmt.negated == NegationMode::Normal
        && matches!(op, ComparisonOp::DoubleEquals | ComparisonOp::Equ)
        && expr_strips_var_slice(&if_stmt.then_branch, &var_upper, script_text)
    {
        diags.push(Diagnostic {
            rule_id: RuleId::new("CMD2030"),
            severity: Severity::Warning,
            message: format!(
                "`IF` checks that `{var_upper}` slice is empty (`\"\"`) and then slices `{var_upper}` in the `then` branch, evaluating to literal modifier text."
            ),
            primary_span: if_stmt.span,
            help: Some(format!(
                r#"Test `IF "%{var_upper}:~-1%"=="\"` (or `IF DEFINED {var_upper}`) before stripping `{var_upper}:~0,-1`."#
            )),
            fix: None,
        });
    }
}

/// Parses `%VAR:~offset,len%` / `!VAR:~offset,len!` (with non-negative `len`) or `%VAR:~-N%` / `!VAR:~-N!`
/// into `(VAR_UPPER, max_char_length)`.
///
/// # Arguments
/// * `unquoted` - Unquoted `IF` operand text.
///
/// # Returns
/// `Some((uppercase_var_name, max_char_len))` when `unquoted` is a single bounded-length slice.
#[must_use]
fn parse_fixed_max_len_var_slice(unquoted: &str) -> Option<(String, usize)> {
    let inner = unquoted
        .strip_prefix('%')
        .and_then(|s| s.strip_suffix('%'))
        .or_else(|| unquoted.strip_prefix('!').and_then(|s| s.strip_suffix('!')))?;
    if inner.contains(['%', '!']) {
        return None;
    }
    let (var_part, slice_spec) = inner.split_once(":~")?;
    if var_part.is_empty()
        || !var_part
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_')
    {
        return None;
    }
    if let Some((_, len_str)) = slice_spec.split_once(',') {
        let max_len = len_str.trim().parse::<usize>().ok()?;
        Some((var_part.to_ascii_uppercase(), max_len))
    } else {
        let neg_str = slice_spec.trim().strip_prefix('-')?;
        let suffix_len = neg_str.parse::<usize>().ok().filter(|&n| n > 0)?;
        Some((var_part.to_ascii_uppercase(), suffix_len))
    }
}

/// Checks whether `expr` contains a `:~` slice on `var_upper` inside `script_text`.
///
/// # Arguments
/// * `expr` - Candidate `then`-branch [`CommandExpr`].
/// * `var_upper` - Uppercase variable name.
/// * `script_text` - Full decoded script source text.
///
/// # Returns
/// `true` if `expr`'s source slice references `%VAR:~` or `!VAR:~`.
#[must_use]
fn expr_strips_var_slice(expr: &CommandExpr, var_upper: &str, script_text: &str) -> bool {
    let sp = expr.span();
    let upper = script_text
        .get(sp.start.0..sp.end.0)
        .unwrap_or("")
        .to_ascii_uppercase();
    upper.contains(&format!("%{var_upper}:~")) || upper.contains(&format!("!{var_upper}:~"))
}

/// Inspects a [`ForStatement`] body while tracking loop-cleared variables (`CMD3016`).
///
/// # Arguments
/// * `for_stmt` - [`ForStatement`] AST node.
/// * `state` - Mutable [`HazardFlowState`].
fn check_hazard_for_stmt(for_stmt: &ForStatement, state: &mut HazardFlowState<'_>) {
    let saved_cleared = state.active_loop_cleared_vars.clone();
    collect_cleared_vars_in_span(
        for_stmt.body.span(),
        state.script_text,
        &mut state.active_loop_cleared_vars,
    );
    state.for_depth = state.for_depth.saturating_add(1);
    check_hazard_expr(&for_stmt.body, state);
    state.for_depth = state.for_depth.saturating_sub(1);
    state.active_loop_cleared_vars = saved_cleared;
}

/// Collects uppercase variable names cleared via `SET "VAR="` or `SET VAR=` within `span`.
///
/// # Arguments
/// * `span` - Loop body [`Span`].
/// * `script_text` - Full decoded script source text.
/// * `out` - Destination uppercase variable set.
fn collect_cleared_vars_in_span(span: Span, script_text: &str, out: &mut BTreeSet<String>) {
    let slice = script_text.get(span.start.0..span.end.0).unwrap_or("");
    for line in slice.lines() {
        let trimmed = line.trim();
        let upper = trimmed.to_ascii_uppercase();
        if let Some(after_set) = upper.strip_prefix("SET ") {
            let unq = strip_set_outer_quotes(after_set.trim_start());
            if let Some((lhs, rhs)) = unq.split_once('=')
                && rhs.trim().is_empty()
            {
                out.insert(lhs.trim().to_owned());
            }
        }
    }
}

/// Analyzes a [`SimpleCommand`] for `CMD1020`, `CMD2031`, `CMD3014`, `CMD3016`, and `CMD3017`.
///
/// # Arguments
/// * `simple` - [`SimpleCommand`] AST node.
/// * `state` - Mutable [`HazardFlowState`].
fn check_hazard_simple_cmd(simple: &SimpleCommand, state: &mut HazardFlowState<'_>) {
    let prog_upper = simple.program.unquoted().to_ascii_uppercase();

    if simple.program.quoted
        && let Some(var_up) = extract_single_var_upper(simple.program.unquoted())
        && state.embedded_arg_vars.contains(&var_up)
    {
        emit_quoted_embedded_args_diag(&simple.program, &var_up, state.diags);
    }

    match prog_upper.as_str() {
        "SETLOCAL" => {
            state.has_setlocal = true;
        }
        "ENDLOCAL" => {
            state.has_endlocal = true;
            state.unobserved_path_span = None;
            state.active_stack_guard = false;
        }
        "SET" => check_hazard_set_cmd(simple, state),
        "PATH" => {
            if state.has_setlocal && !state.has_endlocal && !simple.raw_tail.trim().is_empty() {
                state.unobserved_path_span = Some(simple.span);
            }
        }
        "CALL" => {
            state.unobserved_path_span = None;
            check_hazard_call_cmd(simple, state);
            check_unbounded_accum_args(&simple.arguments, state);
        }
        "ECHO" | "REM" | "GOTO" | "EXIT" | "SHIFT" | "PUSHD" | "POPD" | "CD" | "CHDIR" => {}
        _ => {
            state.unobserved_path_span = None;
            check_unbounded_accum_args(&simple.arguments, state);
        }
    }
}

/// Checks `SET` assignments for `CMD1020`, `CMD2031`, `CMD3014`, `CMD3016`, and `CMD3017`.
///
/// # Arguments
/// * `simple` - `SET` [`SimpleCommand`].
/// * `state` - Mutable [`HazardFlowState`].
fn check_hazard_set_cmd(simple: &SimpleCommand, state: &mut HazardFlowState<'_>) {
    let trimmed = simple.raw_tail.trim_start();
    if trimmed.is_empty()
        || simple
            .arguments
            .first()
            .is_some_and(|a| matches!(a.unquoted().to_ascii_uppercase().as_str(), "/A" | "/P"))
    {
        return;
    }
    let unquoted = strip_set_outer_quotes(trimmed);
    let Some((raw_name, raw_val)) = unquoted.split_once('=') else {
        return;
    };
    let clean_upper = raw_name.trim().to_ascii_uppercase();
    if clean_upper.is_empty() {
        return;
    }

    if raw_val.contains(TAB_CHAR) {
        let clean_name = raw_name.trim();
        let fix = raw_val.ends_with(TAB_CHAR).then(|| SuggestedFix {
            description: "Strip trailing literal TAB from `SET` value".to_owned(),
            span: simple.span,
            replacement: format!(
                r#"SET "{clean_name}={}""#,
                raw_val.trim_end_matches(TAB_CHAR)
            ),
        });
        state.diags.push(Diagnostic {
            rule_id: RuleId::new("CMD1020"),
            severity: Severity::Warning,
            message: format!(
                "Literal TAB (`0x09`) character embedded in `SET {clean_name}=...` value."
            ),
            primary_span: simple.raw_tail_span,
            help: Some("Remove literal TAB characters from `SET` variable assignments.".to_owned()),
            fix,
        });
    }

    update_set_flow_tracking(simple, &clean_upper, raw_val, state);
}

/// Updates flow-sensitive tracking (`CMD2031`, `CMD3014`, `CMD3016`, `CMD3017`) for `SET <clean_upper>=<raw_val>`.
///
/// # Arguments
/// * `simple` - `SET` [`SimpleCommand`].
/// * `clean_upper` - Trimmed uppercase target variable name.
/// * `raw_val` - Raw right-hand-side value string.
/// * `state` - Mutable [`HazardFlowState`].
fn update_set_flow_tracking(
    simple: &SimpleCommand,
    clean_upper: &str,
    raw_val: &str,
    state: &mut HazardFlowState<'_>,
) {
    let val_trimmed = raw_val.trim();
    if val_trimmed.is_empty() {
        state.embedded_arg_vars.remove(clean_upper);
        if clean_upper == "STACK" {
            state.active_stack_guard = false;
        }
        return;
    }

    if value_has_command_and_embedded_args(val_trimmed) {
        state.embedded_arg_vars.insert(clean_upper.to_owned());
    } else {
        state.embedded_arg_vars.remove(clean_upper);
    }

    if state.has_setlocal && !state.has_endlocal {
        if state.first_env_export_span.is_none() {
            state.first_env_export_span = Some(simple.span);
        }
        if clean_upper == "PATH" {
            state.unobserved_path_span = Some(simple.span);
        }
    }

    if state.for_depth > 0
        && !state.active_loop_cleared_vars.contains(clean_upper)
        && is_self_space_arg_append(clean_upper, val_trimmed)
    {
        state
            .loop_accum_vars
            .entry(clean_upper.to_owned())
            .or_insert(simple.span);
    }

    check_caller_context_set_clobber(simple.span, clean_upper, val_trimmed, state);
}

/// Checks `CMD3017` on `SET` mutations to `SCRIPT_DIR`, `THIS_FILE`, `LIBSCRIPT_ROOT_DIR`, and `STACK`.
///
/// # Arguments
/// * `span` - `SET` command [`Span`].
/// * `clean_upper` - Uppercase variable name.
/// * `val_trimmed` - Non-empty trimmed RHS value.
/// * `state` - Mutable [`HazardFlowState`].
fn check_caller_context_set_clobber(
    span: Span,
    clean_upper: &str,
    val_trimmed: &str,
    state: &mut HazardFlowState<'_>,
) {
    if !state.has_setlocal && matches!(clean_upper, "SCRIPT_DIR" | "THIS_FILE") {
        state.diags.push(Diagnostic {
            rule_id: RuleId::new("CMD3017"),
            severity: Severity::Warning,
            message: format!(
                "Assigning `{clean_upper}` without `SETLOCAL` overwrites the caller's `{clean_upper}` frame variable after `CALL` returns."
            ),
            primary_span: span,
            help: Some(format!(
                "Add `SETLOCAL` near the top of the script before setting `{clean_upper}`."
            )),
            fix: None,
        });
    } else if clean_upper == "LIBSCRIPT_ROOT_DIR"
        && val_trimmed.contains("..")
        && state.if_depth == 0
        && !state
            .script_text
            .to_ascii_uppercase()
            .contains("DEFINED LIBSCRIPT_ROOT_DIR")
    {
        state.diags.push(Diagnostic {
            rule_id: RuleId::new("CMD3017"),
            severity: Severity::Warning,
            message: "Unconditionally overwriting `LIBSCRIPT_ROOT_DIR` with a relative `..` path clobbers caller root resolution.".to_owned(),
            primary_span: span,
            help: Some(
                r#"Guard with `IF NOT DEFINED LIBSCRIPT_ROOT_DIR SET "LIBSCRIPT_ROOT_DIR=..."`."#
                    .to_owned(),
            ),
            fix: None,
        });
    } else if clean_upper == "STACK" {
        let upper_val = val_trimmed.to_ascii_uppercase();
        state.active_stack_guard = ["THIS_FILE", "%~F0", "%0"]
            .into_iter()
            .any(|tok| upper_val.contains(tok));
    }
}

/// Checks `CALL` commands for `CMD2031` (`CALL "%CMD_WITH_ARGS%"`) and `CMD3017` (self-`CALL` under active `STACK`).
///
/// # Arguments
/// * `simple` - `CALL` [`SimpleCommand`].
/// * `state` - Mutable [`HazardFlowState`].
fn check_hazard_call_cmd(simple: &SimpleCommand, state: &mut HazardFlowState<'_>) {
    let Some(first_arg) = simple.arguments.first() else {
        return;
    };
    let unq = first_arg.unquoted();
    if first_arg.quoted
        && let Some(var_up) = extract_single_var_upper(unq)
        && state.embedded_arg_vars.contains(&var_up)
    {
        emit_quoted_embedded_args_diag(first_arg, &var_up, state.diags);
    }

    if state.active_stack_guard && is_self_script_reference(unq) {
        state.diags.push(Diagnostic {
            rule_id: RuleId::new("CMD3017"),
            severity: Severity::Warning,
            message: format!(
                "Self-invocation `CALL {}` while `STACK` recursion guard contains `THIS_FILE` will immediately trip the guard in the child call.",
                first_arg.text
            ),
            primary_span: simple.span,
            help: Some(
                "Clear or pop `STACK` (or jump via `CALL :subroutine`) before re-invoking the current script."
                    .to_owned(),
            ),
            fix: None,
        });
    }
}

/// Emits `CMD2031` when a variable holding `<command> <flags>` is invoked wrapped in a single `"..."` pair.
///
/// # Arguments
/// * `word` - Quoted [`SpannedWord`] invoking the variable.
/// * `var_upper` - Uppercase variable name.
/// * `diags` - Destination diagnostic accumulator.
fn emit_quoted_embedded_args_diag(
    word: &SpannedWord,
    var_upper: &str,
    diags: &mut Vec<Diagnostic>,
) {
    diags.push(Diagnostic {
        rule_id: RuleId::new("CMD2031"),
        severity: Severity::Error,
        message: format!(
            "Variable `{var_upper}` contains embedded command arguments, so `{}` treats the arguments as part of the filename.",
            word.text
        ),
        primary_span: word.span,
        help: Some(format!(
            "Quote only the executable path when assigning `{var_upper}` and invoke `{}` without outer quotes.",
            word.unquoted()
        )),
        fix: None,
    });
}

/// Checks `CMD3016`: flags unquoted `%ACC%` / `!ACC!` expansions of loop-accumulated variables in command arguments.
///
/// # Arguments
/// * `args` - Command [`SpannedWord`] arguments.
/// * `state` - Mutable [`HazardFlowState`].
fn check_unbounded_accum_args(args: &[SpannedWord], state: &mut HazardFlowState<'_>) {
    if state.loop_accum_vars.is_empty() {
        return;
    }
    for arg in args.iter().filter(|a| !a.quoted) {
        if let Some(var_up) = extract_single_var_upper(arg.unquoted())
            && state.loop_accum_vars.contains_key(&var_up)
        {
            state.diags.push(Diagnostic {
                rule_id: RuleId::new("CMD3016"),
                severity: Severity::Info,
                message: format!(
                    "Unbounded `FOR`-loop accumulator `{}` expanded onto command line can exceed `cmd.exe`'s 8,191-character limit.",
                    arg.text
                ),
                primary_span: arg.span,
                help: Some(
                    "Invoke the command inside the `FOR` loop per item/batch or pass arguments via an `@response` file."
                        .to_owned(),
                ),
                fix: None,
            });
        }
    }
}

/// Emits end-of-script `CMD3014` (`setlocal-swallows-exported-env`) diagnostics when `SETLOCAL`
/// without `ENDLOCAL` discards `PATH` or `env.cmd` exports.
///
/// # Arguments
/// * `state` - Completed [`HazardFlowState`].
fn finalize_hazard_flow(state: &mut HazardFlowState<'_>) {
    if !state.has_setlocal || state.has_endlocal {
        return;
    }
    let export_span = if is_env_export_script_name(state.file_name) {
        state.first_env_export_span.or(state.unobserved_path_span)
    } else {
        state.unobserved_path_span
    };
    if let Some(span) = export_span {
        state.diags.push(Diagnostic {
            rule_id: RuleId::new("CMD3014"),
            severity: Severity::Warning,
            message: "`SETLOCAL` without a matching `ENDLOCAL` discards `PATH` / exported environment updates when this script exits.".to_owned(),
            primary_span: span,
            help: Some(
                r#"Tunnel exported variables before `EXIT /B`: `ENDLOCAL & SET "PATH=%PATH%"`."#
                    .to_owned(),
            ),
            fix: None,
        });
    }
}

/// Checks whether `file_name` is an environment export script (`env.cmd`, `env.bat`, `*_env.cmd`, `*-env.bat`).
///
/// # Arguments
/// * `file_name` - Script file name or path.
///
/// # Returns
/// `true` if the basename denotes an environment setup script.
#[must_use]
fn is_env_export_script_name(file_name: &str) -> bool {
    let base = file_name
        .rsplit([BS_CHAR, '/'])
        .next()
        .unwrap_or(file_name)
        .to_ascii_lowercase();
    ["env.cmd", "env.bat"]
        .into_iter()
        .any(|exact| base == exact)
        || ["_env.cmd", "_env.bat", "-env.cmd", "-env.bat"]
            .into_iter()
            .any(|suf| base.ends_with(suf))
}

/// Checks whether `for_stmt` is a `FOR /F` command-capture loop (`IN ('cmd')` or ``IN (`cmd`)``).
///
/// # Arguments
/// * `for_stmt` - [`ForStatement`] AST node.
///
/// # Returns
/// `true` if `for_stmt` captures stdout of a child command via `FOR /F`.
#[must_use]
fn is_for_f_command_capture(for_stmt: &ForStatement) -> bool {
    let ForVariant::ParsedLines(ref opts) = for_stmt.variant else {
        return false;
    };
    let trimmed = for_stmt.in_set_raw.trim();
    let delim = if opts.use_backq { '`' } else { '\'' };
    trimmed.len() >= 2 && trimmed.starts_with(delim) && trimmed.ends_with(delim)
}

/// Checks whether an [`IfCondition`] tests `ERRORLEVEL` (either `IF [NOT] ERRORLEVEL N` or `%ERRORLEVEL%` / `!ERRORLEVEL!`).
///
/// # Arguments
/// * `cond` - [`IfCondition`] AST node.
///
/// # Returns
/// `true` if `cond` reads `ERRORLEVEL`.
#[must_use]
pub(super) fn if_condition_reads_errorlevel(cond: &IfCondition) -> bool {
    match cond {
        IfCondition::ErrorLevel { .. } => true,
        IfCondition::Compare { left, right, .. } => {
            left.text.to_ascii_uppercase().contains("ERRORLEVEL")
                || right.text.to_ascii_uppercase().contains("ERRORLEVEL")
        }
        IfCondition::Exist { .. }
        | IfCondition::Defined { .. }
        | IfCondition::CmdExtVersion { .. } => false,
    }
}

/// Branch polarity where a guarded variable is guaranteed non-empty.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum IfGuardBranch {
    /// Variable is non-empty inside `then_branch`.
    DefinedInThen,
    /// Variable is non-empty inside `else_branch` (or after `IF` when `then_branch` exits).
    DefinedInElse,
}

/// Extracts `(VAR_UPPER, IfGuardBranch)` from an `IF DEFINED` or `IF [NOT] "%VAR%"==""` guard.
///
/// # Arguments
/// * `if_stmt` - [`IfStatement`] AST node.
///
/// # Returns
/// `Some((uppercase_var, branch_polarity))` if `if_stmt` guards a variable.
#[must_use]
pub(super) fn extract_if_guard_var(if_stmt: &IfStatement) -> Option<(String, IfGuardBranch)> {
    match &if_stmt.condition {
        IfCondition::Defined { var_name } => {
            let branch = match if_stmt.negated {
                NegationMode::Normal => IfGuardBranch::DefinedInThen,
                NegationMode::Negated => IfGuardBranch::DefinedInElse,
            };
            Some((var_name.unquoted().to_ascii_uppercase(), branch))
        }
        IfCondition::Compare {
            left, op, right, ..
        } if matches!(
            op,
            ComparisonOp::DoubleEquals | ComparisonOp::Equ | ComparisonOp::Neq
        ) =>
        {
            let var_up = if right.unquoted().is_empty() {
                extract_single_var_upper(left.unquoted())
            } else if left.unquoted().is_empty() {
                extract_single_var_upper(right.unquoted())
            } else {
                None
            }?;
            let in_then = (*op == ComparisonOp::Neq && if_stmt.negated == NegationMode::Normal)
                || (*op != ComparisonOp::Neq && if_stmt.negated == NegationMode::Negated);
            let branch = if in_then {
                IfGuardBranch::DefinedInThen
            } else {
                IfGuardBranch::DefinedInElse
            };
            Some((var_up, branch))
        }
        IfCondition::ErrorLevel { .. }
        | IfCondition::Exist { .. }
        | IfCondition::CmdExtVersion { .. }
        | IfCondition::Compare { .. } => None,
    }
}

/// Checks whether `expr` unconditionally exits or jumps (`EXIT` or `GOTO`).
///
/// # Arguments
/// * `expr` - Candidate branch [`CommandExpr`].
///
/// # Returns
/// `true` if `expr` terminates straight-line fallthrough.
#[must_use]
pub(super) fn expr_terminates(expr: &CommandExpr) -> bool {
    match expr {
        CommandExpr::Simple(s) => {
            matches!(
                s.program.unquoted().to_ascii_uppercase().as_str(),
                "EXIT" | "GOTO"
            )
        }
        CommandExpr::Block(b) => b
            .body
            .iter()
            .rev()
            .find_map(|st| match st {
                Statement::Command(c) => Some(expr_terminates(c)),
                Statement::Empty(_) | Statement::Rem(_) | Statement::Label(_) => None,
            })
            .unwrap_or(false),
        CommandExpr::If(_)
        | CommandExpr::For(_)
        | CommandExpr::Seq { .. }
        | CommandExpr::And { .. }
        | CommandExpr::Or { .. }
        | CommandExpr::Pipe { .. } => false,
    }
}

/// Extracts `Some(UPPER_NAME)` when `text` is a single `%VAR%` or `!VAR!` reference without modifiers.
///
/// # Arguments
/// * `text` - Unquoted token string.
///
/// # Returns
/// `Some(UPPER_NAME)` if `text` is `%VAR%` or `!VAR!`.
#[must_use]
fn extract_single_var_upper(text: &str) -> Option<String> {
    let inner = text
        .strip_prefix('%')
        .and_then(|s| s.strip_suffix('%'))
        .or_else(|| text.strip_prefix('!').and_then(|s| s.strip_suffix('!')))?;
    (!inner.is_empty()
        && !inner.contains([':', '%', '!'])
        && inner.chars().all(|c| c.is_ascii_alphanumeric() || c == '_'))
    .then(|| inner.to_ascii_uppercase())
}

/// Checks whether a `SET` RHS value looks like `<script_or_exe> <flag_or_label_args>` (`CMD2031`).
///
/// # Arguments
/// * `val` - Trimmed `SET` value string.
///
/// # Returns
/// `true` if `val` starts with an executable/script reference followed by whitespace and flag/label args.
#[must_use]
fn value_has_command_and_embedded_args(val: &str) -> bool {
    let tokens = split_respecting_quotes(val);
    let (Some(first), Some(second)) = (tokens.first(), tokens.get(1)) else {
        return false;
    };
    let first_clean = first.trim_matches('"').to_ascii_lowercase();
    let looks_like_cmd = [".cmd", ".bat", ".exe"]
        .into_iter()
        .any(|ext| first_clean.ends_with(ext))
        || is_self_script_reference(&first_clean);
    let second_clean = second.trim_matches('"');
    looks_like_cmd && second_clean.starts_with(['-', '/', ':'])
}

/// Splits `s` on ASCII whitespace outside double quotes `"..."`.
///
/// # Arguments
/// * `s` - Input string to split.
///
/// # Returns
/// Vector of whitespace-delimited tokens.
#[must_use]
fn split_respecting_quotes(s: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut in_q = false;
    for ch in s.chars() {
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
    out.push(cur);
    out
}

/// Checks whether `target` refers to the current batch script (`%0`, `%~f0`, `%THIS_FILE%`, `!THIS_FILE!`).
///
/// # Arguments
/// * `target` - Unquoted `CALL` target or command token.
///
/// # Returns
/// `true` if `target` references the currently executing script.
#[must_use]
fn is_self_script_reference(target: &str) -> bool {
    let upper = target.trim_matches('"').to_ascii_uppercase();
    matches!(
        upper.as_str(),
        "%0" | "%~0" | "%~F0" | "%~DPNX0" | "%THIS_FILE%" | "!THIS_FILE!"
    )
}

/// Checks whether `val_trimmed` appends space-separated arguments onto `var_upper` (`!ACC! item` or `%ACC% item`).
///
/// # Arguments
/// * `var_upper` - Uppercase target variable name.
/// * `val_trimmed` - Trimmed RHS value string.
///
/// # Returns
/// `true` if `val_trimmed` begins with `%VAR% ` or `!VAR! `.
#[must_use]
fn is_self_space_arg_append(var_upper: &str, val_trimmed: &str) -> bool {
    let upper_val = val_trimmed.to_ascii_uppercase();
    let pct_prefix = format!("%{var_upper}% ");
    let bang_prefix = format!("!{var_upper}! ");
    upper_val.starts_with(&pct_prefix) || upper_val.starts_with(&bang_prefix)
}
