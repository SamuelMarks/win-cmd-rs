//! Extended compound-block, escaped-pipe, and backslash-quote syntax rules (`CMD1015`, `CMD1017`, `CMD1018`).

use alloc::borrow::ToOwned;
use alloc::format;
use alloc::vec::Vec;

use crate::linter::rules::{Diagnostic, RuleId, Severity, SuggestedFix};
use crate::parser::ast::{CompoundBlock, SimpleCommand, Statement, WordPartKind};
use crate::parser::cst::{CstElement, CstNode, SyntaxKind};
use crate::span::Span;
use crate::types::BS_CHAR;

/// Checks `CMD1015`: flags `( )` [`CompoundBlock`]s containing zero executable commands or `REM` lines.
///
/// # Arguments
/// * `block` - Lowered [`CompoundBlock`] AST node.
/// * `diags` - Destination diagnostic buffer.
pub fn check_empty_compound_block(block: &CompoundBlock, diags: &mut Vec<Diagnostic>) {
    let has_executable_or_rem = block
        .body
        .iter()
        .any(|stmt| matches!(stmt, Statement::Command(_) | Statement::Rem(_)));
    if !has_executable_or_rem {
        let fix = block.redirections.is_empty().then(|| SuggestedFix {
            description: "Insert `REM noop` inside empty compound block".to_owned(),
            span: block.span,
            replacement: "(REM noop)".to_owned(),
        });
        diags.push(Diagnostic {
            rule_id: RuleId::new("CMD1015"),
            severity: Severity::Error,
            message: "Empty `( )` compound block causes a fatal `cmd.exe` syntax error (`) was unexpected at this time.`).".to_owned(),
            primary_span: block.span,
            help: Some("Remove the empty parenthesized block or place a `REM` statement inside it.".to_owned()),
            fix,
        });
    }
}

/// Checks `CMD1017`: flags unquoted caret-escaped pipes or redirections (`^|`, `^>`, `^<`)
/// in non-`ECHO`, non-`SET` commands where literal metacharacters are passed into `argv`.
///
/// # Arguments
/// * `simple` - [`SimpleCommand`] AST node.
/// * `prog_upper` - Uppercase program name.
/// * `diags` - Destination diagnostic buffer.
pub fn check_escaped_pipe_or_redir(
    simple: &SimpleCommand,
    prog_upper: &str,
    diags: &mut Vec<Diagnostic>,
) {
    if matches!(prog_upper, "ECHO" | "SET") {
        return;
    }
    for arg in simple.arguments.iter().filter(|a| !a.quoted) {
        for part in &arg.parts {
            if part.kind == WordPartKind::CaretEscape
                && matches!(part.text.as_str(), "^|" | "^>" | "^<")
            {
                let unescaped = part.text.get(1..).unwrap_or("");
                diags.push(Diagnostic {
                    rule_id: RuleId::new("CMD1017"),
                    severity: Severity::Warning,
                    message: format!(
                        "Caret-escaped `{}` outside `FOR /F` passes a literal `{unescaped}` argument instead of piping or redirecting.",
                        part.text
                    ),
                    primary_span: part.span,
                    help: Some(format!(
                        "Remove the `^` escape to use `{unescaped}` as a real shell operator, or wrap in quotes if a literal `{unescaped}` is intended."
                    )),
                    fix: Some(SuggestedFix {
                        description: format!("Unescape `{}` to `{unescaped}`", part.text),
                        span: part.span,
                        replacement: unescaped.to_owned(),
                    }),
                });
            }
        }
    }
}

/// Checks `CMD1018` across a CST root: detects C-style backslash-escaped quotes (`\"`) that toggle
/// `cmd.exe` quote state mid-word or across exposed operators/redirections.
///
/// # Arguments
/// * `cst_root` - Lossless [`CstNode`] script root.
/// * `diags` - Destination diagnostic buffer.
pub fn check_cst_backslash_quote_inversion(cst_root: &CstNode, diags: &mut Vec<Diagnostic>) {
    for node in cst_root.descendant_nodes() {
        if node.kind == SyntaxKind::WordNode {
            if let Some(span) = find_intra_word_backslash_quote_span(node) {
                emit_cmd1018(span, diags);
            }
        } else if matches!(
            node.kind,
            SyntaxKind::SimpleCommand | SyntaxKind::BinaryCommandExpr
        ) && let Some(span) = find_split_statement_backslash_quote_span(node)
        {
            emit_cmd1018(span, diags);
        }
    }
}

/// Emits a `CMD1018` (`backslash-quote-inversion`) diagnostic at `span` if not already emitted there.
///
/// # Arguments
/// * `span` - Source [`Span`] of the inverted quote token.
/// * `diags` - Destination diagnostic buffer.
fn emit_cmd1018(span: Span, diags: &mut Vec<Diagnostic>) {
    let already = diags
        .iter()
        .any(|d| d.rule_id.as_str() == "CMD1018" && d.primary_span == span);
    if !already {
        diags.push(Diagnostic {
            rule_id: RuleId::new("CMD1018"),
            severity: Severity::Error,
            message: r#"C-style `\"` does not escape quotes in `cmd.exe`; it closes or opens quote mode and exposes interior tokens/operators."#.to_owned(),
            primary_span: span,
            help: Some(r#"Avoid `\"` inside double-quoted `cmd.exe` strings (e.g., use `""`, single quotes, or `sprintf("%c", 34)` in AWK)."#.to_owned()),
            fix: None,
        });
    }
}

/// Checks whether a `SyntaxKind::QuotedStringNode` ends with `\"` (a backslash immediately
/// preceding its closing `"` token).
///
/// # Arguments
/// * `q_node` - [`SyntaxKind::QuotedStringNode`] CST node.
///
/// # Returns
/// `true` if `q_node` is a closed `"..."` token whose last interior character is `\`.
#[must_use]
fn quoted_node_ends_with_backslash(q_node: &CstNode) -> bool {
    let src = q_node.to_source_string();
    src.strip_suffix('"')
        .is_some_and(|without_close| without_close.len() >= 2 && without_close.ends_with(BS_CHAR))
}

/// Checks whether a `SyntaxKind::WordNode` contains a C-style `\"` transition directly adjacent
/// to another sub-word element (e.g., `"say \"hi\""` or `foo\"bar"`).
///
/// # Arguments
/// * `word_node` - [`SyntaxKind::WordNode`] CST node.
///
/// # Returns
/// `Some(Span)` of the inverted sub-word element if detected, else `None`.
#[must_use]
fn find_intra_word_backslash_quote_span(word_node: &CstNode) -> Option<Span> {
    for (first, second) in word_node
        .children
        .iter()
        .zip(word_node.children.iter().skip(1))
    {
        if first.as_node().is_some_and(quoted_node_ends_with_backslash) {
            return Some(first.span());
        }
        if first
            .as_token()
            .is_some_and(|t| t.kind == SyntaxKind::LiteralToken && t.text.ends_with(BS_CHAR))
            && second.as_node().is_some()
        {
            return Some(second.span());
        }
    }
    None
}

/// Detects `\"` quote-state inversion split across redirections or binary operators
/// within a `SimpleCommand` or `BinaryCommandExpr` (such as `awk "{ print \" > \" }"`).
///
/// # Arguments
/// * `stmt_node` - [`SyntaxKind::SimpleCommand`] or [`SyntaxKind::BinaryCommandExpr`] node.
///
/// # Returns
/// `Some(Span)` of the first `\"`-terminated `QuotedStringNode` if split inversion is detected.
#[must_use]
fn find_split_statement_backslash_quote_span(stmt_node: &CstNode) -> Option<Span> {
    let mut open_bs_quote_span: Option<Span> = None;
    let mut saw_operator_or_redir = false;

    for el in &stmt_node.children {
        match el {
            CstElement::Token(tok) if tok.kind == SyntaxKind::OperatorToken => {
                if open_bs_quote_span.is_some() {
                    saw_operator_or_redir = true;
                }
            }
            CstElement::Node(child) if child.kind == SyntaxKind::RedirectionNode => {
                if let Some(first_span) = open_bs_quote_span {
                    if child.to_source_string().contains("\\\"") {
                        return Some(first_span);
                    }
                    saw_operator_or_redir = true;
                }
            }
            CstElement::Node(child) => {
                if let Some(first_span) = open_bs_quote_span {
                    if saw_operator_or_redir && child.to_source_string().contains("\\\"") {
                        return Some(first_span);
                    }
                } else if let Some(q_span) = standalone_expr_bs_quote_span(child) {
                    open_bs_quote_span = Some(q_span);
                }
            }
            CstElement::Token(_) => {}
        }
    }
    None
}

/// Returns `Some(Span)` if `node` contains a `QuotedStringNode` ending in `\"` whose interior
/// looks like a code/filter expression (`{`, `(`, `=`, ` `, `;`, `$`) rather than a Windows drive path.
///
/// # Arguments
/// * `node` - Candidate [`CstNode`].
///
/// # Returns
/// `Some(Span)` when `node` contains a non-path `\"` quote token.
#[must_use]
fn standalone_expr_bs_quote_span(node: &CstNode) -> Option<Span> {
    for q in node
        .descendant_nodes()
        .into_iter()
        .filter(|n| n.kind == SyntaxKind::QuotedStringNode && quoted_node_ends_with_backslash(n))
    {
        let src = q.to_source_string();
        let inner = src.get(1..src.len().saturating_sub(2)).unwrap_or("");
        if inner.contains(['{', '(', '=', ' ', ';', '$']) && !inner.contains(":\\") {
            return Some(q.span);
        }
    }
    None
}
