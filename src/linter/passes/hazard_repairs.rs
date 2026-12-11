//! Extended batch-hazard CST auto-repair pass (`BatchHazardRepairPass`).
//!
//! Implements lossless, idempotent CST auto-fixers for `CMD1020`, `CMD2016`, `CMD2021`,
//! `CMD2022`, `CMD2023`, `CMD2025`, `CMD2026`, `CMD2027`, `CMD2028`, `CMD2029`, `CMD2030`,
//! `CMD3014`, `CMD4011`, `CMD4013`, `CMD4014`, `CMD4015`, `CMD4017`, `CMD4018`, and `CMD4019`.

use alloc::borrow::ToOwned;
use alloc::collections::BTreeSet;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use crate::linter::directives::WELL_KNOWN_ENV_VARS;
use crate::linter::passes::batch_hazards::{extract_program_stem_upper, sub_span};
use crate::linter::passes::tool_hazards::{
    build_clean_for_f_tab_escape_fix, find_unnormalized_awk_path_var,
};
use crate::linter::rewriter::{CstRewriteRule, RewriteContext};
use crate::linter::rules::{FixApplicability, RuleId};
use crate::parser::cst::{CstElement, CstNode, CstToken, SyntaxKind};
use crate::parser::modifiers::strip_set_outer_quotes;
use crate::parser::peg::parse_script_cst;
use crate::span::Span;
use crate::types::{BS_CHAR, CRLF, DelayedExpansionMode, ShellDialect, TAB_CHAR};

/// CST traversal scope for `BatchHazardRepairPass`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RepairScope {
    /// Standard top-level or block command scope.
    Normal,
    /// Inside an `IF [NOT] EXIST` branch (`CMD4015` already guarded).
    InsideExistGuard,
    /// Inside a regex/script command where quoted `^` is preserved (`CMD2029` skipped).
    RegexCommand,
}

/// Mutable dataflow state tracked during `BatchHazardRepairPass` traversal.
struct RepairTracker {
    /// Active delayed expansion mode.
    delayed: DelayedExpansionMode,
    /// Nesting depth inside `IF` or `FOR` branches.
    branch_depth: usize,
    /// Uppercase variables guaranteed non-empty or guarded by `IF DEFINED` (`CMD2021`).
    known_defined_vars: BTreeSet<String>,
    /// Uppercase variables stripped via `:~0,-1` (`CMD2023`).
    stripped_dir_vars: BTreeSet<String>,
}

impl RepairTracker {
    /// Constructs a new [`RepairTracker`] seeded from `initial_delayed`.
    ///
    /// # Arguments
    /// * `initial_delayed` - Initial [`DelayedExpansionMode`] from [`RewriteContext`].
    ///
    /// # Returns
    /// Fresh [`RepairTracker`].
    fn new(initial_delayed: DelayedExpansionMode) -> Self {
        let mut known_defined_vars = BTreeSet::new();
        for &wk in WELL_KNOWN_ENV_VARS {
            known_defined_vars.insert(wk.to_owned());
        }
        Self {
            delayed: initial_delayed,
            branch_depth: 0,
            known_defined_vars,
            stripped_dir_vars: BTreeSet::new(),
        }
    }
}

/// Lossless CST rewrite pass repairing extended Windows NT `cmd.exe` hazards.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct BatchHazardRepairPass;

impl CstRewriteRule for BatchHazardRepairPass {
    /// Returns the primary [`RuleId`] (`CMD2026`) associated with this pass.
    ///
    /// # Returns
    /// `RuleId("CMD2026")`.
    fn rule_id(&self) -> RuleId {
        RuleId::new("CMD2026")
    }

    /// Returns the static pass name.
    ///
    /// # Returns
    /// `"BatchHazardRepairPass"`.
    fn name(&self) -> &'static str {
        "BatchHazardRepairPass"
    }

    /// Applies extended hazard CST rewrites across `root` according to `ctx.fix_safety`.
    ///
    /// # Arguments
    /// * `root` - Script root [`CstNode`].
    /// * `ctx` - Mutable [`RewriteContext`].
    ///
    /// # Returns
    /// Rewritten [`CstNode`].
    fn rewrite_script(&self, root: &CstNode, ctx: &mut RewriteContext) -> CstNode {
        if ctx
            .linter_config
            .as_ref()
            .is_some_and(|c| c.dialect == ShellDialect::MsDos622)
        {
            return root.clone();
        }
        let mut tracker = RepairTracker::new(ctx.delayed_expansion);
        let rewritten = rewrite_hazard_node(root, ctx, &mut tracker, RepairScope::Normal);
        maybe_inject_cmd3014_endlocal_path_tunnel(&rewritten, ctx)
    }
}

/// Returns the trailing [`SyntaxKind::Newline`] slice attached to `node`, if present.
///
/// # Arguments
/// * `node` - Original statement [`CstNode`].
///
/// # Returns
/// Trailing newline text (`"\r\n"`, `"\n"`, `"\r"`, or `""`).
#[must_use]
fn extract_trailing_newline(node: &CstNode) -> &str {
    node.children
        .last()
        .and_then(CstElement::as_token)
        .filter(|t| t.kind == SyntaxKind::Newline)
        .map_or("", |t| t.text.as_str())
}

/// Wraps a synthesized single-statement batch snippet into a replacement [`CstNode`],
/// preserving any trailing newline token attached to `orig_node`.
///
/// # Arguments
/// * `snippet` - Valid single-statement batch source text (without trailing newline).
/// * `orig_node` - Original statement [`CstNode`] being replaced.
/// * `ctx` - Active [`RewriteContext`].
///
/// # Returns
/// Replacement statement [`CstNode`].
#[must_use]
fn parse_statement_snippet(snippet: &str, orig_node: &CstNode, ctx: &RewriteContext) -> CstNode {
    let nl = extract_trailing_newline(orig_node);
    let full = format!("{}{nl}", snippet.trim_end_matches(['\r', '\n']));
    let parsed = parse_script_cst(ctx.source_id, &full, ctx.exec_context);
    CstNode::new(orig_node.kind, orig_node.span, parsed.root.children)
}

/// Constructs a replacement word [`CstNode`] preserving `orig_word.kind` and `orig_word.span`.
///
/// # Arguments
/// * `word_src` - Replacement word source text.
/// * `orig_word` - Original [`CstNode`] being replaced.
/// * `_ctx` - Active [`RewriteContext`].
///
/// # Returns
/// Replacement [`CstNode`].
#[must_use]
fn parse_word_snippet(word_src: &str, orig_word: &CstNode, _ctx: &RewriteContext) -> CstNode {
    CstNode::new(
        orig_word.kind,
        orig_word.span,
        alloc::vec![CstElement::Token(CstToken::new(
            SyntaxKind::LiteralToken,
            word_src.to_owned(),
            orig_word.span,
        ))],
    )
}

/// Recursively walks and rewrites CST nodes for extended batch hazards.
///
/// # Arguments
/// * `node` - Current [`CstNode`].
/// * `ctx` - Mutable [`RewriteContext`].
/// * `tracker` - Mutable [`RepairTracker`].
/// * `scope` - Current [`RepairScope`].
///
/// # Returns
/// Rewritten [`CstNode`].
fn rewrite_hazard_node(
    node: &CstNode,
    ctx: &mut RewriteContext,
    tracker: &mut RepairTracker,
    scope: RepairScope,
) -> CstNode {
    match node.kind {
        SyntaxKind::IfStatement => rewrite_hazard_if_stmt(node, ctx, tracker, scope),
        SyntaxKind::ForStatement => rewrite_hazard_for_stmt(node, ctx, tracker, scope),
        SyntaxKind::SimpleCommand => rewrite_hazard_simple_cmd(node, ctx, tracker, scope),
        SyntaxKind::WordNode | SyntaxKind::SetAssignmentNode => {
            rewrite_hazard_word_node(node, ctx, tracker, scope)
        }
        SyntaxKind::Script
        | SyntaxKind::EmptyStatement
        | SyntaxKind::LabelStatement
        | SyntaxKind::DoubleColonComment
        | SyntaxKind::RemStatement
        | SyntaxKind::CompoundBlock
        | SyntaxKind::IfConditionNode
        | SyntaxKind::ElseClauseNode
        | SyntaxKind::ForSetNode
        | SyntaxKind::BinaryCommandExpr
        | SyntaxKind::RedirectionNode
        | SyntaxKind::QuotedStringNode
        | SyntaxKind::ErrorNode
        | SyntaxKind::Whitespace
        | SyntaxKind::Newline
        | SyntaxKind::CaretLineContinuation
        | SyntaxKind::BrokenCaretContinuation
        | SyntaxKind::BomToken
        | SyntaxKind::AtSign
        | SyntaxKind::Colon
        | SyntaxKind::DoubleColon
        | SyntaxKind::Keyword
        | SyntaxKind::SwitchToken
        | SyntaxKind::OperatorToken
        | SyntaxKind::RedirectOpToken
        | SyntaxKind::OpenParen
        | SyntaxKind::CloseParen
        | SyntaxKind::DoubleQuote
        | SyntaxKind::EchoDelimiterToken
        | SyntaxKind::LiteralToken
        | SyntaxKind::CaretEscapeToken
        | SyntaxKind::EnvVarToken
        | SyntaxKind::DelayedVarToken
        | SyntaxKind::PositionalParamToken
        | SyntaxKind::ForVarToken
        | SyntaxKind::InvalidModifierVarToken
        | SyntaxKind::PercentLiteralToken
        | SyntaxKind::UnclosedVarToken
        | SyntaxKind::CommentTextToken => rewrite_generic_children(node, ctx, tracker, scope),
    }
}

/// Rewrites child elements of `node` generically without special node-head semantics.
///
/// # Arguments
/// * `node` - Current [`CstNode`].
/// * `ctx` - Mutable [`RewriteContext`].
/// * `tracker` - Mutable [`RepairTracker`].
/// * `scope` - Current [`RepairScope`].
///
/// # Returns
/// Reconstructed [`CstNode`].
fn rewrite_generic_children(
    node: &CstNode,
    ctx: &mut RewriteContext,
    tracker: &mut RepairTracker,
    scope: RepairScope,
) -> CstNode {
    let mut children = Vec::with_capacity(node.children.len());
    for el in &node.children {
        match el {
            CstElement::Token(t) => children.push(CstElement::Token(t.clone())),
            CstElement::Node(c) => {
                children.push(CstElement::Node(rewrite_hazard_node(
                    c, ctx, tracker, scope,
                )));
            }
        }
    }
    CstNode::new(node.kind, node.span, children)
}

/// Rewrites `IfStatement` nodes: repairs `CMD2030` `"\\"` slice comparisons, `CMD4015` `IF NOT EXIST ... MKLINK /J`,
/// and tracks `IF DEFINED` / `IF [NOT] EXIST` scopes.
///
/// # Arguments
/// * `node` - [`SyntaxKind::IfStatement`] CST node.
/// * `ctx` - Mutable [`RewriteContext`].
/// * `tracker` - Mutable [`RepairTracker`].
/// * `scope` - Enclosing [`RepairScope`].
///
/// # Returns
/// Rewritten [`CstNode`].
fn rewrite_hazard_if_stmt(
    node: &CstNode,
    ctx: &mut RewriteContext,
    tracker: &mut RepairTracker,
    scope: RepairScope,
) -> CstNode {
    if let Some(mklink_fixed) = try_rewrite_cmd4015_if_not_exist_mklink(node, ctx) {
        return mklink_fixed;
    }

    let is_exist_if = if_node_is_exist_check(node);
    let defined_guard = extract_cst_if_defined_var(node);
    let saved_defined = tracker.known_defined_vars.clone();
    if let Some(ref g_var) = defined_guard {
        tracker.known_defined_vars.insert(g_var.clone());
    }
    let branch_scope = if is_exist_if {
        RepairScope::InsideExistGuard
    } else {
        scope
    };

    tracker.branch_depth = tracker.branch_depth.saturating_add(1);
    let mut children = Vec::with_capacity(node.children.len());
    for el in &node.children {
        match el {
            CstElement::Token(t) => children.push(CstElement::Token(t.clone())),
            CstElement::Node(c) if c.kind == SyntaxKind::IfConditionNode => {
                let cond_rw = rewrite_generic_children(c, ctx, tracker, scope);
                children.push(CstElement::Node(try_rewrite_cmd2030_if_cond(&cond_rw, ctx)));
            }
            CstElement::Node(c) => {
                children.push(CstElement::Node(rewrite_hazard_node(
                    c,
                    ctx,
                    tracker,
                    branch_scope,
                )));
            }
        }
    }
    tracker.branch_depth = tracker.branch_depth.saturating_sub(1);
    tracker.known_defined_vars = saved_defined;

    CstNode::new(node.kind, node.span, children)
}

/// Checks whether an `IfStatement` CST node uses an `EXIST` condition.
///
/// # Arguments
/// * `if_node` - [`SyntaxKind::IfStatement`] CST node.
///
/// # Returns
/// `true` if `IfConditionNode` contains `Keyword("EXIST")`.
#[must_use]
fn if_node_is_exist_check(if_node: &CstNode) -> bool {
    if_node
        .child_nodes()
        .find(|n| n.kind == SyntaxKind::IfConditionNode)
        .is_some_and(|cond| {
            cond.children.iter().any(|el| {
                el.as_token().is_some_and(|t| {
                    t.kind == SyntaxKind::Keyword && t.text.eq_ignore_ascii_case("EXIST")
                })
            })
        })
}

/// Extracts `Some(UPPER_VAR)` when `if_node` is a non-negated `IF DEFINED <VAR>` statement.
///
/// # Arguments
/// * `if_node` - [`SyntaxKind::IfStatement`] CST node.
///
/// # Returns
/// `Some(UPPER_VAR)` when `then_branch` is guarded by `IF DEFINED`.
#[must_use]
fn extract_cst_if_defined_var(if_node: &CstNode) -> Option<String> {
    let has_not = if_node.children.iter().any(|el| {
        el.as_token()
            .is_some_and(|t| t.kind == SyntaxKind::Keyword && t.text.eq_ignore_ascii_case("NOT"))
    });
    if has_not {
        return None;
    }
    if_node
        .child_nodes()
        .find(|n| n.kind == SyntaxKind::IfConditionNode)
        .filter(|cond| {
            cond.children.iter().any(|el| {
                el.as_token().is_some_and(|t| {
                    t.kind == SyntaxKind::Keyword && t.text.eq_ignore_ascii_case("DEFINED")
                })
            })
        })
        .and_then(|cond| cond.child_nodes().find(|n| n.kind == SyntaxKind::WordNode))
        .map(|w| w.to_source_string().trim_matches('"').to_ascii_uppercase())
}

/// Repairs `CMD2030`: rewrites `"\\"` -> `"\"` when compared against a 1-character `%VAR:~-1%` / `%VAR:~0,1%` slice.
///
/// # Arguments
/// * `cond` - [`SyntaxKind::IfConditionNode`] CST node.
/// * `ctx` - Mutable [`RewriteContext`].
///
/// # Returns
/// Rewritten [`CstNode`].
#[must_use]
fn try_rewrite_cmd2030_if_cond(cond: &CstNode, ctx: &mut RewriteContext) -> CstNode {
    let words: Vec<&CstNode> = cond
        .child_nodes()
        .filter(|n| n.kind == SyntaxKind::WordNode)
        .collect();
    let (Some(&lhs), Some(&rhs)) = (words.first(), words.get(1)) else {
        return cond.clone();
    };
    let lhs_src = lhs.to_source_string();
    let rhs_src = rhs.to_source_string();
    let target_span =
        if is_one_char_var_slice(&lhs_src) && matches!(rhs_src.as_str(), r#""\\""# | r"\\") {
            Some((rhs.span, rhs_src))
        } else if is_one_char_var_slice(&rhs_src) && matches!(lhs_src.as_str(), r#""\\""# | r"\\") {
            Some((lhs.span, lhs_src))
        } else {
            None
        };
    let Some((bad_span, before)) = target_span else {
        return cond.clone();
    };
    if !ctx.is_rule_enabled_at("CMD2030", bad_span, FixApplicability::RecommendedRepair) {
        return cond.clone();
    }
    let after = if before.starts_with('"') {
        r#""\""#.to_owned()
    } else {
        r"\".to_owned()
    };
    let mut new_children = Vec::with_capacity(cond.children.len());
    for el in &cond.children {
        if let CstElement::Node(w) = el
            && w.span == bad_span
        {
            new_children.push(CstElement::Node(parse_word_snippet(&after, w, ctx)));
        } else {
            new_children.push(el.clone());
        }
    }
    ctx.record_edit(
        RuleId::new("CMD2030"),
        r#"Replace impossible 2-char `"\\"` slice comparison literal with `"\""`"#,
        bad_span,
        before,
        after,
    );
    CstNode::new(cond.kind, cond.span, new_children)
}

/// Checks whether `raw_operand` (quoted or unquoted) is a 1-character `%VAR:~-1%` / `%VAR:~0,1%` / `!VAR:~-1!` slice.
///
/// # Arguments
/// * `raw_operand` - Raw `IF` operand text.
///
/// # Returns
/// `true` if `raw_operand` evaluates to at most 1 character.
#[must_use]
fn is_one_char_var_slice(raw_operand: &str) -> bool {
    let unq = raw_operand.trim_matches('"');
    let Some(inner) = unq
        .strip_prefix('%')
        .and_then(|s| s.strip_suffix('%'))
        .or_else(|| unq.strip_prefix('!').and_then(|s| s.strip_suffix('!')))
    else {
        return false;
    };
    let Some((_, spec)) = inner.split_once(":~") else {
        return false;
    };
    spec.trim() == "-1"
        || spec
            .split_once(',')
            .is_some_and(|(_, len)| len.trim() == "1")
}

/// Repairs `CMD4015` (`UnsafeOptIn`): lowers `IF NOT EXIST <link> MKLINK /J <link> <target>`
/// into `RD <link> 2>NUL & MKLINK /J <link> <target>`.
///
/// # Arguments
/// * `if_node` - [`SyntaxKind::IfStatement`] CST node.
/// * `ctx` - Mutable [`RewriteContext`].
///
/// # Returns
/// `Some(rewritten)` when `CMD4015` junction repair applies, else `None`.
#[must_use]
fn try_rewrite_cmd4015_if_not_exist_mklink(
    if_node: &CstNode,
    ctx: &mut RewriteContext,
) -> Option<CstNode> {
    if !ctx.is_rule_enabled_at("CMD4015", if_node.span, FixApplicability::UnsafeOptIn) {
        return None;
    }
    let has_not = if_node.children.iter().any(|el| {
        el.as_token()
            .is_some_and(|t| t.kind == SyntaxKind::Keyword && t.text.eq_ignore_ascii_case("NOT"))
    });
    let has_else = if_node
        .child_nodes()
        .any(|n| n.kind == SyntaxKind::ElseClauseNode);
    if !has_not || has_else || !if_node_is_exist_check(if_node) {
        return None;
    }
    let exist_path = if_node
        .child_nodes()
        .find(|n| n.kind == SyntaxKind::IfConditionNode)
        .and_then(|cond| cond.child_nodes().find(|n| n.kind == SyntaxKind::WordNode))
        .map(CstNode::to_source_string)
        .unwrap_or_default();
    let then_cmd = if_node
        .child_nodes()
        .find(|n| n.kind == SyntaxKind::SimpleCommand)?;
    let words: Vec<String> = then_cmd
        .child_nodes()
        .filter(|n| n.kind == SyntaxKind::WordNode)
        .map(CstNode::to_source_string)
        .collect();
    let is_mklink_j = words
        .first()
        .is_some_and(|p| p.trim_matches('"').eq_ignore_ascii_case("MKLINK"))
        && words.iter().any(|w| {
            matches!(
                w.trim_matches('"').to_ascii_uppercase().as_str(),
                "/J" | "/D"
            )
        });
    if !is_mklink_j {
        return None;
    }
    let before = if_node.to_source_string();
    let mklink_src = then_cmd.to_source_string();
    let mklink_clean = mklink_src.trim_end_matches(['\r', '\n']);
    let after = format!("RD {exist_path} 2>NUL & {mklink_clean}");
    ctx.record_edit(
        RuleId::new("CMD4015"),
        "Replace `IF NOT EXIST ... MKLINK /J` with idempotent `RD ... 2>NUL & MKLINK`",
        if_node.span,
        before,
        after.clone(),
    );
    Some(parse_statement_snippet(&after, if_node, ctx))
}

/// Rewrites `ForStatement` nodes for `CMD4011`, `CMD4018`, `CMD2016`, and `CMD2028`.
///
/// # Arguments
/// * `node` - [`SyntaxKind::ForStatement`] CST node.
/// * `ctx` - Mutable [`RewriteContext`].
/// * `tracker` - Mutable [`RepairTracker`].
/// * `scope` - Enclosing [`RepairScope`].
///
/// # Returns
/// Rewritten [`CstNode`].
fn rewrite_hazard_for_stmt(
    node: &CstNode,
    ctx: &mut RewriteContext,
    tracker: &mut RepairTracker,
    scope: RepairScope,
) -> CstNode {
    if let Some(for_r_fixed) = try_rewrite_cmd2016_for_r_delayed(node, ctx) {
        return for_r_fixed;
    }
    if let Some(for_slice_fixed) = try_rewrite_cmd2028_for_var_slice(node, tracker.delayed, ctx) {
        return for_slice_fixed;
    }

    tracker.branch_depth = tracker.branch_depth.saturating_add(1);
    let is_for_f = node.children.iter().any(|el| {
        el.as_token().is_some_and(|t| {
            t.kind == SyntaxKind::SwitchToken && t.text.to_ascii_uppercase().starts_with("/F")
        })
    });
    let mut seen_for_var = false;
    let mut children = Vec::with_capacity(node.children.len());
    for el in &node.children {
        if el
            .as_token()
            .is_some_and(|t| t.kind == SyntaxKind::ForVarToken)
        {
            seen_for_var = true;
        }
        match el {
            CstElement::Node(c) if is_for_f && !seen_for_var => {
                children.push(CstElement::Node(rewrite_for_f_options_word(c, ctx)));
            }
            CstElement::Node(c) => {
                children.push(CstElement::Node(rewrite_hazard_node(
                    c, ctx, tracker, scope,
                )));
            }
            CstElement::Token(t) => children.push(CstElement::Token(t.clone())),
        }
    }
    tracker.branch_depth = tracker.branch_depth.saturating_sub(1);

    CstNode::new(node.kind, node.span, children)
}

/// Repairs `CMD4018` (`delims= \t`) and `CMD4011` (non-trailing `delims= `) on a `FOR /F "..."` option word.
///
/// # Arguments
/// * `opt_word` - Quoted `FOR /F` options [`CstNode`].
/// * `ctx` - Mutable [`RewriteContext`].
///
/// # Returns
/// Rewritten options [`CstNode`].
#[must_use]
fn rewrite_for_f_options_word(opt_word: &CstNode, ctx: &mut RewriteContext) -> CstNode {
    let raw = opt_word.to_source_string();
    let Some(inner) = raw.strip_prefix('"').and_then(|s| s.strip_suffix('"')) else {
        return opt_word.clone();
    };
    if ctx.is_rule_enabled_at(
        "CMD4018",
        opt_word.span,
        FixApplicability::RecommendedRepair,
    ) && let Some(fix) = build_clean_for_f_tab_escape_fix(inner, opt_word.span)
    {
        ctx.record_edit(
            RuleId::new("CMD4018"),
            fix.description,
            opt_word.span,
            raw,
            fix.replacement.clone(),
        );
        return parse_word_snippet(&fix.replacement, opt_word, ctx);
    }
    if ctx.is_rule_enabled_at(
        "CMD4011",
        opt_word.span,
        FixApplicability::SafeSemanticsPreserving,
    ) && let Some(reordered) = reorder_non_trailing_space_delims(inner)
    {
        let after = format!(r#""{reordered}""#);
        ctx.record_edit(
            RuleId::new("CMD4011"),
            "Move `delims= ` with trailing space to the end of `FOR /F` options string",
            opt_word.span,
            raw,
            after.clone(),
        );
        return parse_word_snippet(&after, opt_word, ctx);
    }
    opt_word.clone()
}

/// Moves a non-trailing `delims=<chars> ` clause to the end of `FOR /F` `opts_inner` (`CMD4011`).
///
/// # Arguments
/// * `opts_inner` - Interior characters of `"..."` `FOR /F` options.
///
/// # Returns
/// `Some(reordered_inner)` if a non-trailing space `delims=` clause was moved, else `None`.
#[must_use]
fn reorder_non_trailing_space_delims(opts_inner: &str) -> Option<String> {
    let lower = opts_inner.to_ascii_lowercase();
    let delims_idx = lower.find("delims=")?;
    let prefix = opts_inner.get(..delims_idx).unwrap_or("").trim();
    let after_eq = opts_inner.get(delims_idx.saturating_add(7)..).unwrap_or("");
    let (delim_chars, rest) = if let Some(after_lead_sp) = after_eq.strip_prefix(' ') {
        let trimmed_rest = after_lead_sp.trim();
        if trimmed_rest.is_empty() {
            return None;
        }
        ("", trimmed_rest)
    } else {
        let (d_chars, after_sp) = after_eq.split_once(' ')?;
        let trimmed_rest = after_sp.trim();
        let lower_rest = trimmed_rest.to_ascii_lowercase();
        let is_opt_kw = ["tokens=", "eol=", "skip=", "usebackq"]
            .into_iter()
            .any(|kw| lower_rest.starts_with(kw));
        if trimmed_rest.is_empty() || is_opt_kw {
            return None;
        }
        (d_chars, trimmed_rest)
    };
    let mut parts = Vec::new();
    if !prefix.is_empty() {
        parts.push(prefix);
    }
    parts.push(rest);
    Some(format!("{} delims={delim_chars} ", parts.join(" ")))
}

/// Repairs `CMD2016` (`UnsafeOptIn`): lowers `FOR /R "!ROOT!" %%F IN (...) DO body`
/// into `PUSHD "!ROOT!" && (FOR /R %%F IN (...) DO body) & POPD`.
///
/// # Arguments
/// * `for_node` - [`SyntaxKind::ForStatement`] CST node.
/// * `ctx` - Mutable [`RewriteContext`].
///
/// # Returns
/// `Some(rewritten)` if `CMD2016` rewrite applied, else `None`.
#[must_use]
fn try_rewrite_cmd2016_for_r_delayed(
    for_node: &CstNode,
    ctx: &mut RewriteContext,
) -> Option<CstNode> {
    if !ctx.is_rule_enabled_at("CMD2016", for_node.span, FixApplicability::UnsafeOptIn) {
        return None;
    }
    let has_r = for_node.children.iter().any(|el| {
        el.as_token()
            .is_some_and(|t| t.kind == SyntaxKind::SwitchToken && t.text.eq_ignore_ascii_case("/R"))
    });
    if !has_r {
        return None;
    }
    let mut root_word_opt: Option<&CstNode> = None;
    for el in &for_node.children {
        if el
            .as_token()
            .is_some_and(|t| t.kind == SyntaxKind::ForVarToken)
        {
            break;
        }
        if let CstElement::Node(w) = el {
            root_word_opt = Some(w);
        }
    }
    let root_word = root_word_opt?;
    let root_src = root_word.to_source_string();
    if !root_src.contains('!') {
        return None;
    }

    let mut stripped_for = String::new();
    let mut skip_ws_after_root = false;
    for el in &for_node.children {
        if let CstElement::Node(w) = el
            && w.span == root_word.span
        {
            skip_ws_after_root = true;
            continue;
        }
        if skip_ws_after_root {
            skip_ws_after_root = false;
            continue;
        }
        stripped_for.push_str(&el.to_source_string());
    }
    let before = for_node.to_source_string();
    let stripped_clean = stripped_for.trim_end_matches(['\r', '\n']);
    let after = format!("PUSHD {root_src} && ({stripped_clean}) & POPD");
    ctx.record_edit(
        RuleId::new("CMD2016"),
        "Lower `FOR /R` with delayed-expansion root into `PUSHD ... && (FOR /R ...) & POPD`",
        for_node.span,
        before,
        after.clone(),
    );
    Some(parse_statement_snippet(&after, for_node, ctx))
}

/// Repairs `CMD2028` (`UnsafeOptIn`): lowers `FOR ... %%A IN (...) DO <cmd with %%A:~...>`
/// under `EnableDelayedExpansion` by staging `SET "_wc_for=%%A"`.
///
/// # Arguments
/// * `for_node` - [`SyntaxKind::ForStatement`] CST node.
/// * `delayed` - Active [`DelayedExpansionMode`].
/// * `ctx` - Mutable [`RewriteContext`].
///
/// # Returns
/// `Some(rewritten)` if `CMD2028` rewrite applied, else `None`.
#[must_use]
fn try_rewrite_cmd2028_for_var_slice(
    for_node: &CstNode,
    delayed: DelayedExpansionMode,
    ctx: &mut RewriteContext,
) -> Option<CstNode> {
    if delayed != DelayedExpansionMode::Enabled
        || !ctx.is_rule_enabled_at("CMD2028", for_node.span, FixApplicability::UnsafeOptIn)
    {
        return None;
    }
    let var_txt = for_node
        .children
        .iter()
        .find_map(|el| {
            el.as_token()
                .filter(|t| t.kind == SyntaxKind::ForVarToken)
                .map(|t| t.text.as_str())
        })
        .unwrap_or("");
    let body_node = for_node
        .child_nodes()
        .last()
        .filter(|b| b.kind == SyntaxKind::SimpleCommand)?;
    let body_src = body_node.to_source_string();
    let slice_prefix = format!("{var_txt}:~");
    if !body_src.contains(&slice_prefix) {
        return None;
    }
    let replaced_body = replace_for_var_colon_slices(&body_src, var_txt);
    let mut header = String::new();
    for el in &for_node.children {
        if let CstElement::Node(n) = el
            && n.span == body_node.span
        {
            break;
        }
        header.push_str(&el.to_source_string());
    }
    let before = for_node.to_source_string();
    let body_clean = replaced_body.trim_end_matches(['\r', '\n']);
    let after = format!(r#"{header}(SET "_wc_for={var_txt}" & {body_clean})"#);
    ctx.record_edit(
        RuleId::new("CMD2028"),
        format!("Hoist `SET \"_wc_for={var_txt}\"` to apply colon slice via `!_wc_for:...!`"),
        for_node.span,
        before,
        after.clone(),
    );
    Some(parse_statement_snippet(&after, for_node, ctx))
}

/// Replaces `<for_var>:~<spec>[%]` occurrences in `body_src` with `!_wc_for:~<spec>!`.
///
/// # Arguments
/// * `body_src` - Loop body command source string.
/// * `for_var` - Loop variable token (e.g., `"%%A"`).
///
/// # Returns
/// Transformed body string.
#[must_use]
fn replace_for_var_colon_slices(body_src: &str, for_var: &str) -> String {
    let needle = format!("{for_var}:~");
    let mut out = String::with_capacity(body_src.len().saturating_add(16));
    let mut rest = body_src;
    while let Some((before, after_needle)) = rest.split_once(&needle) {
        out.push_str(before);
        let spec_len = after_needle
            .bytes()
            .take_while(|b| b.is_ascii_digit() || matches!(*b, b'-' | b','))
            .count();
        let spec = after_needle.get(..spec_len).unwrap_or("");
        let tail = after_needle.get(spec_len..).unwrap_or("");
        let next_rest = tail.strip_prefix('%').unwrap_or(tail);
        out.push_str("!_wc_for:~");
        out.push_str(spec);
        out.push('!');
        rest = next_rest;
    }
    out.push_str(rest);
    out
}

/// Rewrites `SimpleCommand` nodes across `CMD1020`, `CMD2021`, `CMD2022`, `CMD2025`, `CMD4013`,
/// `CMD4014`, `CMD4015`, `CMD4017`, and `CMD4019`.
///
/// # Arguments
/// * `node` - [`SyntaxKind::SimpleCommand`] CST node.
/// * `ctx` - Mutable [`RewriteContext`].
/// * `tracker` - Mutable [`RepairTracker`].
/// * `scope` - Current [`RepairScope`].
///
/// # Returns
/// Rewritten [`CstNode`].
fn rewrite_hazard_simple_cmd(
    node: &CstNode,
    ctx: &mut RewriteContext,
    tracker: &mut RepairTracker,
    scope: RepairScope,
) -> CstNode {
    let Some(prog_word) = node.child_nodes().find(|n| n.kind == SyntaxKind::WordNode) else {
        return node.clone();
    };
    let prog_raw = prog_word.to_source_string();
    let prog_upper = prog_raw.trim_matches('"').to_ascii_uppercase();
    let stem = extract_program_stem_upper(&prog_raw);

    update_tracker_for_setlocal(&prog_upper, node, tracker);

    if prog_upper == "SET"
        && let Some(set_fixed) = try_rewrite_set_hazards(node, ctx, tracker)
    {
        return set_fixed;
    }

    if matches!(prog_upper.as_str(), "MD" | "MKDIR")
        && scope != RepairScope::InsideExistGuard
        && let Some(mkdir_fixed) = try_rewrite_cmd4015_mkdir(node, &prog_raw, ctx)
    {
        return mkdir_fixed;
    }

    let child_scope = if is_regex_command_stem(&stem) {
        RepairScope::RegexCommand
    } else {
        scope
    };
    let mut current = rewrite_generic_children(node, ctx, tracker, child_scope);
    current = try_merge_cmd2025_unquoted_equals_args(&current, &prog_upper, ctx);
    current = try_rewrite_cmd2022_external_trailing_bs(&current, &prog_upper, ctx);
    current = try_rewrite_cmd4013_builtin_forward_slashes(&current, &prog_upper, ctx);
    if stem == "START" {
        current = try_rewrite_cmd4014_start_b_nul(&current, ctx);
    } else if stem == "FINDSTR" {
        current = try_rewrite_cmd4017_findstr_c_switch(&current, ctx);
    } else if matches!(stem.as_str(), "AWK" | "GAWK" | "MAWK" | "NAWK") {
        current = try_rewrite_cmd4019_awk_path_var(&current, ctx);
    }
    current
}

/// Checks whether `stem` is a regex/script command where quoted `^` should not be stripped (`CMD2029`).
///
/// # Arguments
/// * `stem` - Uppercase program basename without `.exe`.
///
/// # Returns
/// `true` if `stem` interprets regexes or embedded script code.
#[must_use]
fn is_regex_command_stem(stem: &str) -> bool {
    matches!(
        stem,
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
    )
}

/// Updates `tracker.delayed` when `node` is `SETLOCAL` or `ENDLOCAL`.
///
/// # Arguments
/// * `prog_upper` - Uppercase command name.
/// * `node` - [`SyntaxKind::SimpleCommand`] CST node.
/// * `tracker` - Mutable [`RepairTracker`].
fn update_tracker_for_setlocal(prog_upper: &str, node: &CstNode, tracker: &mut RepairTracker) {
    if prog_upper == "SETLOCAL" {
        for arg in node
            .child_nodes()
            .filter(|n| n.kind == SyntaxKind::WordNode)
            .skip(1)
        {
            let s = arg.to_source_string();
            let clean = s.trim_matches('"');
            if clean.eq_ignore_ascii_case("ENABLEDELAYEDEXPANSION") {
                tracker.delayed = DelayedExpansionMode::Enabled;
            } else if clean.eq_ignore_ascii_case("DISABLEDELAYEDEXPANSION") {
                tracker.delayed = DelayedExpansionMode::Disabled;
            }
        }
    } else if prog_upper == "ENDLOCAL" {
        tracker.delayed = DelayedExpansionMode::Disabled;
    }
}

/// Handles `SET` command tracking and `CMD1020` (trailing TAB) / `CMD2021` (unset `:modifier`) rewrites.
///
/// # Arguments
/// * `node` - `SET` [`SyntaxKind::SimpleCommand`] CST node.
/// * `ctx` - Mutable [`RewriteContext`].
/// * `tracker` - Mutable [`RepairTracker`].
///
/// # Returns
/// `Some(rewritten)` if the entire `SET` command was replaced, else `None`.
#[must_use]
fn try_rewrite_set_hazards(
    node: &CstNode,
    ctx: &mut RewriteContext,
    tracker: &mut RepairTracker,
) -> Option<CstNode> {
    if node
        .child_nodes()
        .any(|n| n.kind == SyntaxKind::RedirectionNode)
    {
        return None;
    }
    let assign_node = node
        .child_nodes()
        .find(|n| n.kind == SyntaxKind::SetAssignmentNode)?;
    let assign_raw = assign_node.to_source_string();
    let unq = strip_set_outer_quotes(assign_raw.trim_start());
    let (raw_lhs, raw_rhs) = unq.split_once('=').unwrap_or(("", ""));
    let lhs_clean = raw_lhs.trim();
    let lhs_upper = lhs_clean.to_ascii_uppercase();
    if lhs_upper.is_empty() {
        return None;
    }

    if raw_rhs.ends_with(TAB_CHAR)
        && ctx.is_rule_enabled_at("CMD1020", node.span, FixApplicability::RecommendedRepair)
    {
        let clean_rhs = raw_rhs.trim_end_matches(TAB_CHAR);
        update_tracker_after_set(&lhs_upper, clean_rhs, tracker);
        let before = node.to_source_string();
        let after = format!(r#"SET "{lhs_clean}={clean_rhs}""#);
        ctx.record_edit(
            RuleId::new("CMD1020"),
            "Strip trailing literal TAB from `SET` assignment",
            node.span,
            before,
            after.clone(),
        );
        return Some(parse_statement_snippet(&after, node, ctx));
    }

    if let Some(mod_var) =
        extract_unset_colon_modifier_var(raw_rhs.trim(), &tracker.known_defined_vars)
        && ctx.is_rule_enabled_at("CMD2021", node.span, FixApplicability::RecommendedRepair)
    {
        update_tracker_after_set(&lhs_upper, raw_rhs.trim(), tracker);
        let before = node.to_source_string();
        let after = if lhs_upper == mod_var {
            format!(
                r#"IF DEFINED {mod_var} SET "{lhs_clean}={}""#,
                raw_rhs.trim()
            )
        } else {
            format!(
                r#"SET "{lhs_clean}=" & IF DEFINED {mod_var} SET "{lhs_clean}={}""#,
                raw_rhs.trim()
            )
        };
        ctx.record_edit(
            RuleId::new("CMD2021"),
            format!("Guard `{mod_var}` colon modifier with `IF DEFINED {mod_var}`"),
            node.span,
            before,
            after.clone(),
        );
        return Some(parse_statement_snippet(&after, node, ctx));
    }

    update_tracker_after_set(&lhs_upper, raw_rhs.trim(), tracker);
    None
}

/// Updates `tracker.known_defined_vars` and `tracker.stripped_dir_vars` after a `SET` assignment.
///
/// # Arguments
/// * `lhs_upper` - Uppercase assigned variable name.
/// * `rhs_trimmed` - Trimmed RHS value.
/// * `tracker` - Mutable [`RepairTracker`].
fn update_tracker_after_set(lhs_upper: &str, rhs_trimmed: &str, tracker: &mut RepairTracker) {
    if rhs_trimmed.ends_with(":~0,-1%") || rhs_trimmed.ends_with(":~0,-1!") {
        tracker.stripped_dir_vars.insert(lhs_upper.to_owned());
    } else {
        tracker.stripped_dir_vars.remove(lhs_upper);
    }
    if rhs_trimmed.is_empty() {
        tracker.known_defined_vars.remove(lhs_upper);
    } else if tracker.branch_depth == 0 {
        tracker.known_defined_vars.insert(lhs_upper.to_owned());
    }
}

/// Extracts `Some(VAR_UPPER)` if `rhs` is a single `%VAR:...%` or `!VAR:...!` modifier on a variable
/// absent from `known_defined`.
///
/// # Arguments
/// * `rhs` - Trimmed `SET` right-hand-side expression.
/// * `known_defined` - Currently guaranteed-defined uppercase variable names.
///
/// # Returns
/// `Some(VAR_UPPER)` when `CMD2021` `IF DEFINED` guarding applies.
#[must_use]
fn extract_unset_colon_modifier_var(rhs: &str, known_defined: &BTreeSet<String>) -> Option<String> {
    let inner = rhs
        .strip_prefix('%')
        .and_then(|s| s.strip_suffix('%'))
        .or_else(|| rhs.strip_prefix('!').and_then(|s| s.strip_suffix('!')))?;
    if inner.contains(['%', '!']) {
        return None;
    }
    let (var_part, _) = inner.split_once(':')?;
    if var_part.is_empty()
        || !var_part
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_')
    {
        return None;
    }
    let up = var_part.to_ascii_uppercase();
    (!known_defined.contains(&up)).then_some(up)
}

/// Repairs `CMD4015` (`RecommendedRepair`): rewrites unguarded single-directory `MKDIR <dir>` / `MD <dir>`
/// into `IF NOT EXIST <dir> MKDIR <dir>`.
///
/// # Arguments
/// * `node` - `MD` / `MKDIR` [`SyntaxKind::SimpleCommand`] CST node.
/// * `prog_raw` - Original `MD` or `MKDIR` program spelling.
/// * `ctx` - Mutable [`RewriteContext`].
///
/// # Returns
/// `Some(rewritten)` if guarded, else `None`.
#[must_use]
fn try_rewrite_cmd4015_mkdir(
    node: &CstNode,
    prog_raw: &str,
    ctx: &mut RewriteContext,
) -> Option<CstNode> {
    if !ctx.is_rule_enabled_at("CMD4015", node.span, FixApplicability::RecommendedRepair) {
        return None;
    }
    let has_redirs = node
        .child_nodes()
        .any(|n| n.kind == SyntaxKind::RedirectionNode);
    let args: Vec<&CstNode> = node
        .child_nodes()
        .filter(|n| n.kind == SyntaxKind::WordNode)
        .skip(1)
        .collect();
    let [dir_word] = args.as_slice() else {
        return None;
    };
    let dir_src = dir_word.to_source_string();
    if has_redirs || dir_src.trim_matches('"').starts_with('/') {
        return None;
    }
    let clean_dir = normalize_forward_slashes_outside_vars(&dir_src);
    let before = node.to_source_string();
    let after = format!("IF NOT EXIST {clean_dir} {prog_raw} {clean_dir}");
    ctx.record_edit(
        RuleId::new("CMD4015"),
        format!("Guard `{prog_raw}` with `IF NOT EXIST` for idempotent directory creation"),
        node.span,
        before,
        after.clone(),
    );
    Some(parse_statement_snippet(&after, node, ctx))
}

/// Repairs `CMD2025` (`RecommendedRepair`): merges `[WordNode(a), Whitespace("="), WordNode(b)]`
/// into a single quoted `"a=b"` argument word.
///
/// # Arguments
/// * `cmd` - [`SyntaxKind::SimpleCommand`] CST node.
/// * `prog_upper` - Uppercase command name.
/// * `ctx` - Mutable [`RewriteContext`].
///
/// # Returns
/// Rewritten [`CstNode`].
#[must_use]
fn try_merge_cmd2025_unquoted_equals_args(
    cmd: &CstNode,
    prog_upper: &str,
    ctx: &mut RewriteContext,
) -> CstNode {
    if matches!(
        prog_upper,
        "SET"
            | "ECHO"
            | "IF"
            | "FOR"
            | "REM"
            | "DOSKEY"
            | "ASSOC"
            | "FTYPE"
            | "PATH"
            | "MODE"
            | "CHCP"
            | "SETLOCAL"
            | "ENDLOCAL"
            | "GOTO"
            | "EXIT"
            | "SHIFT"
            | "PUSHD"
            | "POPD"
            | "CD"
            | "CHDIR"
            | "COLOR"
            | "TITLE"
            | "PROMPT"
            | "VERIFY"
    ) {
        return cmd.clone();
    }
    let first_word_idx = cmd
        .children
        .iter()
        .position(|el| el.as_node().is_some_and(|n| n.kind == SyntaxKind::WordNode))
        .unwrap_or(cmd.children.len());

    let mut out = Vec::with_capacity(cmd.children.len());
    let mut idx = 0usize;
    while let Some(el) = cmd.children.get(idx) {
        if idx > first_word_idx
            && let Some(lhs) = el.as_node().filter(|n| n.kind == SyntaxKind::WordNode)
            && let Some(eq_tok) = cmd
                .children
                .get(idx.saturating_add(1))
                .and_then(CstElement::as_token)
                .filter(|t| t.kind == SyntaxKind::Whitespace && t.text == "=")
            && let Some(rhs) = cmd
                .children
                .get(idx.saturating_add(2))
                .and_then(CstElement::as_node)
                .filter(|n| n.kind == SyntaxKind::WordNode)
        {
            let lhs_s = lhs.to_source_string();
            let rhs_s = rhs.to_source_string();
            let merged_span = lhs.span.merge(eq_tok.span).merge(rhs.span);
            if !lhs_s.contains('"')
                && !rhs_s.contains('"')
                && ctx.is_rule_enabled_at(
                    "CMD2025",
                    merged_span,
                    FixApplicability::RecommendedRepair,
                )
            {
                let before = format!("{lhs_s}={rhs_s}");
                let after = format!(r#""{before}""#);
                ctx.record_edit(
                    RuleId::new("CMD2025"),
                    format!("Quote `{before}` as `{after}` to prevent `=` argument splitting"),
                    merged_span,
                    before,
                    after.clone(),
                );
                out.push(CstElement::Node(parse_word_snippet(&after, lhs, ctx)));
                idx = idx.saturating_add(3);
                continue;
            }
        }
        out.push(el.clone());
        idx = idx.saturating_add(1);
    }
    CstNode::new(cmd.kind, cmd.span, out)
}

/// Repairs `CMD2022` (`RecommendedRepair`): appends `.` inside external-command quoted arguments
/// ending in `\` (`"C:\dir\"` -> `"C:\dir\."`) or `%~dp0` (`"%~dp0"` -> `"%~dp0."`).
///
/// # Arguments
/// * `cmd` - [`SyntaxKind::SimpleCommand`] CST node.
/// * `prog_upper` - Uppercase command name.
/// * `ctx` - Mutable [`RewriteContext`].
///
/// # Returns
/// Rewritten [`CstNode`].
#[must_use]
fn try_rewrite_cmd2022_external_trailing_bs(
    cmd: &CstNode,
    prog_upper: &str,
    ctx: &mut RewriteContext,
) -> CstNode {
    if !is_external_exe_for_cmd2022(prog_upper) {
        return cmd.clone();
    }
    let mut seen_prog = false;
    let mut out = Vec::with_capacity(cmd.children.len());
    for el in &cmd.children {
        if let CstElement::Node(w) = el
            && w.kind == SyntaxKind::WordNode
        {
            if !seen_prog {
                seen_prog = true;
                out.push(el.clone());
                continue;
            }
            let raw = w.to_source_string();
            if let Some(inner) = raw
                .strip_prefix('"')
                .and_then(|s| s.strip_suffix('"'))
                .filter(|s| !s.is_empty() && !s.contains('"'))
                && (inner.ends_with(BS_CHAR) || ends_with_tilde_dp_token(inner))
                && ctx.is_rule_enabled_at("CMD2022", w.span, FixApplicability::RecommendedRepair)
            {
                let after = format!(r#""{inner}.""#);
                ctx.record_edit(
                    RuleId::new("CMD2022"),
                    format!(r#"Append `.` in `{after}` so trailing `\` does not escape `"`"#),
                    w.span,
                    raw,
                    after.clone(),
                );
                out.push(CstElement::Node(parse_word_snippet(&after, w, ctx)));
                continue;
            }
        }
        out.push(el.clone());
    }
    CstNode::new(cmd.kind, cmd.span, out)
}

/// Checks whether `prog_upper` denotes an external Win32 command parsed via `CommandLineToArgvW` (`CMD2022`).
///
/// # Arguments
/// * `prog_upper` - Uppercase program name.
///
/// # Returns
/// `true` if `prog_upper` is neither a `cmd.exe` internal built-in nor a `.bat`/`.cmd` script.
#[must_use]
fn is_external_exe_for_cmd2022(prog_upper: &str) -> bool {
    if [".BAT", ".CMD"]
        .into_iter()
        .any(|ext| prog_upper.ends_with(ext))
    {
        return false;
    }
    !matches!(
        prog_upper,
        "ASSOC"
            | "BREAK"
            | "CALL"
            | "CD"
            | "CHCP"
            | "CHDIR"
            | "CLS"
            | "COLOR"
            | "COPY"
            | "DATE"
            | "DEL"
            | "DIR"
            | "DPATH"
            | "ECHO"
            | "ENDLOCAL"
            | "ERASE"
            | "EXIT"
            | "FOR"
            | "FTYPE"
            | "GOTO"
            | "IF"
            | "KEYS"
            | "MD"
            | "MKDIR"
            | "MKLINK"
            | "MOVE"
            | "PATH"
            | "PAUSE"
            | "POPD"
            | "PROMPT"
            | "PUSHD"
            | "RD"
            | "REM"
            | "REN"
            | "RENAME"
            | "RMDIR"
            | "SET"
            | "SETLOCAL"
            | "SHIFT"
            | "START"
            | "TIME"
            | "TITLE"
            | "TYPE"
            | "VER"
            | "VERIFY"
            | "VOL"
    )
}

/// Checks whether `inner` ends with `%~dp0`..`%~dp9` or `%%~dp<var>` (whose expansion ends in `\`).
///
/// # Arguments
/// * `inner` - Interior of a quoted argument string.
///
/// # Returns
/// `true` if `inner` ends with a `~dp` drive+path modifier.
#[must_use]
fn ends_with_tilde_dp_token(inner: &str) -> bool {
    let Some(tilde_pos) = inner.rfind('%') else {
        return false;
    };
    let tail = inner.get(tilde_pos..).unwrap_or("");
    let mod_body = tail.strip_prefix("%%~").or_else(|| tail.strip_prefix("%~"));
    let Some(body) = mod_body else {
        return false;
    };
    body.len() >= 2
        && body
            .as_bytes()
            .last()
            .is_some_and(u8::is_ascii_alphanumeric)
        && body
            .get(..body.len().saturating_sub(1))
            .unwrap_or("")
            .bytes()
            .all(|c| {
                matches!(
                    c.to_ascii_lowercase(),
                    b'f' | b'd' | b'p' | b'n' | b'x' | b's' | b'a' | b't' | b'z'
                )
            })
        && body
            .get(..body.len().saturating_sub(1))
            .unwrap_or("")
            .to_ascii_lowercase()
            .contains('p')
}

/// Repairs `CMD4013` (`RecommendedRepair`): normalizes literal `/` -> `\` outside `%...%`/`!...!`
/// in path arguments to `cmd.exe` file/directory built-ins.
///
/// # Arguments
/// * `cmd` - [`SyntaxKind::SimpleCommand`] CST node.
/// * `prog_upper` - Uppercase command name.
/// * `ctx` - Mutable [`RewriteContext`].
///
/// # Returns
/// Rewritten [`CstNode`].
#[must_use]
fn try_rewrite_cmd4013_builtin_forward_slashes(
    cmd: &CstNode,
    prog_upper: &str,
    ctx: &mut RewriteContext,
) -> CstNode {
    if !matches!(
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
    ) {
        return cmd.clone();
    }
    let mut seen_prog = false;
    let mut out = Vec::with_capacity(cmd.children.len());
    for el in &cmd.children {
        if let CstElement::Node(w) = el
            && w.kind == SyntaxKind::WordNode
        {
            if !seen_prog {
                seen_prog = true;
                out.push(el.clone());
                continue;
            }
            let raw = w.to_source_string();
            if !raw.trim_matches('"').starts_with('/') {
                let normalized = normalize_forward_slashes_outside_vars(&raw);
                if normalized != raw
                    && ctx.is_rule_enabled_at(
                        "CMD4013",
                        w.span,
                        FixApplicability::RecommendedRepair,
                    )
                {
                    ctx.record_edit(
                        RuleId::new("CMD4013"),
                        format!(r"Normalize `/` to `\` in `{prog_upper}` path `{normalized}`"),
                        w.span,
                        raw,
                        normalized.clone(),
                    );
                    out.push(CstElement::Node(parse_word_snippet(&normalized, w, ctx)));
                    continue;
                }
            }
        }
        out.push(el.clone());
    }
    CstNode::new(cmd.kind, cmd.span, out)
}

/// Replaces literal `/` characters with `\` outside `%...%` and `!...!` variable expansion tokens.
///
/// # Arguments
/// * `raw` - Raw word text.
///
/// # Returns
/// Normalized word string.
#[must_use]
fn normalize_forward_slashes_outside_vars(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = String::with_capacity(raw.len());
    let mut idx = 0usize;
    while let Some(&b) = bytes.get(idx) {
        if matches!(b, b'%' | b'!')
            && let Some(rel_end) = bytes
                .get(idx.saturating_add(1)..)
                .and_then(|s| s.iter().position(|&c| c == b))
        {
            let end = idx.saturating_add(rel_end).saturating_add(2);
            out.push_str(raw.get(idx..end).unwrap_or(""));
            idx = end;
            continue;
        }
        if b == b'/' {
            out.push(BS_CHAR);
            idx = idx.saturating_add(1);
        } else {
            let ch = raw
                .get(idx..)
                .and_then(|s| s.chars().next())
                .unwrap_or(BS_CHAR);
            out.push(ch);
            idx = idx.saturating_add(ch.len_utf8());
        }
    }
    out
}

/// Repairs `CMD4014` (`RecommendedRepair`): appends ` <NUL` to `START /B` commands without stdin redirection.
///
/// # Arguments
/// * `cmd` - `START` [`SyntaxKind::SimpleCommand`] CST node.
/// * `ctx` - Mutable [`RewriteContext`].
///
/// # Returns
/// Rewritten [`CstNode`].
#[must_use]
fn try_rewrite_cmd4014_start_b_nul(cmd: &CstNode, ctx: &mut RewriteContext) -> CstNode {
    if !ctx.is_rule_enabled_at("CMD4014", cmd.span, FixApplicability::RecommendedRepair) {
        return cmd.clone();
    }
    let has_b = cmd
        .child_nodes()
        .filter(|n| n.kind == SyntaxKind::WordNode)
        .skip(1)
        .any(|w| {
            w.to_source_string()
                .trim_matches('"')
                .eq_ignore_ascii_case("/B")
        });
    let has_stdin = cmd
        .child_nodes()
        .filter(|n| n.kind == SyntaxKind::RedirectionNode)
        .any(|r| {
            let s = r.to_source_string();
            s.starts_with('<') || s.starts_with("0<")
        });
    if !has_b || has_stdin {
        return cmd.clone();
    }
    let before = cmd.to_source_string();
    let after = format!("{} <NUL", before.trim_end());
    ctx.record_edit(
        RuleId::new("CMD4014"),
        "Append `<NUL` to `START /B` to prevent background worker `stdin` inheritance",
        cmd.span,
        before,
        after.clone(),
    );
    parse_statement_snippet(&after, cmd, ctx)
}

/// Repairs `CMD4017` (`RecommendedRepair`): prefixes quoted `FINDSTR` space/var patterns with `/C:`.
///
/// # Arguments
/// * `cmd` - `FINDSTR` [`SyntaxKind::SimpleCommand`] CST node.
/// * `ctx` - Mutable [`RewriteContext`].
///
/// # Returns
/// Rewritten [`CstNode`].
#[must_use]
fn try_rewrite_cmd4017_findstr_c_switch(cmd: &CstNode, ctx: &mut RewriteContext) -> CstNode {
    let args: Vec<&CstNode> = cmd
        .child_nodes()
        .filter(|n| n.kind == SyntaxKind::WordNode)
        .skip(1)
        .collect();
    let has_c_g_or_r = args.iter().any(|w| {
        let up = w.to_source_string().trim_matches('"').to_ascii_uppercase();
        up.starts_with("/C:") || up.starts_with("/G:") || up == "/R"
    });
    if has_c_g_or_r {
        return cmd.clone();
    }
    let Some(&pat_word) = args
        .iter()
        .find(|w| !w.to_source_string().trim_matches('"').starts_with('/'))
    else {
        return cmd.clone();
    };
    let pat_raw = pat_word.to_source_string();
    let is_quoted = pat_raw
        .strip_prefix('"')
        .and_then(|s| s.strip_suffix('"'))
        .is_some();
    let inner = pat_raw.trim_matches('"');
    let needs_c = inner.contains([' ', TAB_CHAR]) || pat_raw.contains(['%', '!']);
    if !is_quoted
        || !needs_c
        || !ctx.is_rule_enabled_at(
            "CMD4017",
            pat_word.span,
            FixApplicability::RecommendedRepair,
        )
    {
        return cmd.clone();
    }
    let after = format!("/C:{pat_raw}");
    let mut out = Vec::with_capacity(cmd.children.len());
    for el in &cmd.children {
        if let CstElement::Node(w) = el
            && w.span == pat_word.span
        {
            out.push(CstElement::Node(parse_word_snippet(&after, w, ctx)));
        } else {
            out.push(el.clone());
        }
    }
    ctx.record_edit(
        RuleId::new("CMD4017"),
        format!("Prefix `FINDSTR` pattern `{pat_raw}` with `/C:`"),
        pat_word.span,
        pat_raw,
        after,
    );
    CstNode::new(cmd.kind, cmd.span, out)
}

/// Repairs `CMD4019` (`RecommendedRepair`): normalizes `!DIR!` -> `!DIR:\=/!` in `awk`/`gawk` `-v` assignments.
///
/// # Arguments
/// * `cmd` - `awk` / `gawk` [`SyntaxKind::SimpleCommand`] CST node.
/// * `ctx` - Mutable [`RewriteContext`].
///
/// # Returns
/// Rewritten [`CstNode`].
#[must_use]
fn try_rewrite_cmd4019_awk_path_var(cmd: &CstNode, ctx: &mut RewriteContext) -> CstNode {
    if !ctx.is_rule_enabled_at("CMD4019", cmd.span, FixApplicability::RecommendedRepair) {
        return cmd.clone();
    }
    let raw = cmd.to_source_string();
    let Some((_, after_v)) = raw.split_once("-v") else {
        return cmd.clone();
    };
    let kv_cand = after_v
        .trim_start()
        .split_ascii_whitespace()
        .next()
        .unwrap_or("");
    let Some((raw_k, raw_v)) = kv_cand.trim_matches('"').split_once('=') else {
        return cmd.clone();
    };
    let key = raw_k.trim_matches('"').trim();
    if key.is_empty() {
        return cmd.clone();
    }
    let Some((orig_tok, norm_tok)) = find_unnormalized_awk_path_var(raw_v.trim_matches('"')) else {
        return cmd.clone();
    };
    if orig_tok.starts_with("%~") || raw.matches(&orig_tok).count() != 1 {
        return cmd.clone();
    }
    let after = raw.replacen(&orig_tok, &norm_tok, 1);
    ctx.record_edit(
        RuleId::new("CMD4019"),
        format!("Normalize Windows path `{orig_tok}` to `{norm_tok}` in `awk -v`"),
        cmd.span,
        raw,
        after.clone(),
    );
    parse_statement_snippet(&after, cmd, ctx)
}

/// Rewrites `WordNode` and `SetAssignmentNode` sub-word hazards:
/// `CMD2023` (`%~dp0\` / `!SDIR!..`), `CMD2026` (`%7VAR%`), `CMD2027` (`%VAR!` / `!VAR%`),
/// and `CMD2029` (`^(` inside quotes under `UnsafeOptIn`).
///
/// # Arguments
/// * `node` - [`SyntaxKind::WordNode`] or [`SyntaxKind::SetAssignmentNode`].
/// * `ctx` - Mutable [`RewriteContext`].
/// * `tracker` - Active [`RepairTracker`].
/// * `scope` - Current [`RepairScope`].
///
/// # Returns
/// Rewritten [`CstNode`].
fn rewrite_hazard_word_node(
    node: &CstNode,
    ctx: &mut RewriteContext,
    tracker: &RepairTracker,
    scope: RepairScope,
) -> CstNode {
    let orig = node.to_source_string();
    let mut cur = orig.clone();

    if ctx.is_rule_enabled_at("CMD2023", node.span, FixApplicability::RecommendedRepair)
        && let Some(fixed_2023) = repair_cmd2023_in_word(&cur, &tracker.stripped_dir_vars)
    {
        ctx.record_edit(
            RuleId::new("CMD2023"),
            "Fix `%~dp0\\` double separator or missing `\\` after stripped directory variable",
            node.span,
            cur,
            fixed_2023.clone(),
        );
        cur = fixed_2023;
    }

    if let Some((fixed_delim, rule_code)) =
        repair_cmd2026_cmd2027_in_word(&cur, node.span, tracker.delayed, ctx)
    {
        ctx.record_edit(
            RuleId::new(rule_code),
            format!("Normalize variable expansion delimiters in `{fixed_delim}`"),
            node.span,
            cur,
            fixed_delim.clone(),
        );
        cur = fixed_delim;
    }

    if tracker.delayed == DelayedExpansionMode::Enabled
        && ctx.is_rule_enabled_at("CMD2017", node.span, FixApplicability::RecommendedRepair)
        && let Some(fixed_2017) = repair_double_caret_bang_in_quotes(&cur)
    {
        ctx.record_edit(
            RuleId::new("CMD2017"),
            "Collapse `^^!` to `^!` inside double quotes under `EnableDelayedExpansion`",
            node.span,
            cur,
            fixed_2017.clone(),
        );
        cur = fixed_2017;
    }

    if scope != RepairScope::RegexCommand
        && ctx.is_rule_enabled_at("CMD2029", node.span, FixApplicability::UnsafeOptIn)
        && let Some(fixed_2029) = strip_spurious_carets_in_quoted_segments(&cur)
    {
        ctx.record_edit(
            RuleId::new("CMD2029"),
            "Remove redundant `^` before metacharacters inside double quotes",
            node.span,
            cur,
            fixed_2029.clone(),
        );
        cur = fixed_2029;
    }

    if cur == orig {
        node.clone()
    } else {
        parse_word_snippet(&cur, node, ctx)
    }
}

/// Repairs `CMD2023`: collapses `%~dp0\sub` -> `%~dp0sub` and inserts `\` in `!SDIR!..` -> `!SDIR!\..`.
///
/// # Arguments
/// * `word` - Raw word text.
/// * `stripped_vars` - Uppercase variable names stripped via `:~0,-1`.
///
/// # Returns
/// `Some(repaired)` if modified, else `None`.
#[must_use]
fn repair_cmd2023_in_word(word: &str, stripped_vars: &BTreeSet<String>) -> Option<String> {
    let mut out = word.to_owned();
    let lower = out.to_ascii_lowercase();
    for digit in '0'..='9' {
        let pat = format!("%~dp{digit}\\");
        if let Some(pos) = lower.find(&pat) {
            let bs_idx = pos.saturating_add(5);
            let mut next_s = String::with_capacity(out.len());
            next_s.push_str(out.get(..bs_idx).unwrap_or(""));
            let after_bs = out.get(bs_idx.saturating_add(1)..).unwrap_or("");
            if !after_bs.is_empty() && !after_bs.starts_with('"') {
                next_s.push_str(after_bs);
                out = next_s;
            }
        }
    }
    for var in stripped_vars {
        for delim in ['%', '!'] {
            let needle = format!("{delim}{var}{delim}..");
            let upper_cur = out.to_ascii_uppercase();
            if let Some(pos) = upper_cur.find(&needle) {
                let insert_at = pos.saturating_add(var.len()).saturating_add(2);
                let mut next_s = String::with_capacity(out.len().saturating_add(1));
                next_s.push_str(out.get(..insert_at).unwrap_or(""));
                next_s.push(BS_CHAR);
                next_s.push_str(out.get(insert_at..).unwrap_or(""));
                out = next_s;
            }
        }
    }
    (out != word).then_some(out)
}

/// Repairs `CMD2026` (`%7VAR%` -> `!7VAR!`) and `CMD2027` (`%VAR!` / `!VAR%` -> matching delimiters) in `word`.
///
/// # Arguments
/// * `word` - Current word string.
/// * `word_span` - Original [`Span`] of the word.
/// * `delayed` - Active [`DelayedExpansionMode`].
/// * `ctx` - Active [`RewriteContext`].
///
/// # Returns
/// `Some((repaired_word, primary_rule_code))` if modified, else `None`.
#[must_use]
fn repair_cmd2026_cmd2027_in_word(
    word: &str,
    word_span: Span,
    delayed: DelayedExpansionMode,
    ctx: &RewriteContext,
) -> Option<(String, &'static str)> {
    let bytes = word.as_bytes();
    let mut out = String::with_capacity(word.len());
    let mut rule_applied: Option<&'static str> = None;
    let mut idx = 0usize;

    while let Some(&b) = bytes.get(idx) {
        if b == b'^' {
            let end_c = idx.saturating_add(2).min(word.len());
            out.push_str(word.get(idx..end_c).unwrap_or("^"));
            idx = end_c;
            continue;
        }
        if b == b'%' {
            if bytes.get(idx.saturating_add(1)) == Some(&b'%') {
                out.push_str("%%");
                idx = idx.saturating_add(2);
                continue;
            }
            if let Some((end_tok, repl, code)) =
                try_repair_pct_token_at(word, bytes, idx, word_span, delayed, ctx)
            {
                out.push_str(&repl);
                rule_applied.get_or_insert(code);
                idx = end_tok;
                continue;
            }
        } else if b == b'!'
            && let Some((end_tok, repl)) =
                try_repair_bang_token_at(word, bytes, idx, word_span, delayed, ctx)
        {
            out.push_str(&repl);
            rule_applied.get_or_insert("CMD2027");
            idx = end_tok;
            continue;
        }
        let ch = word
            .get(idx..)
            .and_then(|s| s.chars().next())
            .unwrap_or(' ');
        out.push(ch);
        idx = idx.saturating_add(ch.len_utf8());
    }

    rule_applied.map(|code| (out, code))
}

/// Attempts to repair `%7VAR%` (`CMD2026`) or `%VAR!` (`CMD2027`) starting at `idx`.
///
/// # Arguments
/// * `word` - Word string.
/// * `bytes` - UTF-8 bytes of `word`.
/// * `idx` - Index of `'%'`.
/// * `word_span` - Enclosing word [`Span`].
/// * `delayed` - Active [`DelayedExpansionMode`].
/// * `ctx` - Active [`RewriteContext`].
///
/// # Returns
/// `Some((next_idx, replacement_token, rule_code))` when repaired, or `(next_idx, unchanged, ...)` skipped via `None`.
#[must_use]
fn try_repair_pct_token_at(
    word: &str,
    bytes: &[u8],
    idx: usize,
    word_span: Span,
    delayed: DelayedExpansionMode,
    ctx: &RewriteContext,
) -> Option<(usize, String, &'static str)> {
    let next_idx = idx.saturating_add(1);
    let &next_b = bytes.get(next_idx)?;
    if next_b.is_ascii_digit()
        && bytes
            .get(idx.saturating_add(2))
            .is_some_and(|c| c.is_ascii_alphabetic() || *c == b'_')
        && let Some((end_in, close_d)) = scan_ident_and_mod(bytes, next_idx)
    {
        let tok_end = end_in.saturating_add(1);
        let inner = word.get(next_idx..end_in).unwrap_or("");
        let sp = sub_span(word_span, idx, tok_end);
        if close_d == b'%'
            && delayed == DelayedExpansionMode::Enabled
            && ctx.is_rule_enabled_at("CMD2026", sp, FixApplicability::RecommendedRepair)
        {
            return Some((tok_end, format!("!{inner}!"), "CMD2026"));
        }
        if close_d == b'!'
            && ctx.is_rule_enabled_at("CMD2027", sp, FixApplicability::RecommendedRepair)
        {
            return Some((tok_end, format!("!{inner}!"), "CMD2027"));
        }
    } else if (next_b.is_ascii_alphabetic() || next_b == b'_')
        && let Some((end_in, close_d)) = scan_ident_and_mod(bytes, next_idx)
    {
        let tok_end = end_in.saturating_add(1);
        if close_d == b'!' {
            let sp = sub_span(word_span, idx, tok_end);
            if ctx.is_rule_enabled_at("CMD2027", sp, FixApplicability::RecommendedRepair) {
                let inner = word.get(next_idx..end_in).unwrap_or("");
                let repl = if delayed == DelayedExpansionMode::Enabled {
                    format!("!{inner}!")
                } else {
                    format!("%{inner}%")
                };
                return Some((tok_end, repl, "CMD2027"));
            }
        }
    }
    None
}

/// Attempts to repair `!VAR%` (`CMD2027`) starting at `idx` (or advance past valid `!VAR!`).
///
/// # Arguments
/// * `word` - Word string.
/// * `bytes` - UTF-8 bytes of `word`.
/// * `idx` - Index of `'!'`.
/// * `word_span` - Enclosing word [`Span`].
/// * `delayed` - Active [`DelayedExpansionMode`].
/// * `ctx` - Active [`RewriteContext`].
///
/// # Returns
/// `Some((next_idx, replacement_token))` when `!VAR%` was repaired, else `None`.
#[must_use]
fn try_repair_bang_token_at(
    word: &str,
    bytes: &[u8],
    idx: usize,
    word_span: Span,
    delayed: DelayedExpansionMode,
    ctx: &RewriteContext,
) -> Option<(usize, String)> {
    let next_idx = idx.saturating_add(1);
    let &next_b = bytes.get(next_idx)?;
    if !(next_b.is_ascii_alphanumeric() || next_b == b'_') {
        return None;
    }
    let (end_in, close_d) = scan_ident_and_mod(bytes, next_idx)?;
    if close_d != b'%' {
        return None;
    }
    let after_pct = end_in.saturating_add(1);
    let next_starts_pct_var = bytes.get(after_pct).is_some_and(|&c| {
        c == b'%'
            || c == b'~'
            || c.is_ascii_digit()
            || ((c.is_ascii_alphabetic() || c == b'_')
                && scan_ident_and_mod(bytes, after_pct).is_some_and(|(_, d)| d == b'%'))
    });
    if next_starts_pct_var {
        return None;
    }
    let sp = sub_span(word_span, idx, after_pct);
    if !ctx.is_rule_enabled_at("CMD2027", sp, FixApplicability::RecommendedRepair) {
        return None;
    }
    let inner = word.get(next_idx..end_in).unwrap_or("");
    let repl = if delayed == DelayedExpansionMode::Enabled || next_b.is_ascii_digit() {
        format!("!{inner}!")
    } else {
        format!("%{inner}%")
    };
    Some((after_pct, repl))
}

/// Scans `<IDENT>[:modifier]` starting at `start` up to `%` or `!`.
///
/// # Arguments
/// * `bytes` - Word UTF-8 byte slice.
/// * `start` - Identifier start index.
///
/// # Returns
/// `Some((delim_idx, delim_byte))` if closed by `%` or `!`.
#[must_use]
fn scan_ident_and_mod(bytes: &[u8], start: usize) -> Option<(usize, u8)> {
    let mut cur = start;
    while let Some(&b) = bytes.get(cur) {
        if b.is_ascii_alphanumeric() || b == b'_' {
            cur = cur.saturating_add(1);
        } else {
            break;
        }
    }
    if bytes.get(cur) == Some(&b':') {
        let m_start = cur.saturating_add(1);
        cur = m_start;
        while let Some(&b) = bytes.get(cur) {
            if matches!(b, b'%' | b'!' | b'"' | b'\r' | b'\n') {
                break;
            }
            cur = cur.saturating_add(1);
        }
        if cur == m_start {
            return None;
        }
    }
    let d = *bytes.get(cur)?;
    matches!(d, b'%' | b'!').then_some((cur, d))
}

/// Collapses `^^!` -> `^!` inside double-quoted segments of `word` (`CMD2017`).
///
/// # Arguments
/// * `word` - Word string.
///
/// # Returns
/// `Some(repaired)` if at least one quoted `^^!` was replaced, else `None`.
#[must_use]
fn repair_double_caret_bang_in_quotes(word: &str) -> Option<String> {
    let bytes = word.as_bytes();
    let mut out = String::with_capacity(word.len());
    let mut in_quotes = false;
    let mut changed = false;
    let mut idx = 0usize;
    while let Some(&b) = bytes.get(idx) {
        if b == b'"' {
            in_quotes = !in_quotes;
            out.push('"');
            idx = idx.saturating_add(1);
            continue;
        }
        if in_quotes
            && b == b'^'
            && bytes.get(idx.saturating_add(1)) == Some(&b'^')
            && bytes.get(idx.saturating_add(2)) == Some(&b'!')
        {
            out.push_str("^!");
            changed = true;
            idx = idx.saturating_add(3);
            continue;
        }
        let ch = word
            .get(idx..)
            .and_then(|s| s.chars().next())
            .unwrap_or(' ');
        out.push(ch);
        idx = idx.saturating_add(ch.len_utf8());
    }
    changed.then_some(out)
}

/// Strips spurious `^` before `(`, `)`, `&`, `|`, `<`, `>` inside `"..."` quoted spans of `word` (`CMD2029`).
///
/// # Arguments
/// * `word` - Word string.
///
/// # Returns
/// `Some(cleaned)` if at least one quoted `^` was stripped, else `None`.
#[must_use]
fn strip_spurious_carets_in_quoted_segments(word: &str) -> Option<String> {
    let bytes = word.as_bytes();
    let mut out = String::with_capacity(word.len());
    let mut in_quotes = false;
    let mut changed = false;
    let mut idx = 0usize;
    while let Some(&b) = bytes.get(idx) {
        if b == b'"' {
            in_quotes = !in_quotes;
            out.push('"');
            idx = idx.saturating_add(1);
            continue;
        }
        if in_quotes && b == b'^' {
            if bytes.get(idx.saturating_add(1)) == Some(&b'^') {
                out.push_str("^^");
                idx = idx.saturating_add(2);
                continue;
            }
            let prev = bytes.get(idx.saturating_sub(1)).copied().unwrap_or(b'"');
            if !matches!(prev, b'/' | b'[')
                && let Some(&esc) = bytes.get(idx.saturating_add(1))
                && matches!(esc, b'(' | b')' | b'&' | b'|' | b'<' | b'>')
            {
                out.push(char::from(esc));
                changed = true;
                idx = idx.saturating_add(2);
                continue;
            }
        }
        let ch = word
            .get(idx..)
            .and_then(|s| s.chars().next())
            .unwrap_or(' ');
        out.push(ch);
        idx = idx.saturating_add(ch.len_utf8());
    }
    changed.then_some(out)
}

/// Repairs `CMD3014` (`UnsafeOptIn`): injects `ENDLOCAL & SET "PATH=%PATH%"` before a final `EXIT /B`
/// (or at EOF) when `SETLOCAL` without `ENDLOCAL` otherwise discards an unobserved `SET "PATH=..."`.
///
/// # Arguments
/// * `root` - Current [`SyntaxKind::Script`] CST root.
/// * `ctx` - Mutable [`RewriteContext`].
///
/// # Returns
/// Rewritten [`CstNode`].
#[must_use]
fn maybe_inject_cmd3014_endlocal_path_tunnel(root: &CstNode, ctx: &mut RewriteContext) -> CstNode {
    if root.kind != SyntaxKind::Script
        || !ctx.is_rule_enabled_at("CMD3014", root.span, FixApplicability::UnsafeOptIn)
    {
        return root.clone();
    }
    let mut has_setlocal = false;
    let mut has_endlocal = false;
    let mut unobserved_path = false;
    for cmd in root
        .descendant_nodes()
        .into_iter()
        .filter(|n| n.kind == SyntaxKind::SimpleCommand)
    {
        let prog_up = cmd
            .child_nodes()
            .find(|n| n.kind == SyntaxKind::WordNode)
            .map(|w| w.to_source_string().trim_matches('"').to_ascii_uppercase())
            .unwrap_or_default();
        match prog_up.as_str() {
            "SETLOCAL" => has_setlocal = true,
            "ENDLOCAL" => has_endlocal = true,
            "SET" => {
                if has_setlocal
                    && !has_endlocal
                    && cmd
                        .child_nodes()
                        .find(|n| n.kind == SyntaxKind::SetAssignmentNode)
                        .is_some_and(|a| {
                            strip_set_outer_quotes(a.to_source_string().trim_start())
                                .split_once('=')
                                .is_some_and(|(k, v)| {
                                    k.trim().eq_ignore_ascii_case("PATH") && !v.trim().is_empty()
                                })
                        })
                {
                    unobserved_path = true;
                }
            }
            "ECHO" | "REM" | "GOTO" | "EXIT" | "SHIFT" | "PUSHD" | "POPD" | "CD" | "CHDIR" => {}
            _ => unobserved_path = false,
        }
    }
    if !has_setlocal || has_endlocal || !unobserved_path {
        return root.clone();
    }

    let line_ending = root
        .descendant_tokens()
        .into_iter()
        .find(|t| t.kind == SyntaxKind::Newline)
        .map_or(CRLF, |t| t.text.as_str())
        .to_owned();
    let tunnel_line = format!(r#"ENDLOCAL & SET "PATH=%PATH%"{line_ending}"#);
    let parsed_tunnel = parse_script_cst(ctx.source_id, &tunnel_line, ctx.exec_context);

    let last_exit_idx = root.children.iter().rposition(|el| {
        el.as_node().is_some_and(|n| {
            n.kind == SyntaxKind::SimpleCommand
                && n.child_nodes()
                    .find(|w| w.kind == SyntaxKind::WordNode)
                    .is_some_and(|w| {
                        w.to_source_string()
                            .trim_matches('"')
                            .eq_ignore_ascii_case("EXIT")
                    })
        })
    });

    let mut new_children = Vec::with_capacity(root.children.len().saturating_add(2));
    if let Some(exit_idx) = last_exit_idx {
        for (idx, el) in root.children.iter().enumerate() {
            if idx == exit_idx {
                new_children.extend(parsed_tunnel.root.children.iter().cloned());
            }
            new_children.push(el.clone());
        }
    } else {
        new_children.extend(root.children.iter().cloned());
        new_children.extend(parsed_tunnel.root.children.iter().cloned());
    }

    ctx.record_edit(
        RuleId::new("CMD3014"),
        r#"Inject `ENDLOCAL & SET "PATH=%PATH%"` to preserve `PATH` updates across `SETLOCAL`"#,
        root.span,
        String::new(),
        tunnel_line,
    );
    CstNode::new(SyntaxKind::Script, root.span, new_children)
}
