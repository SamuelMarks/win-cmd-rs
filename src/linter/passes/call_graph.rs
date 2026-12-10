//! Chained `IF`/`ELSE` binding (`CMD3012`) and VFS-backed cross-file / intra-file `CALL`
//! recursion & external `:label` verification (`CMD3013`).

use alloc::borrow::ToOwned;
use alloc::collections::{BTreeMap, BTreeSet};
use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use crate::linter::rules::{Diagnostic, RuleId, Severity};
use crate::parser::ast::{CommandExpr, IfStatement, ParsedScript, SimpleCommand, Statement};
use crate::parser::peg::{lower_cst_to_ast, parse_script_cst};
use crate::reader::encoding::decode_script_bytes;
use crate::span::{SourceId, Span};
use crate::types::{BS_CHAR, CodePage, ExecutionContext, LabelName};
use crate::vfs::VirtualFileSystem;

/// Maximum cross-file `CALL` graph traversal depth to bound static analysis deterministically.
const MAX_CALL_GRAPH_DEPTH: usize = 16;

/// Checks `CMD3012`: flags unparenthesized chained `IF cond1 IF cond2 (...) ELSE (...)` statements
/// where `ELSE` binds exclusively to the inner `IF` and is skipped when the outer `IF` is false.
///
/// # Arguments
/// * `if_stmt` - [`IfStatement`] AST node.
/// * `diags` - Destination diagnostic buffer.
pub fn check_chained_if_else_binding(if_stmt: &IfStatement, diags: &mut Vec<Diagnostic>) {
    if if_stmt.else_branch.is_none()
        && let CommandExpr::If(inner_if) = if_stmt.then_branch.as_ref()
        && if_chain_has_attached_else(inner_if)
    {
        diags.push(Diagnostic {
            rule_id: RuleId::new("CMD3012"),
            severity: Severity::Warning,
            message: "Chained `IF ... IF ... (...) ELSE (...)` attaches `ELSE` only to the inner `IF`; when the outer `IF` is false, `ELSE` is skipped.".to_owned(),
            primary_span: if_stmt.span,
            help: Some(
                "Combine conditions into a flag variable or wrap the inner `IF ... ELSE ...` in explicit outer `(...)` parentheses."
                    .to_owned(),
            ),
            fix: None,
        });
    }
}

/// Checks whether `if_stmt` or an unparenthesized chained `IF` on its `then_branch` carries an `ELSE` branch.
///
/// # Arguments
/// * `if_stmt` - Inner [`IfStatement`] node.
///
/// # Returns
/// `true` if an `ELSE` clause is attached along the unparenthesized `IF` chain.
#[must_use]
fn if_chain_has_attached_else(if_stmt: &IfStatement) -> bool {
    if if_stmt.else_branch.is_some() {
        return true;
    }
    if let CommandExpr::If(deeper) = if_stmt.then_branch.as_ref() {
        return if_chain_has_attached_else(deeper);
    }
    false
}

/// Context passed into [`analyze_call_graph_and_external_labels`] to inspect intra-file and
/// VFS-backed cross-file `CALL` targets (`CMD3013`).
pub struct CallGraphContext<'a> {
    /// Display name or path of the script currently being linted.
    pub caller_file: &'a str,
    /// Lowered [`ParsedScript`] AST of `caller_file`.
    pub parsed: &'a ParsedScript,
    /// Active [`ExecutionContext`].
    pub exec_ctx: ExecutionContext,
    /// Optional [`VirtualFileSystem`] used to load external `.bat` / `.cmd` targets.
    pub vfs: Option<&'a dyn VirtualFileSystem>,
}

/// Extracted `CALL` invocation edge discovered inside a batch script.
#[derive(Debug, Clone)]
struct CallSiteEdge {
    /// Raw unquoted first operand to `CALL` (either `:label` or a script path).
    target: String,
    /// Optional second operand when starting with `:` (`CALL "other.cmd" :subroutine`).
    external_label: Option<(String, Span)>,
    /// Source [`Span`] of the `CALL` command.
    call_span: Span,
    /// Enclosing `:label` definition in the script (`None` when in top-level entry flow).
    enclosing_label: Option<String>,
    /// Whether this `CALL` is unguarded (not nested inside an `IF` or `FOR` branch).
    guard: CallGuardKind,
}

/// Whether a `CALL` site is unconditionally executed or guarded inside an `IF` / `FOR` branch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CallGuardKind {
    /// Executed unconditionally in straight-line control flow.
    Unconditional,
    /// Nested inside an `IF` branch, `FOR` loop, or conditional `&&` / `||` chain.
    Conditional,
}

/// Runs `CMD3013` static analysis:
/// 1. Unconditional intra-file self/mutual `CALL` recursion (`CALL "%~f0"`, `:a -> :b -> :a`).
/// 2. Missing `:label` in readable external `CALL "other.cmd" :label` targets.
/// 3. Unconditional cross-file `CALL` cycles (`a.cmd -> b.cmd -> a.cmd`) over `vfs` / host FS.
///
/// # Arguments
/// * `ctx` - [`CallGraphContext`] describing the caller script and VFS.
/// * `diags` - Destination diagnostic buffer.
pub fn analyze_call_graph_and_external_labels(
    ctx: &CallGraphContext<'_>,
    diags: &mut Vec<Diagnostic>,
) {
    let mut edges = Vec::new();
    collect_script_call_edges(&ctx.parsed.statements, &mut edges);

    check_intra_file_unconditional_cycles(&edges, diags);

    let caller_norm = normalize_script_key(ctx.caller_file);
    let mut parsed_cache: BTreeMap<String, ParsedScript> = BTreeMap::new();
    if !caller_norm.is_empty() {
        parsed_cache.insert(caller_norm.clone(), ctx.parsed.clone());
    }

    for edge in &edges {
        if edge.target.starts_with(':') {
            continue;
        }
        if is_self_param_reference(&edge.target) {
            if edge.guard == CallGuardKind::Unconditional && edge.enclosing_label.is_none() {
                diags.push(Diagnostic {
                    rule_id: RuleId::new("CMD3013"),
                    severity: Severity::Warning,
                    message: format!(
                        "Unconditional self-invocation `CALL {}` recurses infinitely until `cmd.exe` stack overflow (`exit 255`).",
                        edge.target
                    ),
                    primary_span: edge.call_span,
                    help: Some("Guard self-re-execution with an `IF` condition or recursion-guard environment variable.".to_owned()),
                    fix: None,
                });
            }
            continue;
        }

        let Some(resolved) = resolve_and_parse_external_batch(
            ctx.caller_file,
            &edge.target,
            ctx.exec_ctx,
            ctx.vfs,
            &mut parsed_cache,
        ) else {
            continue;
        };

        if let Some((ref ext_lbl_raw, lbl_span)) = edge.external_label {
            let lbl = LabelName::new(ext_lbl_raw);
            if !ext_lbl_raw.contains(['%', '!']) && !lbl.is_eof() {
                let exists = resolved
                    .ast
                    .labels
                    .iter()
                    .filter(|l| !l.is_double_colon)
                    .any(|l| l.name.folded() == lbl.folded());
                if !exists {
                    diags.push(Diagnostic {
                        rule_id: RuleId::new("CMD3013"),
                        severity: Severity::Warning,
                        message: format!(
                            "External batch script `{}` does not define subroutine label `:{lbl}`.",
                            edge.target
                        ),
                        primary_span: lbl_span,
                        help: Some(format!(
                            "Define `:{lbl}` in `{}` or fix the subroutine name in `CALL`.",
                            edge.target
                        )),
                        fix: None,
                    });
                }
            }
        }

        if edge.guard == CallGuardKind::Unconditional
            && edge.enclosing_label.is_none()
            && !caller_norm.is_empty()
        {
            let mut active_chain = vec![caller_norm.clone()];
            if has_unconditional_cross_file_cycle(
                &resolved,
                ctx,
                &mut parsed_cache,
                &mut active_chain,
            ) {
                diags.push(Diagnostic {
                    rule_id: RuleId::new("CMD3013"),
                    severity: Severity::Warning,
                    message: format!(
                        "Unconditional `CALL` to `{}` forms a cross-script recursion cycle back to `{}` (`exit 255`).",
                        edge.target, ctx.caller_file
                    ),
                    primary_span: edge.call_span,
                    help: Some(
                        "Break the mutual `CALL` cycle with an `IF` guard or recursion-stack check."
                            .to_owned(),
                    ),
                    fix: None,
                });
            }
        }
    }
}

/// Checks unconditional intra-file `:label -> :label` `CALL` edges for direct or mutual cycles.
///
/// # Arguments
/// * `edges` - Extracted [`CallSiteEdge`]s for the current script.
/// * `diags` - Destination diagnostic buffer.
fn check_intra_file_unconditional_cycles(edges: &[CallSiteEdge], diags: &mut Vec<Diagnostic>) {
    let mut adj: BTreeMap<String, Vec<(String, Span)>> = BTreeMap::new();
    for edge in edges {
        if edge.guard == CallGuardKind::Unconditional
            && let Some(ref from_lbl) = edge.enclosing_label
            && let Some(after_colon) = edge.target.strip_prefix(':')
            && !after_colon.contains(['%', '!'])
        {
            let target_lbl = LabelName::new(after_colon);
            if !target_lbl.is_eof() {
                adj.entry(from_lbl.clone())
                    .or_default()
                    .push((target_lbl.folded().to_owned(), edge.call_span));
            }
        }
    }

    for (start_lbl, outgoing) in &adj {
        for &(ref next_lbl, call_span) in outgoing {
            let mut visited = BTreeSet::new();
            visited.insert(start_lbl.clone());
            if label_reaches_target(next_lbl, start_lbl, &adj, &mut visited) {
                diags.push(Diagnostic {
                    rule_id: RuleId::new("CMD3013"),
                    severity: Severity::Warning,
                    message: format!(
                        "Unconditional `CALL :{next_lbl}` inside `:{start_lbl}` forms an unbounded subroutine recursion cycle."
                    ),
                    primary_span: call_span,
                    help: Some(
                        "Guard recursive `CALL :label` invocations with an `IF` termination condition."
                            .to_owned(),
                    ),
                    fix: None,
                });
            }
        }
    }
}

/// Depth-first reachability check over unconditional intra-file subroutine `CALL` edges.
///
/// # Arguments
/// * `current` - Current folded label name.
/// * `goal` - Folded starting label name being tested for cycle closure.
/// * `adj` - Adjacency list of unconditional `CALL :label` edges.
/// * `visited` - Visited label set preventing infinite graph loops.
///
/// # Returns
/// `true` if `current` reaches `goal`.
#[must_use]
fn label_reaches_target(
    current: &str,
    goal: &str,
    adj: &BTreeMap<String, Vec<(String, Span)>>,
    visited: &mut BTreeSet<String>,
) -> bool {
    if current == goal {
        return true;
    }
    if !visited.insert(current.to_owned()) {
        return false;
    }
    adj.get(current).is_some_and(|neighbors| {
        neighbors
            .iter()
            .any(|(next, _)| label_reaches_target(next, goal, adj, visited))
    })
}

/// Resolved external batch script path, normalized cache key, and lowered AST.
#[derive(Debug, Clone)]
struct ResolvedExternalScript {
    /// Raw resolved VFS/filesystem path of the script.
    resolved_path: String,
    /// Case-folded slash-normalized cache key.
    normalized_key: String,
    /// Lowered [`ParsedScript`] AST.
    ast: ParsedScript,
}

/// Recursively checks whether `current` has an unconditional top-level `CALL` path closing a
/// cycle along `active_chain` within [`MAX_CALL_GRAPH_DEPTH`].
///
/// # Arguments
/// * `current` - Currently inspected [`ResolvedExternalScript`].
/// * `ctx` - Root [`CallGraphContext`] providing execution context and VFS.
/// * `cache` - Memoized [`ParsedScript`] cache keyed by normalized path.
/// * `active_chain` - Active DFS call stack of normalized script paths.
///
/// # Returns
/// `true` if an unconditional cross-file `CALL` cycle is detected.
fn has_unconditional_cross_file_cycle(
    current: &ResolvedExternalScript,
    ctx: &CallGraphContext<'_>,
    cache: &mut BTreeMap<String, ParsedScript>,
    active_chain: &mut Vec<String>,
) -> bool {
    if active_chain.iter().any(|p| p == &current.normalized_key) {
        return true;
    }
    if active_chain.len() >= MAX_CALL_GRAPH_DEPTH {
        return false;
    }
    active_chain.push(current.normalized_key.clone());

    let mut sub_edges = Vec::new();
    collect_script_call_edges(&current.ast.statements, &mut sub_edges);
    for edge in &sub_edges {
        if edge.guard == CallGuardKind::Unconditional
            && edge.enclosing_label.is_none()
            && !edge.target.starts_with(':')
        {
            if is_self_param_reference(&edge.target) {
                active_chain.pop();
                return true;
            }
            if let Some(next_resolved) = resolve_and_parse_external_batch(
                &current.resolved_path,
                &edge.target,
                ctx.exec_ctx,
                ctx.vfs,
                cache,
            ) && has_unconditional_cross_file_cycle(&next_resolved, ctx, cache, active_chain)
            {
                active_chain.pop();
                return true;
            }
        }
    }

    active_chain.pop();
    false
}

/// Collects all `CALL` edges in a top-level statement slice, tracking the active `:label` section
/// and stopping unconditional straight-line tracking after an unconditional `EXIT` / `GOTO` until
/// the next `:label`.
///
/// # Arguments
/// * `stmts` - Top-level [`Statement`] slice.
/// * `out` - Destination [`CallSiteEdge`] accumulator.
fn collect_script_call_edges(stmts: &[Statement], out: &mut Vec<CallSiteEdge>) {
    let mut current_label: Option<String> = None;
    let mut terminated = false;

    for stmt in stmts {
        match stmt {
            Statement::Empty(_) | Statement::Rem(_) => {}
            Statement::Label(lbl) => {
                if !lbl.is_double_colon {
                    current_label = Some(lbl.name.folded().to_owned());
                    terminated = false;
                }
            }
            Statement::Command(expr) => {
                let base_guard = if terminated {
                    CallGuardKind::Conditional
                } else {
                    CallGuardKind::Unconditional
                };
                collect_expr_call_edges(expr, current_label.as_deref(), base_guard, out);
                if is_straight_line_terminator(expr) {
                    terminated = true;
                }
            }
        }
    }
}

/// Recursively collects `CALL` edges from a [`CommandExpr`].
///
/// # Arguments
/// * `expr` - Current [`CommandExpr`].
/// * `enclosing_label` - Active `:label` section, if any.
/// * `guard` - Inherited [`CallGuardKind`].
/// * `out` - Destination [`CallSiteEdge`] accumulator.
fn collect_expr_call_edges(
    expr: &CommandExpr,
    enclosing_label: Option<&str>,
    guard: CallGuardKind,
    out: &mut Vec<CallSiteEdge>,
) {
    match expr {
        CommandExpr::Simple(simple) => record_simple_call_edge(simple, enclosing_label, guard, out),
        CommandExpr::Block(block) => {
            for st in &block.body {
                if let Statement::Command(inner) = st {
                    collect_expr_call_edges(inner, enclosing_label, guard, out);
                }
            }
        }
        CommandExpr::Seq { left, right, .. } => {
            collect_expr_call_edges(left, enclosing_label, guard, out);
            let right_guard = if is_straight_line_terminator(left) {
                CallGuardKind::Conditional
            } else {
                guard
            };
            collect_expr_call_edges(right, enclosing_label, right_guard, out);
        }
        CommandExpr::And { left, right, .. }
        | CommandExpr::Or { left, right, .. }
        | CommandExpr::Pipe { left, right, .. } => {
            collect_expr_call_edges(left, enclosing_label, guard, out);
            collect_expr_call_edges(right, enclosing_label, CallGuardKind::Conditional, out);
        }
        CommandExpr::If(if_stmt) => {
            collect_expr_call_edges(
                &if_stmt.then_branch,
                enclosing_label,
                CallGuardKind::Conditional,
                out,
            );
            if let Some(ref else_br) = if_stmt.else_branch {
                collect_expr_call_edges(else_br, enclosing_label, CallGuardKind::Conditional, out);
            }
        }
        CommandExpr::For(for_stmt) => {
            collect_expr_call_edges(
                &for_stmt.body,
                enclosing_label,
                CallGuardKind::Conditional,
                out,
            );
        }
    }
}

/// Records a [`CallSiteEdge`] if `simple` is a `CALL` command with at least one argument.
///
/// # Arguments
/// * `simple` - [`SimpleCommand`] node.
/// * `enclosing_label` - Active `:label` section, if any.
/// * `guard` - [`CallGuardKind`] at this command.
/// * `out` - Destination [`CallSiteEdge`] accumulator.
fn record_simple_call_edge(
    simple: &SimpleCommand,
    enclosing_label: Option<&str>,
    guard: CallGuardKind,
    out: &mut Vec<CallSiteEdge>,
) {
    if !simple.program.unquoted().eq_ignore_ascii_case("CALL") {
        return;
    }
    let Some(first_arg) = simple.arguments.first() else {
        return;
    };
    let target = first_arg.unquoted().to_owned();
    let external_label = simple.arguments.get(1).and_then(|second| {
        second
            .unquoted()
            .strip_prefix(':')
            .map(|lbl| (lbl.to_owned(), second.span))
    });
    out.push(CallSiteEdge {
        target,
        external_label,
        call_span: simple.span,
        enclosing_label: enclosing_label.map(ToOwned::to_owned),
        guard,
    });
}

/// Checks if `expr` unconditionally terminates straight-line fallthrough (`GOTO` or `EXIT`).
///
/// # Arguments
/// * `expr` - [`CommandExpr`] to inspect.
///
/// # Returns
/// `true` if `expr` is a `GOTO` or `EXIT` command.
#[must_use]
fn is_straight_line_terminator(expr: &CommandExpr) -> bool {
    matches!(
        expr,
        CommandExpr::Simple(s)
            if matches!(s.program.unquoted().to_ascii_uppercase().as_str(), "GOTO" | "EXIT")
    )
}

/// Checks if `raw_target` refers to parameter `%0` (`%0`, `%~0`, `%~f0`, `%~dpnx0`).
///
/// # Arguments
/// * `raw_target` - Unquoted `CALL` target string.
///
/// # Returns
/// `true` if `raw_target` self-references `%0`.
#[must_use]
fn is_self_param_reference(raw_target: &str) -> bool {
    let lower = raw_target.trim().to_ascii_lowercase();
    lower == "%0"
        || (lower.starts_with("%~")
            && lower.ends_with('0')
            && lower
                .get(2..lower.len().saturating_sub(1))
                .is_some_and(|mods| {
                    mods.chars()
                        .all(|c| matches!(c, 'f' | 'd' | 'p' | 'n' | 'x' | 's'))
                }))
}

/// Normalizes a script file path into a canonical case-folded slash-normalized cache key.
///
/// # Arguments
/// * `path` - Raw script file path.
///
/// # Returns
/// Normalized lowercase forward-slash path key (empty for `-` or `<stdin>`).
#[must_use]
fn normalize_script_key(path: &str) -> String {
    let trimmed = path.trim();
    if trimmed.is_empty() || trimmed == "-" || trimmed.starts_with('<') {
        return String::new();
    }
    trimmed.replace(BS_CHAR, "/").to_ascii_lowercase()
}

/// Resolves a batch target path relative to `caller_file` (expanding leading `%~dp0`), reads it
/// from `vfs` (or `std::fs` on `std` builds), and caches its lowered [`ParsedScript`].
///
/// # Arguments
/// * `caller_file` - Path of the calling script.
/// * `raw_target` - Unquoted target path passed to `CALL`.
/// * `exec_ctx` - Active [`ExecutionContext`].
/// * `vfs` - Optional [`VirtualFileSystem`].
/// * `cache` - Memoized [`ParsedScript`] map.
///
/// # Returns
/// `Some(ResolvedExternalScript)` when `raw_target` is a readable `.bat`/`.cmd` file.
fn resolve_and_parse_external_batch(
    caller_file: &str,
    raw_target: &str,
    exec_ctx: ExecutionContext,
    vfs: Option<&dyn VirtualFileSystem>,
    cache: &mut BTreeMap<String, ParsedScript>,
) -> Option<ResolvedExternalScript> {
    let is_batch_ext = raw_target
        .rsplit_once('.')
        .is_some_and(|(_, ext)| ext.eq_ignore_ascii_case("bat") || ext.eq_ignore_ascii_case("cmd"));
    if !is_batch_ext {
        return None;
    }
    let lower_t = raw_target.to_ascii_lowercase();
    let parent_prefix = caller_file
        .rfind([BS_CHAR, '/'])
        .and_then(|idx| caller_file.get(..=idx));
    let stripped_dp0 = if lower_t.starts_with("%~dp0") {
        raw_target
            .get(5..)
            .unwrap_or("")
            .trim_start_matches([BS_CHAR, '/'])
    } else {
        raw_target
    };
    if stripped_dp0.contains(['%', '!']) {
        return None;
    }

    let candidate = parent_prefix.map_or_else(
        || stripped_dp0.to_owned(),
        |prefix| format!("{prefix}{stripped_dp0}"),
    );

    let candidate_key = normalize_script_key(&candidate);
    if let Some(existing) = cache.get(&candidate_key) {
        return Some(ResolvedExternalScript {
            resolved_path: candidate,
            normalized_key: candidate_key,
            ast: existing.clone(),
        });
    }

    let (chosen_path, raw_bytes) = read_external_batch_bytes(&candidate, stripped_dp0, vfs)?;
    let key = normalize_script_key(&chosen_path);
    if let Some(existing) = cache.get(&key) {
        return Some(ResolvedExternalScript {
            resolved_path: chosen_path,
            normalized_key: key,
            ast: existing.clone(),
        });
    }
    let decoded = decode_script_bytes(&raw_bytes, CodePage::Utf8).unwrap_or_default();
    let cst = parse_script_cst(SourceId(0), &decoded, exec_ctx);
    let ast = lower_cst_to_ast(&cst);
    cache.insert(key.clone(), ast.clone());
    Some(ResolvedExternalScript {
        resolved_path: chosen_path,
        normalized_key: key,
        ast,
    })
}

/// Reads raw bytes for an external batch target from `vfs` when provided, or `std::fs` on `std` builds.
///
/// # Arguments
/// * `candidate` - Path resolved relative to the caller script's parent directory.
/// * `fallback` - Direct path without caller prefix.
/// * `vfs` - Optional [`VirtualFileSystem`].
///
/// # Returns
/// `Some((matched_path, raw_bytes))` when readable, or `None`.
#[must_use]
fn read_external_batch_bytes(
    candidate: &str,
    fallback: &str,
    vfs: Option<&dyn VirtualFileSystem>,
) -> Option<(String, Vec<u8>)> {
    if let Some(vfs_ref) = vfs {
        if let Ok(bytes) = vfs_ref.read_bytes(candidate) {
            return Some((candidate.to_owned(), bytes));
        }
        return vfs_ref
            .read_bytes(fallback)
            .ok()
            .map(|b| (fallback.to_owned(), b));
    }
    #[cfg(feature = "std")]
    {
        if let Ok(bytes) = std::fs::read(candidate) {
            return Some((candidate.to_owned(), bytes));
        }
        std::fs::read(fallback)
            .ok()
            .map(|b| (fallback.to_owned(), b))
    }
    #[cfg(not(feature = "std"))]
    {
        None
    }
}
