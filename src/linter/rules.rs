//! Rule catalog, diagnostic types, and configuration for the `wincheck` linter.
//!
//! Defines [`RuleId`], [`Severity`], [`OutputFormat`], [`FixApplicability`], [`SuggestedFix`],
//! [`Diagnostic`], [`RuleMetadata`], [`LinterConfig`], and the 102-rule catalog (`CMD0001`–`CMD5010`).

use alloc::borrow::ToOwned;
use alloc::collections::BTreeSet;
use alloc::string::String;
use alloc::vec::Vec;

use derive_more::{Display, IsVariant};

use crate::error::CmdError;
use crate::span::Span;
use crate::types::{CodePage, ExecutionContext};

/// Strongly typed identifier for a linter rule (e.g., `RuleId::new("CMD2001")`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Display)]
#[display("{_0}")]
pub struct RuleId(
    /// Canonical uppercase rule identifier string (`"CMD0001"`..`"CMD5010"`).
    pub String,
);

impl RuleId {
    /// Creates a normalized uppercase [`RuleId`].
    ///
    /// # Arguments
    /// * `code` - Rule code string (e.g., `"cmd2001"` or `"CMD2001"`).
    ///
    /// # Returns
    /// Normalized [`RuleId`].
    #[must_use]
    pub fn new(code: &str) -> Self {
        Self(code.trim().to_ascii_uppercase())
    }

    /// Returns the string slice of this rule ID.
    ///
    /// # Returns
    /// `&str` representation.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Diagnostic severity level (`Error > Warning > Info > Style`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Display, IsVariant)]
pub enum Severity {
    /// Style or formatting suggestion.
    #[display("style")]
    Style,
    /// Informational note or portability advice.
    #[display("info")]
    Info,
    /// Likely bug or unintended behavior.
    #[display("warning")]
    Warning,
    /// Definite syntax bug or broken runtime behavior.
    #[display("error")]
    Error,
}

impl Severity {
    /// Parses a severity name (`"error"`, `"warning"`, `"info"`, `"style"`).
    ///
    /// # Arguments
    /// * `raw` - Severity string.
    ///
    /// # Returns
    /// `Some(Severity)` if valid, else `None`.
    #[must_use]
    pub fn from_str_name(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "error" | "err" => Some(Self::Error),
            "warning" | "warn" => Some(Self::Warning),
            "info" | "information" => Some(Self::Info),
            "style" => Some(Self::Style),
            _ => None,
        }
    }

    /// Maps this severity to a SARIF v2.1.0 level string (`"error"`, `"warning"`, `"note"`).
    ///
    /// # Returns
    /// SARIF level string.
    #[must_use]
    pub const fn sarif_level(self) -> &'static str {
        match self {
            Self::Error => "error",
            Self::Warning => "warning",
            Self::Info | Self::Style => "note",
        }
    }
}

/// Safety tier controlling which auto-fixes are applied by `--fix` and previewed by `--diff`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Display, IsVariant)]
pub enum FixApplicability {
    /// Strictly semantics-preserving normalizations (`SET a^&b` -> `SET "a&b"`, `::` in block -> `REM`,
    /// smart path quoting `"%VAR%"` / `"%~1"`, and `%` <-> `%%` dialect conversions).
    #[display("safe_semantics_preserving")]
    SafeSemanticsPreserving,
    /// Recommended bug-repair rewrites enabled by default in `wincheck --fix` (includes
    /// [`Self::SafeSemanticsPreserving`] plus intentional bug repairs such as `CMD2001`/`CMD2009`
    /// `!VAR!`, `CMD2004`/`CMD2005` whitespace-trimming `SET`, `CMD3003` `CALL`, `CMD4001` `CD /D`,
    /// `CMD4002` `ECHO(`, `CMD1004`, `CMD1005`, and `CMD1013`, while still guarding literal `!` safety).
    #[default]
    #[display("recommended_repair")]
    RecommendedRepair,
    /// Also apply opt-in potentially disruptive rewrites (`--unsafe-fixes`: `CMD3004` `EXIT` -> `EXIT /B`,
    /// and injecting `SETLOCAL EnableDelayedExpansion` even when literal `!` tokens exist).
    #[display("unsafe_opt_in")]
    UnsafeOptIn,
}

/// A source-code replacement suggested by a lint rule (`--fix` / `--diff`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SuggestedFix {
    /// Human-readable description of the fix.
    pub description: String,
    /// Span in the original file to replace.
    pub span: Span,
    /// Replacement text.
    pub replacement: String,
}

/// A single static analysis diagnostic emitted by `wincheck`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Diagnostic {
    /// Rule identifier (`CMD0001`..`CMD4010`).
    pub rule_id: RuleId,
    /// Diagnostic severity.
    pub severity: Severity,
    /// Concise diagnostic message.
    pub message: String,
    /// Primary source span where the issue occurred.
    pub primary_span: Span,
    /// Optional actionable help note.
    pub help: Option<String>,
    /// Optional automatic fix.
    pub fix: Option<SuggestedFix>,
}

/// Metadata descriptor for a rule in the `wincheck` catalog.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleMetadata {
    /// Rule identifier (`CMDxxxx`).
    pub id: RuleId,
    /// Default severity level.
    pub severity: Severity,
    /// Short kebab-case rule name.
    pub name: &'static str,
    /// One-line summary.
    pub summary: &'static str,
    /// Detailed explanation with bad/good examples for `--explain`.
    pub explanation: &'static str,
}

/// Output format for `wincheck` diagnostics.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Display, IsVariant)]
pub enum OutputFormat {
    /// Human-readable Rustc/ShellCheck-style terminal output with source snippets and carets.
    #[default]
    #[display("tty")]
    Tty,
    /// Structured JSON array output.
    #[display("json")]
    Json,
    /// SARIF v2.1.0 static analysis schema output.
    #[display("sarif")]
    Sarif,
    /// Compact `file:line:col: severity: message [CMDxxxx]` GCC format.
    #[display("gcc")]
    Gcc,
}

impl OutputFormat {
    /// Parses an output format name (`"tty"`, `"json"`, `"sarif"`, `"gcc"`).
    ///
    /// # Arguments
    /// * `raw` - Format string.
    ///
    /// # Returns
    /// `Some(OutputFormat)` if recognized, else `None`.
    #[must_use]
    pub fn from_str_name(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "tty" | "text" => Some(Self::Tty),
            "json" => Some(Self::Json),
            "sarif" => Some(Self::Sarif),
            "gcc" => Some(Self::Gcc),
            _ => None,
        }
    }
}

/// Configuration options for running the `wincheck` linter and CST rewriter.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LinterConfig {
    /// Minimum severity threshold to report (defaults to [`Severity::Style`]).
    pub min_severity: Severity,
    /// Explicitly disabled rule IDs (`--exclude`).
    pub excluded_rules: BTreeSet<RuleId>,
    /// Explicitly enabled rule IDs (`--include`; if non-empty, only these rules + non-excluded run).
    pub included_rules: BTreeSet<RuleId>,
    /// Target execution context (`BatchFile` vs `InteractiveRepl`).
    pub exec_context: ExecutionContext,
    /// Auto-fix safety tier (`RecommendedRepair` by default; `UnsafeOptIn` with `--unsafe-fixes`).
    pub fix_safety: FixApplicability,
    /// Fallback [`CodePage`] used when decoding input scripts without a UTF-16 BOM (`Utf8` by default).
    pub codepage: CodePage,
    /// Target shell dialect (`WindowsNtCmd` by default; `MsDos622` enables `CMD5001`–`CMD5010`).
    pub dialect: crate::types::ShellDialect,
}

impl Default for LinterConfig {
    /// Returns the default [`LinterConfig`] (`Severity::Style`, `BatchFile`, `RecommendedRepair`, `CodePage::Utf8`, `WindowsNtCmd`).
    ///
    /// # Returns
    /// Default [`LinterConfig`].
    fn default() -> Self {
        Self {
            min_severity: Severity::Style,
            excluded_rules: BTreeSet::new(),
            included_rules: BTreeSet::new(),
            exec_context: ExecutionContext::BatchFile,
            fix_safety: FixApplicability::RecommendedRepair,
            codepage: CodePage::Utf8,
            dialect: crate::types::ShellDialect::WindowsNtCmd,
        }
    }
}

/// Looks up the default catalog [`Severity`] for a rule code (`"CMD0001"`..`"CMD4010"`).
///
/// # Arguments
/// * `code` - Rule identifier string.
///
/// # Returns
/// Catalog [`Severity`] if found, or [`Severity::Warning`] as fallback.
#[must_use]
pub fn rule_default_severity(code: &str) -> Severity {
    RULE_CATALOG_ENTRIES
        .iter()
        .find(|&&(id, _, _, _, _)| id.eq_ignore_ascii_case(code))
        .map_or(Severity::Warning, |&(_, sev, _, _, _)| sev)
}

/// Constructs a single [`RuleMetadata`] entry concisely.
///
/// # Arguments
/// * `code` - Canonical rule code (`"CMDxxxx"`).
/// * `severity` - Default [`Severity`].
/// * `name` - Short kebab-case rule name.
/// * `summary` - Concise summary line.
/// * `explanation` - Detailed explanation for `--explain`.
///
/// # Returns
/// Populated [`RuleMetadata`].
#[must_use]
fn rule_meta(
    code: &str,
    severity: Severity,
    name: &'static str,
    summary: &'static str,
    explanation: &'static str,
) -> RuleMetadata {
    RuleMetadata {
        id: RuleId::new(code),
        severity,
        name,
        summary,
        explanation,
    }
}

/// Static table of `(code, severity, name, summary, explanation)` entries for all `wincheck` rules.
const RULE_CATALOG_ENTRIES: &[(&str, Severity, &str, &str, &str)] = &[
    (
        "CMD0001",
        Severity::Warning,
        "invalid-directive",
        "Unrecognized or malformed wincheck inline directive.",
        "Use `REM wincheck disable=CMD2001,CMD2003` or `REM wincheck disable=all`.",
    ),
    (
        "CMD1001",
        Severity::Error,
        "double-colon-in-block",
        "`::` label comment used inside a `( ... )` parenthesized block.",
        "In `cmd.exe`, `::` inside `(...)` breaks block parsing if placed on the last line or before another label. Use `REM` instead.",
    ),
    (
        "CMD1002",
        Severity::Error,
        "unbalanced-parentheses",
        "Unbalanced or unclosed `(` or `)` in command block.",
        "Ensure every opening `(` has a matching unescaped `)`.",
    ),
    (
        "CMD1003",
        Severity::Error,
        "unescaped-paren-in-block",
        "Unescaped `)` inside `ECHO` or command arguments inside a `( ... )` block.",
        "Unquoted `)` inside `ECHO text (foo)` inside a block prematurely closes the block. Escape it as `^)`.",
    ),
    (
        "CMD1004",
        Severity::Warning,
        "trailing-whitespace-after-caret",
        "Trailing whitespace after `^` line continuation.",
        "A `^` followed by spaces before a newline escapes the first space rather than the newline. Remove trailing spaces after `^`.",
    ),
    (
        "CMD1005",
        Severity::Error,
        "dangling-else",
        "`ELSE` keyword is not preceded by a parenthesized `(` ... `)` then-branch.",
        "`cmd.exe` only recognizes `ELSE` when the `IF` body is enclosed in parentheses: `IF cond (cmd1) ELSE (cmd2)`.",
    ),
    (
        "CMD1006",
        Severity::Error,
        "multi-char-for-var",
        "`FOR` loop variable must be a single character (e.g., `%%I`).",
        "`cmd.exe` `FOR` variables are single ASCII characters like `%%I` or `%%a`, not `%%item`.",
    ),
    (
        "CMD1007",
        Severity::Error,
        "single-percent-for-var",
        "Single `%I` used for `FOR` variable in a batch script instead of `%%I`.",
        "Inside `.bat`/`.cmd` files, `FOR` variables require double percent signs (`%%I`).",
    ),
    (
        "CMD1008",
        Severity::Warning,
        "utf8-bom",
        "UTF-8 Byte Order Mark (`EF BB BF`) at the start of batch script.",
        "When `cmd.exe` runs under an OEM codepage, a UTF-8 BOM corrupts the first command on line 1. Save as UTF-8 without BOM.",
    ),
    (
        "CMD1009",
        Severity::Info,
        "non-crlf-line-endings",
        "Script uses Unix `LF` or mixed line endings instead of Windows `CRLF`.",
        "`cmd.exe` seeks by byte offset for `GOTO` and `CALL :label`; non-CRLF endings can cause label-offset corruption.",
    ),
    (
        "CMD1010",
        Severity::Error,
        "invalid-set-a-expression",
        "Invalid `SET /A` arithmetic expression syntax or malformed octal (`08`/`09`).",
        "Check for missing operands, unbalanced parentheses, or leading-zero octal numbers `08`/`09` in `SET /A`.",
    ),
    (
        "CMD1011",
        Severity::Warning,
        "unquoted-set-a-special",
        "Unquoted bitwise shift/logic operators (`<<`, `>>`, `&`, `|`, `^`) in `SET /A`.",
        r#"Wrap the entire `SET /A "x=1<<2"` expression in double quotes so `cmd.exe` does not interpret `<`, `>`, `&`, `|` as redirections or pipes."#,
    ),
    (
        "CMD1012",
        Severity::Warning,
        "invalid-label-characters",
        "Label definition contains spaces or delimiter characters after the label name.",
        "`cmd.exe` ignores or truncates characters after the first space/delimiter in `:label name`.",
    ),
    (
        "CMD1013",
        Severity::Error,
        "probable-syntax-misuse",
        r#"Probable syntax misuse (`IF a = b`, `IF (a == b)`, missing `IN`/`DO` in `FOR`, unclosed `"`)."#,
        "Common syntax mistakes such as single `=` in `IF` conditions, C-style parentheses around `IF` conditions, missing `IN` or `DO` keywords in `FOR` loops, or unclosed quotes will fail or misbehave in `cmd.exe`.",
    ),
    (
        "CMD1014",
        Severity::Warning,
        "execution-mode-percent-mismatch",
        "Mismatch between single `%` (REPL mode) and double `%%` (batch file mode).",
        "Batch files (`.bat`/`.cmd`) require `%%I` for `FOR` variables and `%%` for literal percent signs, whereas interactive REPL / `cmd /C` requires single `%I` and `%`.",
    ),
    (
        "CMD1015",
        Severity::Error,
        "empty-compound-block",
        "Empty `( )` parenthesized compound block causes a fatal `cmd.exe` syntax error.",
        "An empty `(...)` block containing no executable command or `REM` statement aborts `cmd.exe` immediately with `) was unexpected at this time.`. Remove the empty block or place `REM` inside it.",
    ),
    (
        "CMD1016",
        Severity::Error,
        "command-line-too-long",
        "Logical command line or `( ... )` compound block exceeds `cmd.exe`'s 8,191-character limit.",
        "`cmd.exe` buffers an entire logical line or parenthesized `(...)` block up to 8,191 characters (`MAX_CMD_LINE_LEN`). Extract large block bodies into `:subroutine` labels invoked via `CALL` or `GOTO`.",
    ),
    (
        "CMD1017",
        Severity::Warning,
        "escaped-pipe-outside-for-f",
        "Caret-escaped pipe or redirection (`^|`, `^>`, `2^>nul`) outside `FOR /F` passes literal characters to argv.",
        "Escapes such as `2^>nul ^|` are only needed inside unquoted `FOR /F` command sets. In normal statements, `^|` and `^>` disable redirection/piping and pass literal `|` and `>` arguments to the program.",
    ),
    (
        "CMD1018",
        Severity::Error,
        "backslash-quote-inversion",
        r#"C-style backslash quote `\"` toggles `cmd.exe` quote mode and exposes raw metacharacters."#,
        r#"`cmd.exe` does not treat `\"` as an escaped quote inside `"..."`; every `"` toggles quote state, leaving interior `&`, `|`, `<`, `>`, `(`, `)` exposed to the shell parser."#,
    ),
    (
        "CMD1019",
        Severity::Warning,
        "corrupted-cr-line-endings",
        r"Double carriage return (`\r\r\n`) or standalone `CR` byte corrupts `cmd.exe` byte-offset label seeks.",
        r"Double `CR` (`0x0D 0x0D 0x0A`) or lone `CR` bytes skew `cmd.exe`'s raw byte-offset `GOTO` and `CALL :label` scanner. Normalize all line endings to clean `CRLF`.",
    ),
    (
        "CMD1020",
        Severity::Warning,
        "literal-tab-in-path-or-set",
        "Literal TAB (`0x09`) character embedded in `SET` value or path argument.",
        r#"A literal `0x09` TAB character inside a `SET` assignment value or adjacent to a `\` or `%VAR%` path expansion silently corrupts filenames and `PATH` entries (outside `FOR /F "delims=..."` options). Replace accidental TAB characters with spaces or clean path separators."#,
    ),
    (
        "CMD2001",
        Severity::Error,
        "stale-percent-var-in-block",
        "Variable is modified via `SET` and read via `%VAR%` inside the same `( ... )` block.",
        "`%VAR%` is expanded once when the entire `(...)` block is read, so it evaluates to the stale value from before the block. Enable `SETLOCAL EnableDelayedExpansion` and use `!VAR!`.",
    ),
    (
        "CMD2002",
        Severity::Warning,
        "delayed-expansion-not-enabled",
        "`!VAR!` used without `SETLOCAL EnableDelayedExpansion` enabled in scope.",
        "`!VAR!` will not expand unless `SETLOCAL EnableDelayedExpansion` (or `cmd /V:ON`) is active.",
    ),
    (
        "CMD2003",
        Severity::Warning,
        "unquoted-if-comparison",
        "Unquoted variable or parameter in `IF` comparison.",
        r#"If `%VAR%` or `%1` is empty or contains spaces, `IF %VAR%==foo` fails with a syntax error. Quote both sides: `IF "%VAR%"=="foo"`."#,
    ),
    (
        "CMD2004",
        Severity::Warning,
        "trailing-whitespace-in-set",
        "Unquoted `SET VAR=value ` has trailing spaces that become part of the variable's value.",
        r#"In `SET VAR=foo & echo`, the space before `&` is stored inside `VAR`! Use `SET "VAR=value"`."#,
    ),
    (
        "CMD2005",
        Severity::Warning,
        "spaces-around-set-equals",
        r#"Spaces around `=` in `SET VAR = value` create a variable named `"VAR "`."#,
        r#"`cmd.exe` includes spaces before `=` in the variable name and spaces after `=` in its value. Write `SET "VAR=value"`."#,
    ),
    (
        "CMD2006",
        Severity::Warning,
        "unquoted-path-argument",
        "Unquoted variable/parameter path passed to file/directory command.",
        r#"Paths containing spaces will split into multiple arguments unless quoted: `"%VAR%"` or `"%~1"`."#,
    ),
    (
        "CMD2007",
        Severity::Warning,
        "double-quoted-positional-arg",
        r#"Quoting `"%1"` instead of `"%~1"` risks doubling quotes (`""path""`)."#,
        r#"Use `"%~1"` to strip any existing outer quotes before adding quotes."#,
    ),
    (
        "CMD2008",
        Severity::Warning,
        "unescaped-special-in-set",
        "Unquoted special characters in `SET` assignment.",
        r#"Wrap `SET "VAR=a&b"` in double quotes so `&`, `|`, `<`, `>` are not parsed as operators."#,
    ),
    (
        "CMD2009",
        Severity::Error,
        "stale-dynamic-var-in-block",
        "Reading `%ERRORLEVEL%`, `%RANDOM%`, or `%TIME%` via `%` inside a `( ... )` block.",
        "Dynamic variables expanded via `%...%` inside `(...)` freeze at their pre-block value. Use `!ERRORLEVEL!` / `!RANDOM!` with Delayed Expansion.",
    ),
    (
        "CMD2010",
        Severity::Warning,
        "shadowing-dynamic-variable",
        "Assigning to dynamic pseudo-variable (`CD`, `DATE`, `TIME`, `RANDOM`, `ERRORLEVEL`).",
        "Running `SET ERRORLEVEL=0` or `SET RANDOM=1` permanently shadows the dynamic pseudo-variable with a static value!",
    ),
    (
        "CMD2011",
        Severity::Info,
        "unescaped-bang-in-delayed-expansion",
        "Unescaped `!` in `ECHO` text while `EnableDelayedExpansion` is active.",
        "When delayed expansion is enabled, `!` is consumed as a variable delimiter even inside double quotes. Escape literal exclamation marks as `^!`.",
    ),
    (
        "CMD2012",
        Severity::Warning,
        "unassigned-variable-reference",
        "Variable is referenced but never assigned in this script.",
        "Check for typos in variable names or ensure the variable is initialized before use.",
    ),
    (
        "CMD2013",
        Severity::Info,
        "unused-variable-assignment",
        "Variable is assigned via `SET` but never read in this script.",
        "Remove dead `SET` assignments or export them intentionally before `ENDLOCAL`.",
    ),
    (
        "CMD2014",
        Severity::Warning,
        "invalid-modifier-on-env-var",
        "Path modifier `%~dpVAR%` used on a named environment variable instead of `%0`–`%9` or `%%I`.",
        "`%~` path modifiers only work on batch parameters (`%~dp0`) and `FOR` variables (`%%~nxI`), not environment variables.",
    ),
    (
        "CMD2015",
        Severity::Error,
        "stale-positional-after-shift",
        "Positional parameter (`%1`–`%9`, `%~1`, `%*`) read after `SHIFT` in the same block or `&` line.",
        "`cmd.exe` expands `%1`–`%9` and `%~1` when parsing the entire `(...)` block or logical line before `SHIFT` executes (and `%*` is never updated by `SHIFT`). Move post-`SHIFT` reads after a `:label` outside the block.",
    ),
    (
        "CMD2016",
        Severity::Error,
        "delayed-var-in-for-r-root",
        "`FOR /R` root directory uses `!VAR!` delayed expansion, which `cmd.exe` parses before `!VAR!` expands.",
        "`cmd.exe` binds `FOR /R [[drive:]path]` prior to Phase-5 delayed expansion, walking a literal `!VAR!` path. Use `PUSHD \"!VAR!\"` with a rootless `FOR /R %%I IN (...)` followed by `POPD`.",
    ),
    (
        "CMD2017",
        Severity::Error,
        "quoted-double-caret-bang",
        "Double-caret `^^!` inside double quotes under `EnableDelayedExpansion` leaves `!` unescaped.",
        "Inside `\"...\"`, Pass 1 preserves both carets in `^^!`, so Pass 2 collapses `^^` to a literal `^` and treats `!` as an unescaped delayed-expansion delimiter. Use a single `^!` inside double quotes.",
    ),
    (
        "CMD2018",
        Severity::Warning,
        "unescaped-bang-in-args",
        "Unescaped `!` (such as `!=` or `#!`) in command arguments is stripped or expanded under `EnableDelayedExpansion`.",
        "When `EnableDelayedExpansion` is active, `cmd.exe` strips unmatched `!` and expands paired `!...!` across all command arguments (corrupting `jq`/`awk` `!=` filters and shebangs). Escape `!` or temporarily `SETLOCAL DisableDelayedExpansion`.",
    ),
    (
        "CMD2019",
        Severity::Error,
        "delayed-var-in-pipeline",
        "Delayed expansion `!VAR!` inside a `|` pipeline fails because `cmd.exe` spawns pipe subshells with `/V:OFF`.",
        "Each side of `cmd1 | cmd2` executes in a child `cmd.exe /c` instance where delayed expansion defaults to disabled (`/V:OFF`). Redirect to a temporary file or expand via `%VAR%` / `CALL`.",
    ),
    (
        "CMD2020",
        Severity::Error,
        "broken-endlocal-tunneling",
        "`ENDLOCAL & SET` uses `!VAR!` after `ENDLOCAL` disables delayed expansion, or `%VAR%` inside a modifying block.",
        "`ENDLOCAL` pops `EnableDelayedExpansion` and local variables before `!VAR!` evaluates on the right of `&`, while `%VAR%` inside an outer `(...)` block reads the stale pre-block value. Tunnel with `ENDLOCAL & SET \"OUT=%LOCAL%\"` at top level.",
    ),
    (
        "CMD2021",
        Severity::Warning,
        "colon-modifier-on-unset-var",
        "Unguarded `%VAR:a=b%` or `!VAR:~0,1!` on an unset or cleared variable expands to the literal modifier tail.",
        "When `VAR` is undefined or cleared via `SET \"VAR=\"`, `%VAR:a=b%` and `!VAR:a=b!` evaluate to literal `\"a=b\"` (and `!VAR:~0,1!` to `\"~0,1\"`) rather than empty string. Guard with `IF DEFINED VAR`.",
    ),
    (
        "CMD2022",
        Severity::Warning,
        "trailing-bs-in-quoted-arg",
        r#"Quoted external-command argument ending in `\` or `%~dp0` (`"C:\dir\"`) escapes the closing quote in Win32 `CommandLineToArgvW`."#,
        r#"External `.exe` tools parsed by `CommandLineToArgvW` treat `\"` before the closing quote as a literal `"` character, merging subsequent flags into the path. Use `"%~dp0."` or strip the trailing backslash."#,
    ),
    (
        "CMD2023",
        Severity::Warning,
        "malformed-dir-path-join",
        r"Redundant backslash in `%~dp0\...` or missing `\` separator after a `:~0,-1`-stripped directory variable.",
        r#"`%~dp0` already ends with `\`, so `%~dp0\sub` produces `\\`; conversely, after `SET "DIR=%DIR:~0,-1%"`, `%DIR%sub` or `%DIR%..` concatenates without a separator (`dir..` collapses to `dir`!)."#,
    ),
    (
        "CMD2024",
        Severity::Warning,
        "quoted-numeric-if-compare",
        r#"Quoted operands in `IF "%X%" GEQ "40"` (`LSS`/`LEQ`/`GTR`/`GEQ`) force ASCII string comparison instead of integer math."#,
        r#"`cmd.exe` only performs 32-bit signed numeric comparison when both operands lack quotes; `"5" GEQ "40"` evaluates to true lexicographically! Omit quotes on numeric `LSS`/`LEQ`/`GTR`/`GEQ` operands."#,
    ),
    (
        "CMD2025",
        Severity::Warning,
        "unquoted-equals-arg-split",
        "Unquoted `key=value` or `--flag=value` argument is silently split on `=` into two positional parameters.",
        "`cmd.exe` treats unquoted `=` as a token delimiter identical to space, splitting `CALL script.cmd --mode=lint` into `%1`=`--mode` and `%2`=`lint`. Quote the argument as `\"--mode=lint\"`.",
    ),
    (
        "CMD2026",
        Severity::Error,
        "leading-digit-env-var-percent",
        "Environment variable starting with a digit (`%7ZIP_VERSION%`) expands `%0`–`%9` positional parameter first.",
        "In `cmd.exe` Pass 1 expansion, `%7ZIP_VERSION%` greedily matches `%7` as positional argument 7 and leaves literal `ZIP_VERSION%`. Reference leading-digit environment variables via delayed expansion (`!7ZIP_VERSION!`) under `SETLOCAL EnableDelayedExpansion`.",
    ),
    (
        "CMD2027",
        Severity::Error,
        "mismatched-var-delimiters",
        "Mismatched `%VAR!` or `!VAR%` variable expansion delimiters never expand as intended.",
        "Hybrid `%VAR!` and `!VAR%` tokens have mismatched opening and closing delimiters, leaving unexpanded literal `%` or `!` fragments at runtime. Use matching `%VAR%` or `!VAR!` delimiters.",
    ),
    (
        "CMD2028",
        Severity::Error,
        "colon-slice-on-for-var",
        "Colon substring or substitution modifier (`%%A:~0,1%` or `%%A:a=b%`) used directly on a `FOR` loop variable.",
        r#"`cmd.exe` supports `:` substring and replacement modifiers only on named environment variables (`%VAR:~0,1%`, `!VAR:a=b!`), never on `%%A` `FOR` loop variables. Copy `SET "_TMP=%%A"` inside the loop and slice `!_TMP:~0,1!` with `EnableDelayedExpansion`."#,
    ),
    (
        "CMD2029",
        Severity::Warning,
        "spurious-caret-inside-quotes",
        "Caret escape (`^(`, `^)`, `^&`, `^|`, `^<`, `^>`) inside double quotes preserves a literal `^` character.",
        r#"Inside double-quoted `"..."` strings, `cmd.exe` Pass 1 already treats `(`, `)`, `&`, `|`, `<`, and `>` as literal characters and does not consume `^`, causing literal `^` characters to appear in output or variable values. Remove the redundant `^` inside quotes."#,
    ),
    (
        "CMD2030",
        Severity::Warning,
        "impossible-var-slice-comparison",
        r#"`IF` compares a fixed-width `%VAR:~...%` substring slice against a longer literal (e.g. `"\\"`) or slices an empty variable."#,
        r#"A 1-character slice such as `%VAR:~-1%` or `%VAR:~0,1%` can never equal a 2-character literal like `"\\"` (`\` is not an escape in `cmd.exe`), and stripping `%VAR:~0,-1%` inside `IF "%VAR:~-1%"==""` corrupts empty variables into literal `"~0,-1"`."#,
    ),
    (
        "CMD2031",
        Severity::Error,
        "quoted-call-var-with-embedded-args",
        r#"Variable holding a command plus flags is invoked inside a single quote pair (`CALL "%CMD_WITH_ARGS%"`)."#,
        r#"Wrapping a variable assigned `script.cmd --flag` inside `CALL "%VAR%"` or `CALL "!VAR!"` forces `cmd.exe` to treat the spaces and flags as part of the executable filename (`The system cannot find the file specified.`). Quote only the executable path when assigning the variable and invoke `CALL %VAR%` or `CALL !VAR!`."#,
    ),
    (
        "CMD3001",
        Severity::Error,
        "missing-goto-label",
        "`GOTO` or `CALL` targets a `:label` that does not exist in the script.",
        "Define `:label` in the script or check for spelling mistakes.",
    ),
    (
        "CMD3002",
        Severity::Warning,
        "duplicate-label",
        "Duplicate `:label` definition in the same script.",
        "`cmd.exe` scans from the current position and jumps to the first matching `:label`, making duplicate labels error-prone.",
    ),
    (
        "CMD3003",
        Severity::Warning,
        "batch-invoked-without-call",
        "Invoking another `.bat`/`.cmd` script without `CALL` transfers control permanently.",
        "Without `CALL`, the current batch script terminates immediately when the child script finishes. Prepend `CALL `.",
    ),
    (
        "CMD3004",
        Severity::Warning,
        "exit-without-b",
        "`EXIT` without `/B` closes the entire `cmd.exe` console session.",
        "Use `EXIT /B [code]` to exit only the current batch script or subroutine.",
    ),
    (
        "CMD3005",
        Severity::Warning,
        "subroutine-fallthrough",
        "Execution falls through into a `:subroutine` label without a preceding `EXIT /B` or `GOTO :EOF`.",
        "Add `EXIT /B` or `GOTO :EOF` before subroutine definitions at the bottom of a script.",
    ),
    (
        "CMD3006",
        Severity::Warning,
        "unreachable-code",
        "Unreachable command after unconditional `GOTO` or `EXIT`.",
        "Commands immediately following `GOTO` or `EXIT` without a `:label` can never execute.",
    ),
    (
        "CMD3007",
        Severity::Error,
        "if-errorlevel-zero",
        "`IF ERRORLEVEL 0` is always true for any non-negative exit code (`ERRORLEVEL >= 0`).",
        "`IF ERRORLEVEL N` tests `ERRORLEVEL >= N`. To test for zero, use `IF %ERRORLEVEL% EQU 0` or `IF NOT ERRORLEVEL 1`.",
    ),
    (
        "CMD3008",
        Severity::Warning,
        "ascending-errorlevel-checks",
        "`IF ERRORLEVEL` checked in ascending order masks higher thresholds.",
        "Because `IF ERRORLEVEL 1` matches all codes `>= 1`, a subsequent `ELSE IF ERRORLEVEL 2` is dead code. Check highest numbers first.",
    ),
    (
        "CMD3009",
        Severity::Warning,
        "goto-inside-block",
        "`GOTO` used inside a `FOR` loop or parenthesized block.",
        "Jumping via `GOTO` inside a `FOR` loop cancels loop iteration state and can corrupt block parsing if jumping to a label inside a block.",
    ),
    (
        "CMD3010",
        Severity::Warning,
        "state-mutation-in-pipe",
        "`SET` or `CD` inside a pipeline `|` executes in a child subshell and is lost.",
        "Each side of `cmd1 | cmd2` runs in a separate `cmd.exe` process. Use `FOR /F` to capture output into parent variables.",
    ),
    (
        "CMD3011",
        Severity::Info,
        "robocopy-errorlevel-trap",
        "`ROBOCOPY` exit codes `0`–`7` indicate success (`1` means files copied).",
        "Checking `IF ERRORLEVEL 1` after `ROBOCOPY` treats successful file copies as failures! Check `IF ERRORLEVEL 8` instead.",
    ),
    (
        "CMD3012",
        Severity::Warning,
        "chained-if-else-binding",
        "Chained `IF cond1 IF cond2 (...) ELSE (...)` binds `ELSE` to `cond2`, skipping `ELSE` when `cond1` is false.",
        "`cmd.exe` attaches `ELSE` to the innermost `IF`. When `cond1` is false, the entire inner `IF ... ELSE ...` is skipped! Combine conditions via a state flag or parenthesize explicitly.",
    ),
    (
        "CMD3013",
        Severity::Warning,
        "cross-file-call-cycle-label",
        "Unbounded `CALL` recursion cycle or missing `:label` in external `CALL \"other.cmd\" :label` target.",
        "Unguarded self or mutual `CALL` cycles overflow `cmd.exe`'s batch call stack (`exit 255`), and `CALL \"other.cmd\" :label` fails at runtime if `:label` is absent from `other.cmd`.",
    ),
    (
        "CMD3014",
        Severity::Warning,
        "setlocal-swallows-exported-env",
        "`SETLOCAL` without `ENDLOCAL` discards `PATH` or environment exports when the script returns.",
        r#"When `SETLOCAL` is active and a script updates `PATH` (without running any subsequent external command) or acts as an `env.cmd` script without `ENDLOCAL`, `cmd.exe`'s implicit `ENDLOCAL` at `EXIT /B` or `EOF` silently discards every variable change. Tunnel exports via `ENDLOCAL & SET "PATH=%PATH%"`."#,
    ),
    (
        "CMD3015",
        Severity::Warning,
        "for-f-swallows-command-errorlevel",
        "Checking `ERRORLEVEL` after `FOR /F ... IN ('cmd')` misses failures when `'cmd'` produces no stdout.",
        "`FOR /F` executes `'cmd'` in a child `cmd.exe /c` pipe; if `'cmd'` exits non-zero with empty stdout, the `DO` body executes zero times and `FOR /F` leaves the parent `ERRORLEVEL` at `0`. Redirect `'cmd'` to a temporary file and check `ERRORLEVEL` before parsing with `FOR /F`.",
    ),
    (
        "CMD3016",
        Severity::Info,
        "unbounded-loop-arg-accumulation",
        r#"`FOR` loop appends unbounded items into an argument variable (`SET "ACC=!ACC! ..."`), risking the 8,191-char limit."#,
        "Accumulating arbitrary file lists or tokens into a single variable inside a `FOR` loop and expanding it onto a command line overflows `cmd.exe`'s 8,191-character `MAX_CMD_LINE_LEN` limit on larger inputs. Process items in batches, inside the loop, or via an `@response` file.",
    ),
    (
        "CMD3017",
        Severity::Warning,
        "caller-context-var-clobber",
        "Clobbering shared caller frame variables (`SCRIPT_DIR`, `THIS_FILE`, `LIBSCRIPT_ROOT_DIR`, or `STACK`) across `CALL`.",
        "Assigning `SCRIPT_DIR` or `THIS_FILE` without `SETLOCAL`, unconditionally overwriting `LIBSCRIPT_ROOT_DIR` with a relative `..` path, or re-invoking self via `CALL` without clearing an active `STACK` recursion guard corrupts caller or child execution frames.",
    ),
    (
        "CMD4001",
        Severity::Warning,
        "cd-without-d-switch",
        "`CD X:/path` with a drive letter but without `/D` does not switch the active drive.",
        "Use `CD /D X:/path` (or `PUSHD X:/path`) to change both the drive and working directory.",
    ),
    (
        "CMD4002",
        Severity::Warning,
        "echo-possibly-empty-var",
        "`ECHO %VAR%` prints `ECHO is off.` if `%VAR%` expands to empty or whitespace.",
        "Use `ECHO(%VAR%` or `ECHO.%VAR%` to safely print a blank line when the variable is empty.",
    ),
    (
        "CMD4003",
        Severity::Warning,
        "for-f-quoted-string-without-usebackq",
        r#"`FOR /F` with double-quoted path `("C:/file.txt")` without `usebackq` parses the path as a string literal."#,
        r#"Add `"usebackq"` to `FOR /F` options when quoting file paths inside `IN ("...")`."#,
    ),
    (
        "CMD4004",
        Severity::Error,
        "dangerous-root-delete",
        "Dangerous `RD /S /Q` or `DEL /S /Q` with `%VAR%/` resolves to root if `VAR` is unset!",
        "If `VAR` is empty, `RD /S /Q` with a trailing backslash wipes the entire drive! Validate `IF DEFINED VAR` first.",
    ),
    (
        "CMD4005",
        Severity::Info,
        "missing-setlocal",
        "Script modifies environment variables via `SET` without `SETLOCAL`.",
        "Add `SETLOCAL` near the top of the script so environment variables do not leak into the caller's session.",
    ),
    (
        "CMD4006",
        Severity::Style,
        "missing-echo-off",
        "Batch script does not begin with `@ECHO OFF`.",
        "Start batch scripts with `@echo off` to prevent echoing every command to stdout.",
    ),
    (
        "CMD4007",
        Severity::Warning,
        "octal-date-time-in-set-a",
        "Using `%DATE%` or `%TIME%` substrings in `SET /A` risks octal `08`/`09` errors.",
        "Months/days/hours `08` and `09` have a leading `0` and fail as invalid octal in `SET /A`. Strip leading zeros or use `1%var%-100`.",
    ),
    (
        "CMD4008",
        Severity::Warning,
        "choice-default-not-in-choices",
        "`CHOICE /D` default key is not present in the `/C` choice list.",
        "Ensure the `/D` default character is one of the characters specified in `/C`.",
    ),
    (
        "CMD4009",
        Severity::Warning,
        "ambiguous-multifile-copy-dest",
        "`COPY` or `MOVE` with multiple sources into a destination not ending with a directory separator.",
        "Append a trailing backslash to the destination directory when copying or moving multiple files so `cmd.exe` does not treat a missing destination as a file.",
    ),
    (
        "CMD4010",
        Severity::Style,
        "prefer-rem-over-double-colon",
        "Prefer standard `REM` over `::` label-comment syntax.",
        "`::` is a degenerate label rather than a true comment command and can misbehave around blocks or line continuations. Prefer `REM`.",
    ),
    (
        "CMD4011",
        Severity::Warning,
        "for-f-non-trailing-space-delim",
        r"`FOR /F` `delims=` contains a non-trailing space that `cmd.exe` drops or misparses.",
        r#"In `FOR /F "options"`, `delims=` terminates at the first space unless space is the final character before `"`. Move `delims= ` to the end of the options string (e.g., `"tokens=1,2 delims= "`)."#,
    ),
    (
        "CMD4012",
        Severity::Error,
        "for-f-cmd-c-quote-stripping",
        r#"`FOR /F` command `IN ('"prog" ... "arg"')` triggers `cmd.exe /c` outer-quote stripping."#,
        r#"`FOR /F` executes commands via `cmd.exe /c <cmd>`. When `<cmd>` starts and ends with `"` and contains more than two quotes, `cmd.exe /c` strips the first and last `"`, breaking the executable path. Wrap the command in an extra `""...""` pair."#,
    ),
    (
        "CMD4013",
        Severity::Warning,
        "forward-slash-in-cmd-builtin",
        "Forward slash `/` in path operand to `cmd.exe` file built-in or `FINDSTR` is misparsed as a command switch.",
        r"Commands like `COPY`, `MOVE`, `DEL`, `RD`, `MD`, `REN`, `TYPE`, `DIR`, and `FINDSTR` treat `/` inside path arguments as option switches. Normalize paths to `\` (`!VAR:/=\!`).",
    ),
    (
        "CMD4014",
        Severity::Info,
        "start-b-missing-stdin-nul",
        "`START /B` without `<NUL` inherits the parent console/pipe `stdin` and can deadlock background workers.",
        "Background processes launched via `START /B` share the parent `stdin` handle and can hang waiting for `EOF` or steal console input. Redirect input explicitly with `<NUL`.",
    ),
    (
        "CMD4015",
        Severity::Info,
        "non-idempotent-mkdir-mklink",
        "Unguarded `MD`/`MKDIR` or `IF NOT EXIST ... MKLINK /J` fails on repeated execution.",
        "`MKDIR` without `IF NOT EXIST` or `2>NUL` fails if the directory exists, and `IF NOT EXIST \"link\" MKLINK /J` fails when `link` is a dangling junction (`IF EXIST` checks the target). Remove stale junctions via `RD` first.",
    ),
    (
        "CMD4016",
        Severity::Info,
        "unguarded-path-duplication",
        r#"Unguarded `SET "PATH=...;%PATH%"` duplicates `PATH` entries across repeated invocations."#,
        "Appending or prepending to `PATH` without checking whether the directory is already in `PATH` grows `PATH` on every call toward the 8,191-byte limit. Guard `PATH` updates with a membership check.",
    ),
    (
        "CMD4017",
        Severity::Warning,
        "findstr-unanchored-space-or-var",
        "`FINDSTR` pattern with spaces or variable expansion without `/C:` splits on spaces into disjunctive `OR` terms.",
        r#"Without `/C:"..."`, `FINDSTR "foo bar"` and `FINDSTR "!VAR!"` split the search string on spaces and match lines containing ANY space-separated word (`foo` OR `bar`). Pass `/C:"..."` for literal multi-word or variable search strings."#,
    ),
    (
        "CMD4018",
        Severity::Error,
        "for-f-backslash-escape-in-options",
        r"C-style `\t`, `\n`, `\r`, or `\0` inside `FOR /F` `delims=` or `eol=` is treated as literal `\` and letter delimiters.",
        r#"`cmd.exe` does not interpret backslash escapes in `FOR /F` option strings: `"delims= \t"` splits input on every literal backslash `\` and every lowercase letter `t`! Omit `delims=` to use `FOR /F`'s default space+TAB delimiters, or embed an actual delimiter character."#,
    ),
    (
        "CMD4019",
        Severity::Warning,
        "awk-gawk-backslash-var-escape",
        r"`awk`/`gawk` `-v` assignment uses a reserved `gawk` built-in name (`exp`, `log`, ...) or unnormalized Windows `\` path.",
        r"`gawk` aborts with a fatal error when `-v` assigns a built-in function name such as `exp` or `log`, and `awk -v` interprets `\t`, `\n`, `\r` C escapes inside Windows paths (and crashes on trailing `\`). Rename reserved `-v` variables and normalize paths via `!VAR:\=/!` or `ENVIRON`.",
    ),
    (
        "CMD4020",
        Severity::Info,
        "unchecked-atomic-move-sharing-race",
        "Unchecked `MOVE` of a freshly written `.tmp` staging file can fail transiently under Windows file-scanner locks.",
        "Antivirus and indexing hooks on Windows briefly hold handles on newly closed `.tmp` files, causing an immediate `MOVE /Y` to fail with `Access is denied.` (`ERROR_SHARING_VIOLATION`). Check `MOVE` failure (`||`) or wrap atomic staging moves in a short retry loop.",
    ),
    (
        "CMD4021",
        Severity::Info,
        "same-second-random-temp-collision",
        "Concurrent `START /B` script constructs temporary paths with single `%RANDOM%` (1-second `srand` seed collision).",
        "Each new `cmd.exe` process seeds `%RANDOM%` from `_time32(NULL)` with 1-second granularity, so background workers spawned via `START /B` within the same second generate identical `%RANDOM%` values. Combine `%RANDOM%_%RANDOM%` with `%TIME%` fractional centiseconds or a worker ID.",
    ),
    (
        "CMD4022",
        Severity::Warning,
        "unguarded-temp-var-expansion",
        r"Path starting with `%TEMP%\` or `%TMP%\` without verifying `TEMP`/`TMP` resolves to drive root `\...` when unset.",
        r#"Minimal Win32 service, container, and SSH environments often omit `TEMP` and `TMP`, turning `"%TEMP%\work.tmp"` into `"\work.tmp"` at the drive root (`C:\work.tmp`). Guard or default `IF NOT DEFINED TEMP SET "TEMP=..."` before constructing temp paths."#,
    ),
    (
        "CMD4023",
        Severity::Info,
        "win32-crlf-stdout-in-posix-bridge",
        r"POSIX `sh -c` bridge captures `$(jq ...)` output from native Win32 `.exe` without stripping trailing `\r` (`CRLF`).",
        r"Native Win32 tools such as `jq.exe` emit `CRLF` (`\r\n`) on stdout, whereas POSIX shells (`sh.exe`, `dash.exe`, `bash.exe`) strip only `\n` in `$(...)` command substitutions, leaving trailing `0x0D` (`\r`) bytes in shell variables. Pipe through `tr -d '\r'`.",
    ),
    (
        "CMD5001",
        Severity::Error,
        "dos-unsupported-set-switch",
        "`SET /A` arithmetic and `SET /P` interactive prompts are unsupported in MS-DOS COMMAND.COM.",
        "MS-DOS COMMAND.COM supports only plain `SET VAR=value` and `SET`. Use `CHOICE` for user prompts or an external DOS utility for integer math.",
    ),
    (
        "CMD5002",
        Severity::Error,
        "dos-unsupported-for-variant",
        "`FOR /F`, `FOR /L`, `FOR /R`, and `FOR /D` switches are unsupported in MS-DOS COMMAND.COM.",
        "MS-DOS COMMAND.COM supports only plain `FOR %%I IN (set) DO command` wildcard/word iteration.",
    ),
    (
        "CMD5003",
        Severity::Error,
        "dos-unsupported-if-syntax",
        "`IF /I`, `IF DEFINED`, `IF CMDEXTVERSION`, `EQU`–`GEQ`, and `ELSE` are unsupported in MS-DOS COMMAND.COM.",
        "MS-DOS COMMAND.COM supports only `IF [NOT] ERRORLEVEL n`, `IF [NOT] EXIST file`, and `IF [NOT] s1==s2` without `ELSE`.",
    ),
    (
        "CMD5004",
        Severity::Error,
        "dos-compound-or-chaining",
        "Parenthesized `( ... )` blocks and `&`, `&&`, `||` command chains are unsupported in MS-DOS COMMAND.COM.",
        "Place commands on separate physical lines and branch with `IF ERRORLEVEL` and `GOTO` labels.",
    ),
    (
        "CMD5005",
        Severity::Error,
        "dos-extended-var-syntax",
        "Delayed `!VAR!`, `%VAR:~...%` / `%VAR:a=b%`, `%*`, and `%~dpnx1` modifiers are unsupported in MS-DOS COMMAND.COM.",
        "MS-DOS COMMAND.COM supports only immediate `%VAR%`, positional `%0`–`%9` (with `SHIFT`), and `%%I`.",
    ),
    (
        "CMD5006",
        Severity::Error,
        "dos-subroutine-or-eof",
        "`CALL :label`, implicit `GOTO :EOF`, and `EXIT /B` are unsupported in MS-DOS COMMAND.COM.",
        "Define an explicit `:EOF` label at the end of the `.BAT` file and invoke external `.BAT` files via `CALL OTHER.BAT`.",
    ),
    (
        "CMD5007",
        Severity::Error,
        "dos-nt-only-builtin",
        "`SETLOCAL`, `ENDLOCAL`, `PUSHD`, `POPD`, `ASSOC`, `FTYPE`, and `MKLINK` are unavailable in MS-DOS COMMAND.COM.",
        "Save and restore variables/directories manually in MS-DOS batch files instead of relying on NT environment/directory stacks.",
    ),
    (
        "CMD5008",
        Severity::Error,
        "dos-numeric-fd-redirect",
        "Numeric handle redirections (`2>`, `2>&1`, `1>&2`) are unsupported in MS-DOS COMMAND.COM.",
        "MS-DOS COMMAND.COM supports only `<`, `>`, and `>>` on standard input (`0`) and standard output (`1`).",
    ),
    (
        "CMD5009",
        Severity::Warning,
        "dos-non-8-3-path",
        "Filename or path segment violates MS-DOS FAT 8.3 limits or uses `.cmd` instead of `.bat`.",
        "Restrict filenames to 1–8 base characters and 0–3 extension characters without spaces, and name batch scripts `.BAT`.",
    ),
    (
        "CMD5010",
        Severity::Warning,
        "dos-psp-tail-too-long",
        "External command argument tail exceeds the 126-byte MS-DOS `PSP:0x80` command-line limit.",
        "Shorten the argument tail to 126 bytes or pass `@response.rsp` when invoking DJGPP/DOS tools.",
    ),
];

/// Returns the complete catalog of all `wincheck` rules (`CMD0001`–`CMD5010`).
///
/// # Returns
/// Vector of [`RuleMetadata`] descriptors for every rule in the linter.
#[must_use]
pub fn all_rule_metadata() -> Vec<RuleMetadata> {
    RULE_CATALOG_ENTRIES
        .iter()
        .map(|&(code, sev, name, summary, explanation)| {
            rule_meta(code, sev, name, summary, explanation)
        })
        .collect()
}

/// Looks up the [`RuleMetadata`] for `rule_id` (`--explain CMDxxxx`).
///
/// # Arguments
/// * `rule_id` - Rule code string (e.g., `"CMD2001"`).
///
/// # Returns
/// `Ok(RuleMetadata)` if found.
///
/// # Errors
/// Returns [`CmdError::LinterRuleNotFound`] if the rule code is not in the catalog.
pub fn explain_rule(rule_id: &str) -> Result<RuleMetadata, CmdError> {
    let target = RuleId::new(rule_id);
    all_rule_metadata()
        .into_iter()
        .find(|m| m.id == target)
        .ok_or_else(|| CmdError::LinterRuleNotFound {
            rule_id: rule_id.to_owned(),
        })
}
