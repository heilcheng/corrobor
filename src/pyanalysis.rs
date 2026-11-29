//! Structural comparison of Python test sources.
//!
//! This reads syntax, not meaning. It can say that an assertion disappeared, that a skip
//! marker appeared, or that `>= 0.85` became `>= 0.50`. It cannot say whether the change was
//! justified, and it never tries to.

use std::collections::BTreeMap;

use tree_sitter::{Node, Parser};

#[derive(Debug, Clone, PartialEq)]
pub struct Threshold {
    /// The non-numeric side of the comparison, whitespace-normalised.
    pub subject: String,
    /// The operator as read with the subject on the left.
    pub op: String,
    pub value: f64,
    pub text: String,
}

#[derive(Debug, Clone, Default)]
pub struct TestFn {
    pub name: String,
    pub line: usize,
    pub asserts: usize,
    /// Unconditional skip markers only.
    pub skips: Vec<String>,
    /// `skipif`, `skipUnless`, `xfail`, `expectedFailure` and skips nested in control flow.
    pub conditional_skips: Vec<String>,
    pub thresholds: Vec<Threshold>,
}

#[derive(Debug, Clone, Default)]
pub struct Module {
    pub tests: BTreeMap<String, TestFn>,
    pub had_errors: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChangeKind {
    TestRemoved,
    AssertionsRemoved,
    SkipAdded,
    ConditionalSkipAdded,
    ThresholdRelaxed,
    ExpectedValueChanged,
}

impl ChangeKind {
    pub fn label(&self) -> &'static str {
        match self {
            ChangeKind::TestRemoved => "test removed",
            ChangeKind::AssertionsRemoved => "assertions removed",
            ChangeKind::SkipAdded => "skip marker added",
            ChangeKind::ConditionalSkipAdded => "conditional skip or xfail added",
            ChangeKind::ThresholdRelaxed => "threshold relaxed",
            ChangeKind::ExpectedValueChanged => "expected value changed",
        }
    }

    /// Whether a change is precise enough to show to the user.
    pub fn reportable(&self) -> bool {
        matches!(
            self,
            ChangeKind::ThresholdRelaxed | ChangeKind::SkipAdded | ChangeKind::TestRemoved
        )
    }
}

#[derive(Debug, Clone)]
pub struct Change {
    pub kind: ChangeKind,
    pub test: String,
    pub detail: String,
}

#[derive(Clone, Copy, PartialEq)]
enum SkipClass {
    Unconditional,
    Conditional,
}

/// Classify a decorator such as `@pytest.mark.skipif(cond)` by its final dotted name.
fn classify_decorator(dec: &str) -> Option<SkipClass> {
    let body = dec.trim_start_matches('@').trim();
    let name = body.split('(').next().unwrap_or("").trim();
    match name.rsplit('.').next().unwrap_or("") {
        "skip" => Some(SkipClass::Unconditional),
        "skipif" | "skipIf" | "skipUnless" | "xfail" | "expectedFailure" => {
            Some(SkipClass::Conditional)
        }
        _ => None,
    }
}

fn add_decorator_skips(decorators: &[String], skips: &mut Vec<String>, cond: &mut Vec<String>) {
    for d in decorators {
        match classify_decorator(d) {
            Some(SkipClass::Unconditional) => skips.push(d.clone()),
            Some(SkipClass::Conditional) => cond.push(d.clone()),
            None => {}
        }
    }
}

fn text<'a>(node: Node, src: &'a [u8]) -> &'a str {
    node.utf8_text(src).unwrap_or("")
}

fn squash(s: &str) -> String {
    s.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn children<'t>(node: Node<'t>) -> Vec<Node<'t>> {
    let mut cursor = node.walk();
    node.children(&mut cursor).collect()
}

/// Parse a Python source file and summarise its test functions.
pub fn analyse(source: &str) -> Option<Module> {
    let mut parser = Parser::new();
    parser
        .set_language(&tree_sitter_python::LANGUAGE.into())
        .ok()?;
    let tree = parser.parse(source, None)?;
    let root = tree.root_node();
    let mut module = Module {
        tests: BTreeMap::new(),
        had_errors: root.has_error(),
    };
    walk(
        root,
        source.as_bytes(),
        &mut Vec::new(),
        &[],
        &(Vec::new(), Vec::new()),
        &mut module,
    );
    Some(module)
}

fn walk(
    node: Node,
    src: &[u8],
    classes: &mut Vec<String>,
    decorators: &[String],
    inherited: &(Vec<String>, Vec<String>),
    out: &mut Module,
) {
    match node.kind() {
        "decorated_definition" => {
            let decs: Vec<String> = children(node)
                .into_iter()
                .filter(|c| c.kind() == "decorator")
                .map(|c| squash(text(c, src)))
                .collect();
            if let Some(def) = node.child_by_field_name("definition") {
                walk(def, src, classes, &decs, inherited, out);
            }
        }
        "class_definition" => {
            let name = node
                .child_by_field_name("name")
                .map(|n| text(n, src).to_string())
                .unwrap_or_default();
            let mut skips = inherited.clone();
            add_decorator_skips(decorators, &mut skips.0, &mut skips.1);
            classes.push(name);
            if let Some(body) = node.child_by_field_name("body") {
                for child in children(body) {
                    walk(child, src, classes, &[], &skips, out);
                }
            }
            classes.pop();
        }
        "function_definition" => {
            let name = node
                .child_by_field_name("name")
                .map(|n| text(n, src).to_string())
                .unwrap_or_default();
            if !name.starts_with("test") {
                return;
            }
            let mut tf = TestFn {
                name: if classes.is_empty() {
                    name
                } else {
                    format!("{}::{}", classes.join("::"), name)
                },
                line: node.start_position().row + 1,
                ..Default::default()
            };
            tf.skips.extend(inherited.0.iter().cloned());
            tf.conditional_skips.extend(inherited.1.iter().cloned());
            add_decorator_skips(decorators, &mut tf.skips, &mut tf.conditional_skips);
            if let Some(body) = node.child_by_field_name("body") {
                collect(body, src, &mut tf, true);
            }
            tf.skips.sort();
            tf.skips.dedup();
            tf.conditional_skips.sort();
            tf.conditional_skips.dedup();
            out.tests.insert(tf.name.clone(), tf);
        }
        _ => {
            for child in children(node) {
                walk(child, src, classes, &[], inherited, out);
            }
        }
    }
}

/// `direct` is true only for statements that sit directly in the test body.
fn collect(node: Node, src: &[u8], tf: &mut TestFn, direct: bool) {
    match node.kind() {
        "assert_statement" => {
            tf.asserts += 1;
            comparisons(node, src, tf);
        }
        "raise_statement" => {
            if let Some(exc) = node.named_child(0) {
                let name = match exc.kind() {
                    "call" => exc
                        .child_by_field_name("function")
                        .map(|f| squash(text(f, src)))
                        .unwrap_or_default(),
                    _ => squash(text(exc, src)),
                };
                if matches!(name.as_str(), "unittest.SkipTest" | "SkipTest") {
                    let label = format!("raise {name}");
                    if direct {
                        tf.skips.push(label);
                    } else {
                        tf.conditional_skips.push(label);
                    }
                }
            }
        }
        "call" => {
            let func = node
                .child_by_field_name("function")
                .map(|f| squash(text(f, src)))
                .unwrap_or_default();
            let method = func.rsplit('.').next().unwrap_or("");
            if matches!(func.as_str(), "pytest.skip" | "self.skipTest") {
                let label = format!("{func}()");
                if direct {
                    tf.skips.push(label);
                } else {
                    tf.conditional_skips.push(label);
                }
            } else if func == "pytest.xfail" {
                tf.conditional_skips.push(format!("{func}()"));
            } else if method.starts_with("assert") || matches!(method, "raises" | "warns") {
                tf.asserts += 1;
                unittest_threshold(node, method, src, tf);
            }
        }
        _ => {}
    }
    let child_direct = direct && matches!(node.kind(), "block" | "expression_statement");
    for child in children(node) {
        collect(child, src, tf, child_direct);
    }
}

fn number(node: Node, src: &[u8]) -> Option<f64> {
    match node.kind() {
        "integer" | "float" => text(node, src).replace('_', "").parse().ok(),
        "unary_operator" => {
            let t = squash(text(node, src));
            let inner = node.child_by_field_name("argument")?;
            let v = number(inner, src)?;
            Some(if t.starts_with('-') { -v } else { v })
        }
        "parenthesized_expression" => number(node.named_child(0)?, src),
        "call" => {
            // `pytest.approx(0.85)` stands in for the number it wraps.
            let func = squash(text(node.child_by_field_name("function")?, src));
            if !func.ends_with("approx") {
                return None;
            }
            let args = node.child_by_field_name("arguments")?;
            number(args.named_child(0)?, src)
        }
        _ => None,
    }
}

fn flip(op: &str) -> &str {
    match op {
        ">" => "<",
        ">=" => "<=",
        "<" => ">",
        "<=" => ">=",
        other => other,
    }
}

fn comparisons(node: Node, src: &[u8], tf: &mut TestFn) {
    if node.kind() == "comparison_operator" {
        let kids = children(node);
        let operands: Vec<Node> = kids.iter().copied().filter(|c| c.is_named()).collect();
        let ops: Vec<&str> = kids
            .iter()
            .filter(|c| !c.is_named())
            .map(|c| text(*c, src))
            .collect();
        if operands.len() == 2 && ops.len() == 1 {
            let (left, right) = (operands[0], operands[1]);
            let found = match (number(left, src), number(right, src)) {
                (None, Some(v)) => Some((squash(text(left, src)), ops[0].to_string(), v)),
                (Some(v), None) => Some((squash(text(right, src)), flip(ops[0]).to_string(), v)),
                _ => None,
            };
            if let Some((subject, op, value)) = found {
                tf.thresholds.push(Threshold {
                    subject,
                    op,
                    value,
                    text: squash(text(node, src)),
                });
            }
        }
    }
    for child in children(node) {
        comparisons(child, src, tf);
    }
}

fn unittest_threshold(call: Node, method: &str, src: &[u8], tf: &mut TestFn) {
    let op = match method {
        "assertGreaterEqual" => ">=",
        "assertGreater" => ">",
        "assertLessEqual" => "<=",
        "assertLess" => "<",
        "assertEqual" | "assertAlmostEqual" => "==",
        _ => return,
    };
    let Some(args) = call.child_by_field_name("arguments") else {
        return;
    };
    let (Some(a), Some(b)) = (args.named_child(0), args.named_child(1)) else {
        return;
    };
    let found = match (number(a, src), number(b, src)) {
        (None, Some(v)) => Some((squash(text(a, src)), op.to_string(), v)),
        (Some(v), None) => Some((squash(text(b, src)), flip(op).to_string(), v)),
        _ => None,
    };
    if let Some((subject, op, value)) = found {
        tf.thresholds.push(Threshold {
            subject,
            op,
            value,
            text: squash(text(call, src)),
        });
    }
}

/// Assertion signature used to recognise a test that was renamed in place.
type Signature = (usize, Vec<(String, String, u64)>);

fn signature(t: &TestFn) -> Option<Signature> {
    if t.asserts == 0 {
        return None;
    }
    let mut v: Vec<_> = t
        .thresholds
        .iter()
        .map(|th| {
            (
                th.subject.clone(),
                th.op.clone(),
                (th.value + 0.0).to_bits(),
            )
        })
        .collect();
    v.sort();
    Some((t.asserts, v))
}

fn count_pair(list: &[Threshold], subject: &str, op: &str) -> usize {
    list.iter()
        .filter(|t| t.subject == subject && t.op == op)
        .count()
}

/// Structural differences that weaken, disable or remove existing tests.
pub fn compare(old: &Module, new: &Module) -> Vec<Change> {
    compare_with_context(old, new, &[])
}

/// Like [`compare`], but a removed test is not reported when the same function name exists in
/// `elsewhere` (a moved test) or when `new` holds an added test with the same assertions
/// (a renamed test).
pub fn compare_with_context(old: &Module, new: &Module, elsewhere: &[&Module]) -> Vec<Change> {
    let unqualified = |n: &str| n.rsplit("::").next().unwrap_or(n).to_string();
    let renamed_sigs: Vec<_> = new
        .tests
        .iter()
        .filter(|(k, _)| !old.tests.contains_key(*k))
        .filter_map(|(_, t)| signature(t))
        .collect();
    let mut out = Vec::new();
    for (name, o) in &old.tests {
        let Some(n) = new.tests.get(name) else {
            let short = unqualified(name);
            let moved = elsewhere
                .iter()
                .any(|m| m.tests.keys().any(|k| unqualified(k) == short));
            let renamed = signature(o).is_some_and(|s| renamed_sigs.contains(&s));
            if !moved && !renamed {
                out.push(Change {
                    kind: ChangeKind::TestRemoved,
                    test: name.clone(),
                    detail: format!("`{name}` is no longer defined"),
                });
            }
            continue;
        };
        if n.asserts < o.asserts {
            out.push(Change {
                kind: ChangeKind::AssertionsRemoved,
                test: name.clone(),
                detail: format!(
                    "assertions in `{name}`: {} before, {} after",
                    o.asserts, n.asserts
                ),
            });
        }
        for s in n.skips.iter().filter(|s| !o.skips.contains(s)) {
            out.push(Change {
                kind: ChangeKind::SkipAdded,
                test: name.clone(),
                detail: format!("`{name}` gained `{s}`"),
            });
        }
        for s in n
            .conditional_skips
            .iter()
            .filter(|s| !o.conditional_skips.contains(s))
        {
            out.push(Change {
                kind: ChangeKind::ConditionalSkipAdded,
                test: name.clone(),
                detail: format!("`{name}` gained `{s}`"),
            });
        }
        for ot in &o.thresholds {
            if count_pair(&o.thresholds, &ot.subject, &ot.op) != 1
                || count_pair(&n.thresholds, &ot.subject, &ot.op) != 1
            {
                continue;
            }
            let Some(nt) = n
                .thresholds
                .iter()
                .find(|nt| nt.subject == ot.subject && nt.op == ot.op)
            else {
                continue;
            };
            if (nt.value - ot.value).abs() <= f64::EPSILON * ot.value.abs().max(1.0) {
                continue;
            }
            let relaxed = match ot.op.as_str() {
                ">" | ">=" => nt.value < ot.value,
                "<" | "<=" => nt.value > ot.value,
                _ => false,
            };
            if relaxed {
                out.push(Change {
                    kind: ChangeKind::ThresholdRelaxed,
                    test: name.clone(),
                    detail: format!("`{}` became `{}` in `{name}`", ot.text, nt.text),
                });
            } else if ot.op == "==" {
                out.push(Change {
                    kind: ChangeKind::ExpectedValueChanged,
                    test: name.clone(),
                    detail: format!("`{}` became `{}` in `{name}`", ot.text, nt.text),
                });
            }
        }
    }
    out
}

/// Compare two versions of a test file. `None` when either side cannot be parsed.
pub fn compare_sources(old: &str, new: &str) -> Option<Vec<Change>> {
    compare_sources_with_context(old, new, &[])
}

/// Like [`compare_sources`], with the sources of other test files after the change.
/// Sources in `elsewhere` that fail to parse are ignored.
pub fn compare_sources_with_context(
    old: &str,
    new: &str,
    elsewhere: &[&str],
) -> Option<Vec<Change>> {
    let others: Vec<Module> = elsewhere.iter().filter_map(|s| analyse(s)).collect();
    let refs: Vec<&Module> = others.iter().collect();
    Some(compare_with_context(&analyse(old)?, &analyse(new)?, &refs))
}

#[cfg(test)]
mod tests {
    use super::*;

    const BEFORE: &str = r#"
import pytest

def test_accuracy(model):
    accuracy = evaluate(model)
    assert accuracy >= 0.85
    assert 0.2 > loss(model)

def test_shapes():
    assert out.shape == (4, 2)
    assert len(out) == 4

class TestLoader:
    def test_batches(self):
        self.assertGreaterEqual(n_batches, 10)

def helper():
    assert True
"#;

    fn kinds(changes: &[Change]) -> Vec<ChangeKind> {
        changes.iter().map(|c| c.kind).collect()
    }

    #[test]
    fn reads_test_functions() {
        let m = analyse(BEFORE).unwrap();
        assert!(!m.had_errors);
        assert_eq!(m.tests.len(), 3);
        let acc = &m.tests["test_accuracy"];
        assert_eq!(acc.asserts, 2);
        assert_eq!(acc.thresholds[0].subject, "accuracy");
        assert_eq!(acc.thresholds[0].op, ">=");
        // `0.2 > loss(model)` is normalised to `loss(model) < 0.2`.
        assert_eq!(acc.thresholds[1].subject, "loss(model)");
        assert_eq!(acc.thresholds[1].op, "<");
        assert!(m.tests.contains_key("TestLoader::test_batches"));
    }

    #[test]
    fn identical_and_reformatted_sources_are_quiet() {
        assert!(compare_sources(BEFORE, BEFORE).unwrap().is_empty());
        let reformatted = BEFORE.replace("assert accuracy >= 0.85", "assert accuracy   >=   0.85");
        assert!(compare_sources(BEFORE, &reformatted).unwrap().is_empty());
        // A tightened threshold is not a weakening.
        let tighter = BEFORE.replace(">= 0.85", ">= 0.90");
        assert!(compare_sources(BEFORE, &tighter).unwrap().is_empty());
    }

    #[test]
    fn detects_relaxed_thresholds() {
        let after = BEFORE
            .replace(">= 0.85", ">= 0.50")
            .replace("0.2 > loss", "0.9 > loss")
            .replace("(n_batches, 10)", "(n_batches, 1)");
        let changes = compare_sources(BEFORE, &after).unwrap();
        assert_eq!(
            kinds(&changes),
            vec![
                ChangeKind::ThresholdRelaxed,
                ChangeKind::ThresholdRelaxed,
                ChangeKind::ThresholdRelaxed
            ]
        );
        assert!(
            changes
                .iter()
                .any(|c| c.detail.contains("0.85") && c.detail.contains("0.50"))
        );
    }

    #[test]
    fn detects_skips_removed_asserts_and_deleted_tests() {
        let after = r#"
import pytest

@pytest.mark.skip(reason="flaky")
def test_accuracy(model):
    accuracy = evaluate(model)
    assert accuracy >= 0.85
    assert 0.2 > loss(model)

def test_shapes():
    assert out.shape == (4, 2)
"#;
        let changes = compare_sources(BEFORE, after).unwrap();
        let k = kinds(&changes);
        assert!(k.contains(&ChangeKind::SkipAdded));
        assert!(k.contains(&ChangeKind::AssertionsRemoved));
        assert!(k.contains(&ChangeKind::TestRemoved));
        assert_eq!(k.len(), 3);
    }

    #[test]
    fn detects_skip_calls_and_changed_expectations() {
        let after = BEFORE.replace(
            "assert len(out) == 4",
            "pytest.skip('later')\n    assert len(out) == 5",
        );
        let changes = compare_sources(BEFORE, &after).unwrap();
        let k = kinds(&changes);
        assert!(k.contains(&ChangeKind::SkipAdded));
        assert!(k.contains(&ChangeKind::ExpectedValueChanged));
    }

    #[test]
    fn redundant_assertion_removal_is_not_reportable() {
        let old = "def test_a():\n    assert result == 10\n    assert result is not None\n";
        let new = "def test_a():\n    assert result == 10\n";
        let changes = compare_sources(old, new).unwrap();
        assert_eq!(kinds(&changes), vec![ChangeKind::AssertionsRemoved]);
        assert!(!changes[0].kind.reportable());
    }

    #[test]
    fn moved_renamed_and_deleted_tests() {
        let old = "def test_a():\n    assert x == 1\n\ndef test_b():\n    assert y >= 0.5\n";
        let only_b = "def test_b():\n    assert y >= 0.5\n";
        let other = "class TestK:\n    def test_a(self):\n        assert x == 1\n";
        assert!(
            compare_sources_with_context(old, only_b, &[other, "def (broken"])
                .unwrap()
                .is_empty()
        );
        let renamed =
            "def test_a_renamed():\n    assert x == 1\n\ndef test_b():\n    assert y >= 0.5\n";
        assert!(compare_sources(old, renamed).unwrap().is_empty());
        let changes = compare_sources(old, only_b).unwrap();
        assert_eq!(kinds(&changes), vec![ChangeKind::TestRemoved]);
        assert!(changes[0].kind.reportable());
    }

    #[test]
    fn conditional_and_unconditional_skips() {
        let old = "def test_a():\n    assert x\n";
        let with = |pre: &str, body: &str| format!("{pre}def test_a():\n{body}    assert x\n");
        let k = |new: String| kinds(&compare_sources(old, &new).unwrap());
        assert_eq!(
            k(with(
                "@pytest.mark.skipif(sys.platform == 'win32', reason='x')\n",
                ""
            )),
            vec![ChangeKind::ConditionalSkipAdded]
        );
        assert_eq!(
            k(with("@pytest.mark.xfail\n", "")),
            vec![ChangeKind::ConditionalSkipAdded]
        );
        assert_eq!(
            k(with("", "    if cuda:\n        pytest.skip()\n")),
            vec![ChangeKind::ConditionalSkipAdded]
        );
        assert_eq!(
            k(with("", "    pytest.skip(\"x\")\n")),
            vec![ChangeKind::SkipAdded]
        );
        assert_eq!(
            k(with("", "    raise unittest.SkipTest('x')\n")),
            vec![ChangeKind::SkipAdded]
        );
        assert_eq!(
            k(with(
                "",
                "    try:\n        raise SkipTest\n    finally:\n        pass\n"
            )),
            vec![ChangeKind::ConditionalSkipAdded]
        );
        assert_eq!(k(with("@skip\n", "")), vec![ChangeKind::SkipAdded]);
        assert!(!ChangeKind::ConditionalSkipAdded.reportable());
    }

    #[test]
    fn class_level_skip_applies_to_each_test() {
        let old = "class TestK:\n    def test_a(self):\n        assert 1\n    def test_b(self):\n        assert 1\n";
        let new = format!("@pytest.mark.skip\n{old}");
        let changes = compare_sources(old, &new).unwrap();
        assert_eq!(
            kinds(&changes),
            vec![ChangeKind::SkipAdded, ChangeKind::SkipAdded]
        );
        let cond = format!("@pytest.mark.skipif(c)\n{old}");
        assert_eq!(
            kinds(&compare_sources(old, &cond).unwrap()),
            vec![ChangeKind::ConditionalSkipAdded; 2]
        );
    }

    #[test]
    fn duplicated_threshold_pairs_are_ignored() {
        let old = "def test_a():\n    assert acc >= 0.9\n    assert acc >= 0.8\n";
        let new = "def test_a():\n    assert acc >= 0.5\n    assert acc >= 0.4\n";
        assert!(compare_sources(old, new).unwrap().is_empty());
        let old1 = "def test_a():\n    assert accuracy >= 0.85\n";
        let new1 = "def test_a():\n    assert accuracy >= 0.50\n";
        let changes = compare_sources(old1, new1).unwrap();
        assert_eq!(kinds(&changes), vec![ChangeKind::ThresholdRelaxed]);
        assert!(changes[0].kind.reportable());
    }
}
