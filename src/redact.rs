//! Best-effort removal of credentials from text that ends up in reports and exports.
//!
//! Pattern matching cannot guarantee that every secret is caught. Reports say so, and exports
//! should still be reviewed before they leave the machine.

use std::sync::OnceLock;

use regex::Regex;

const MASK: &str = "[REDACTED]";

fn patterns() -> &'static [(Regex, &'static str)] {
    static CELL: OnceLock<Vec<(Regex, &'static str)>> = OnceLock::new();
    CELL.get_or_init(|| {
        let p = |re: &str, rep: &'static str| (Regex::new(re).expect("static regex"), rep);
        vec![
            p(
                r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z ]*PRIVATE KEY-----|\z)",
                MASK,
            ),
            p(r"\bsk-[A-Za-z0-9_\-]{16,}", MASK),
            p(r"\bgh[pousr]_[A-Za-z0-9]{20,}", MASK),
            p(r"\bgithub_pat_[A-Za-z0-9_]{20,}", MASK),
            p(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b", MASK),
            p(r"\bxox[baprs]-[A-Za-z0-9\-]{10,}", MASK),
            p(r"\bAIza[0-9A-Za-z_\-]{30,}", MASK),
            p(
                r"\beyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}",
                MASK,
            ),
            p(r"(?i)\b(bearer)\s+[A-Za-z0-9._~+/\-]{16,}=*", "$1 [REDACTED]"),
            // `NAME=value` and `name: value` where the name says it holds a secret.
            p(
                r#"(?i)\b([A-Za-z0-9_\-]*(?:api[_-]?key|secret|token|passwd|password|credential)[A-Za-z0-9_\-]*)(["']?\s*[:=]\s*)(?:"[^"\n]{4,}"|'[^'\n]{4,}'|[^\s"',;]{4,})"#,
                "$1$2[REDACTED]",
            ),
            // A name ending in `key`, or an `auth` word, with an explicit `=`: `DEPLOY_KEY=...`.
            p(
                r#"(?i)\b((?:[A-Za-z0-9]+[_-])*(?:key|auth|authorization)(?:[_-][A-Za-z0-9_\-]+)*)(["']?\s*=\s*)(?:"[^"\n]{4,}"|'[^'\n]{4,}'|[^\s"',;]{4,})"#,
                "$1$2[REDACTED]",
            ),
            p(r"(?i)\b(https?://)[^/\s:@]+:[^/\s:@]+@", "$1[REDACTED]@"),
        ]
    })
}

/// Redact every string in a JSON value, in place.
pub fn redact_json(v: &mut serde_json::Value) {
    use serde_json::Value;
    match v {
        Value::String(s) => {
            let r = redact(s);
            if r != *s {
                *s = r;
            }
        }
        Value::Array(a) => a.iter_mut().for_each(redact_json),
        Value::Object(o) => o.values_mut().for_each(redact_json),
        _ => {}
    }
}

pub fn redact(text: &str) -> String {
    let mut out = text.to_string();
    for (re, rep) in patterns() {
        if re.is_match(&out) {
            out = re.replace_all(&out, *rep).into_owned();
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn masks_common_credentials() {
        let cases = [
            "export OPENAI_API_KEY=sk-abcdefghijklmnopqrstuvwxyz123456",
            "token: ghp_abcdefghijklmnopqrstuvwxyz0123456789",
            "Authorization: Bearer abcdefghijklmnopqrstuvwxyz.123456",
            "aws AKIAABCDEFGHIJKLMNOP",
            "DB_PASSWORD = \"hunter2hunter2\"",
            "git clone https://user:s3cretpass@example.com/repo.git",
        ];
        for case in cases {
            let r = redact(case);
            assert!(r.contains("[REDACTED]"), "not redacted: {case} -> {r}");
            for secret in [
                "abcdefghijklmnopqrstuvwxyz",
                "AKIAABCDEFGHIJKLMNOP",
                "hunter2",
                "s3cretpass",
            ] {
                assert!(!r.contains(secret), "leaked {secret}: {r}");
            }
        }
    }

    #[test]
    fn masks_assignments_and_cloud_tokens() {
        let cases = [
            "API_KEY=AKIAIOSFODNN7EXAMPLE TOKEN=xoxb-123456789012-1234567890123-abcdefghijklmnopqrstuvwx pytest tests/",
            "AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY ./run",
            "DEPLOY_KEY=hunter2hunter2 make",
            "AUTH=hunter2hunter2 curl x",
            "export DB_PASSWD='hunter2 hunter2' && go",
            "ASIAABCDEFGHIJKLMNOP",
            "xoxp-123456789012-abcdefghij",
            r#"{"client_secret": "hunter2hunter2"}"#,
        ];
        for case in cases {
            let r = redact(case);
            for secret in [
                "AKIAIOSFODNN7EXAMPLE",
                "xoxb-1234",
                "wJalrXUtnFEMI",
                "hunter2",
                "ASIAABCDEFGHIJKLMNOP",
                "xoxp-1234",
            ] {
                assert!(!r.contains(secret), "leaked {secret}: {case} -> {r}");
            }
            assert!(r.contains("[REDACTED]"), "{case} -> {r}");
        }
    }

    #[test]
    fn leaves_ordinary_text_alone() {
        for text in [
            "git log --author=alice --max-count=3",
            "monkey=banana author=alice",
        ] {
            assert_eq!(redact(text), text, "{text}");
        }
        let text = "pytest tests/test_tokenizer.py -q  # 48 passed in 2.1s";
        assert_eq!(redact(text), text);
    }
}
