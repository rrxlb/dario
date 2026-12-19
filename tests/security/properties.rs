//! Bounded mutation fuzzing. Never execute inputs or send them over the network.
use super::super::credential_origin;
use crate::bash_ast;
use crate::sandbox::network::{decide, Rules, Verdict};
use std::collections::HashSet;

struct Mutator(u64);
impl Mutator {
    fn pick(&mut self, count: usize) -> usize {
        // A reproducible test sequence, never used for credentials.
        self.0 = self.0.wrapping_mul(6364136223846793005).wrapping_add(1);
        (self.0 >> 32) as usize % count
    }

    fn mutate(&mut self, corpus: &[&str]) -> String {
        const TOKENS: &[&str] = &[
            "", " ", "/", "\\", ":", "@", ".", "..", "&", "|", ";", "#", "*", "%00", "%2f", "?",
            "0", "443", "-1", "[", "]", "\t", "\r\n", "\0", "\u{202e}", "é", "。", "👋", "'", "\"",
            "$(", ")", "\u{7f}", "$HOME", "=", "\x60", "<<",
        ];
        let mut value: Vec<char> = corpus[self.pick(corpus.len())].chars().collect();
        for _ in 0..=self.pick(8) {
            let start = self.pick(value.len() + 1);
            let end = start + self.pick((value.len() - start).min(4) + 1);
            value.splice(start..end, TOKENS[self.pick(TOKENS.len())].chars());
        }
        value.into_iter().collect()
    }
}

#[test]
fn origin_shell_and_network_invariants() {
    let seed = std::env::var("DARIO_FUZZ_SEED")
        .map(|s| s.parse::<u64>().expect("numeric DARIO_FUZZ_SEED"))
        .unwrap_or(0xDA710);
    let cases = std::env::var("DARIO_FUZZ_CASES")
        .map(|s| s.parse::<usize>().expect("numeric DARIO_FUZZ_CASES"))
        .unwrap_or(512);
    assert!((1..=100_000).contains(&cases));
    eprintln!("DARIO_FUZZ_SEED={seed} DARIO_FUZZ_CASES={cases}");
    let mut rng = Mutator(seed);
    let base = "https://api.example.test";
    let rules = Rules {
        allowed_domains: vec!["api.example.test:443".into()],
        denied_domains: vec!["blocked.example.test".into()],
        strict_allowlist: true,
        ..Rules::default()
    };
    for index in 0..cases {
        let url = rng.mutate(&[
            base,
            "https://api.example.test:443/messages",
            "https://other.test",
            "http://localhost",
            "https://[::1]",
        ]);
        if credential_origin::matches(base, &url) {
            let parsed = reqwest::Url::parse(&url).unwrap();
            assert_eq!(parsed.scheme(), "https");
            assert_eq!(parsed.host_str(), Some("api.example.test"));
            assert_eq!(parsed.port_or_known_default(), Some(443));
            assert!(parsed.username().is_empty() && parsed.password().is_none());
        }
        let shell = rng.mutate(&[
            "echo 'one two'",
            "cat file | head",
            "cd src && git status",
            "printf \"%s\" \"$HOME\"",
            "x=1",
            "echo $(pwd)",
        ]);
        let verdict = || match bash_ast::v2_verdict(&shell) {
            bash_ast::V2::Clear => None,
            bash_ast::V2::Ask(reason) => Some(reason),
        };
        let first = verdict();
        let _ = bash_ast::parser::parse(&shell);
        assert_eq!(
            first,
            verdict(),
            "inconsistent cached parse in case {index}"
        );

        let host = rng.mutate(&[
            "api.example.test",
            "blocked.example.test",
            "other.test",
            "127.0.0.1",
            "[::1]",
        ]);
        let port = if index % 2 == 0 {
            443
        } else {
            rng.pick(65536) as u16
        };
        let baseline = decide(&rules, &host, port, &[], &HashSet::new());
        let grant = [host.clone()];
        let session = HashSet::from([host.clone()]);
        assert_eq!(baseline, decide(&rules, &host, port, &grant, &session));
        assert_ne!(baseline, Verdict::Ask);
        if baseline == Verdict::Allow {
            assert_eq!(port, 443);
        }
        assert!(matches!(
            decide(&rules, "blocked.example.test", port, &grant, &session),
            Verdict::Deny(_)
        ));
    }
}

#[test]
fn interrupted_backtick_escapes_require_review() {
    // Exercise plain and already escaped bodies, including a multibyte prefix.
    for shell in [r"echo `pwd\", r"echo `\$x\", "\t.👋pw`)\\"] {
        assert!(bash_ast::parser::parse(shell).root.is_none());
        assert!(matches!(bash_ast::v2_verdict(shell), bash_ast::V2::Ask(_)));
    }
}
