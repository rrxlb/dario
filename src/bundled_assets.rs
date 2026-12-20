use std::sync::OnceLock;

include!(concat!(env!("OUT_DIR"), "/packed_assets.rs"));

pub(crate) static AUTO_MODE_DEFAULTS: &str = include_str!("../assets/auto_mode_defaults.json");
pub(crate) static HELP: &str = include_str!("../assets/help.txt");
pub(crate) static DEFERRED_TOOLS: &str = include_str!("../assets/deferred_tools.json");
pub(crate) static REAL_TOOLS: &str = include_str!("../assets/real_tools.json");
pub(crate) static INTERACTIVE_TOOLS: &str = include_str!("../assets/interactive_tools.json");
pub(crate) static PLAN_TOOLS: &str = include_str!("../assets/plan_tools.json");
pub(crate) static SDK_HOST_TOOLS: &str = include_str!("../assets/sdk_host_tools.json");
pub(crate) static TUI_TOOLS: &str = include_str!("../assets/tui_tools.json");
pub(crate) static PROMPT_FULL: &str = include_str!("../assets/prompt/full.txt");
pub(crate) static DESIGN_SYNC_SKILL_MD: &str = include_str!("../assets/bundled-skills/design-sync/SKILL.md");
pub(crate) static ARTIFACT_DESIGN_SKILL_MD: &str = include_str!("../assets/bundled-skills/artifact-design-cards/legacy.md");

pub(crate) struct Packed {
    frame: &'static [u8],
    len: usize,
    text: OnceLock<Box<str>>,
}

impl Packed {
    const fn new(frame: &'static [u8], len: usize) -> Self {
        Self { frame, len, text: OnceLock::new() }
    }

    pub(crate) fn text(&'static self) -> &'static str {
        self.get()
    }

    pub(crate) fn decode(&self) -> String {
        if let Some(text) = self.text.get() {
            return text.to_string();
        }
        let bytes = zstd::bulk::decompress(self.frame, self.len).expect("embedded asset frame decompresses");
        assert_eq!(bytes.len(), self.len, "embedded asset frame length");
        String::from_utf8(bytes).expect("embedded asset is UTF-8")
    }

    fn get(&self) -> &str {
        self.text.get_or_init(|| self.decode().into_boxed_str())
    }
}

impl std::ops::Deref for Packed {
    type Target = str;

    fn deref(&self) -> &str {
        self.get()
    }
}

struct Skill {
    name: &'static str,
    packed: Packed,
    files: &'static [(&'static str, usize)],
    split: OnceLock<Box<[(&'static str, &'static str)]>>,
}

pub(crate) fn skill_files(name: &str) -> Option<&'static [(&'static str, &'static str)]> {
    let skill: &'static Skill = SKILLS.iter().find(|skill| skill.name == name)?;
    let files = skill.split.get_or_init(|| {
        let mut rest = skill.packed.text();
        skill.files.iter().map(|&(path, len)| {
            let (text, tail) = rest.split_at(len);
            rest = tail;
            (path, text)
        }).collect()
    });
    Some(files)
}

#[cfg(test)]
mod tests {
    use sha2::{Digest, Sha256};

    include!("bundled_assets/manifest.rs");

    const QUICKSTARTS: [(&str, &str, &str); 12] = [
        ("bug-hunter.md", "216428586e5637f6e7856aca5d585b02c81331447a90ec781d6fde9576ca520c", "d071a520ff7d9afd8fd2d0b1f9769794af464d4fddc7c7c39c81fdc6c6ace9ed"),
        ("contract-tracker.md", "ac389ddbb8359d7e9b35ec8c665f2dfa9ebb1cc319c52b922364384728f85536", "20d573c36b9a7d5aa0f1b4580c9f12f660984d8a34d1221e6669c168cb2af69a"),
        ("data-analyst.md", "c2116bac43972f2b40311104bd7cd4e084cca806dd40a1ddf8462845d785bd57", "7c49347389e7b372f3a0ae72d1c9b3a45732656cc2ac7241b7901faa57aa2a08"),
        ("deep-researcher.md", "a680856d874dff23cd3f016e36d0a58bc4db36c56d790d216743f236ee37a48c", "5bfac67f99ff5a9057a93dc18a80f135bf9d6e8089088b0fad30be150c1c54e8"),
        ("field-monitor.md", "f17f26eee0109f4172134c5bea5761c52b8459e44ae03608c701cd3492f4a3af", "f0ed1fe506ae642a807d66b4fb5a5a3b01912ae4dcc7482798ff60f17ed7ef6e"),
        ("incident-commander.md", "96ace7f3f76e26c5f4b8ab49de814af3605825eb40cb8f7e71c4e8d400340910", "de58fb793c3cc5991418f65edd2ca6b293a9610b10c27488b230239487714925"),
        ("sprint-retro-facilitator.md", "3da107720e701a8647d0c4fb2d1c2cf8e5543486ef4e0270f620052cd3cf840a", "e28969dc7ea8e7f63a654c5982558e0cc636d9a0242850d925f759d8a647ff79"),
        ("stock-watchlist-scanner.md", "03104f407e73c6d6f4e884189f938716bad39b872cc3dbc467820cefb2de2e1a", "ee8981e80f57a76b43a733033ab5dce6e703ed05fb822a76ba0ec4620f1d222b"),
        ("structured-extractor.md", "6f2629f28f24def303111d38a8fedd16ebcfd3ef501c676843b3336deef8fcec", "d1943e175b34d2a88694f5bec43afc45574b24f5fdc9ca2ee7c2c1ae23517824"),
        ("support-agent.md", "39e38a7f59e60b3f2d6dda1d040309247d34d9827bac42d8b4c298023632bed4", "0336220cbc5849736f90fe6051afbffa88a8d2bc1801cab9c3c15bb7fcc9c9c4"),
        ("support-to-eng-escalator.md", "46720e5341808a9938825be44f936c91f83739ebdef9e1d17d9f0ec22738346b", "76bc7d1c6427e2617a6ebe3aa0f108cbe5a0d7501ddb1e64faaff3d85ea1bcd3"),
        ("video-explainer-maker.md", "6ab5bb49f95c09118ca4496e31750a77c669a92f13f9e7061d00592a47ca907e", "bb9a2b2a75aaaa7be3d1f3936e92e8ccd1ec6ac1a5fe2828607cb758201bb53d"),
    ];

    #[test]
    fn quickstarts_are_the_oracle_twelve_byte_for_byte() {
        let files = super::skill_files("claude-api").expect("claude-api assets");
        let shipped: Vec<(&str, String)> = files.iter()
            .filter_map(|(path, body)| path.strip_prefix("shared/managed-agents-quickstarts/").map(|name| (name, body)))
            .map(|(name, body)| (name, Sha256::digest(body.as_bytes()).iter().map(|byte| format!("{byte:02x}")).collect()))
            .collect();
        let expected: Vec<(&str, String)> = QUICKSTARTS.iter().map(|(name, written, _)| (*name, written.to_string())).collect();
        assert_eq!(shipped, expected);
    }

    // SHA-256 of the 2.1.346 assets after the vendor's model substitutions and
    // comment/frontmatter removal. Include paths so a misplaced reference or
    // a missing nested helper is caught even if disk and pack agree.
    #[test]
    fn bundled_references_match_346() {
        for (skill, expected) in [
            ("claude-api", "9cadfa124541bfb84e82aa2e1147de623724c005123b653195ee36d717148d46"),
            ("claude-approvals", "f4703165310c61c9e41ce96702c79e3026e026325ab4574b7dc7c2a8cc5bfcfb"),
        ] {
            let mut hash = Sha256::new();
            for (path, text) in super::skill_files(skill).unwrap() {
                hash.update(path.as_bytes());
                hash.update([0]);
                hash.update(text.as_bytes());
                hash.update([0]);
            }
            assert_eq!(format!("{:x}", hash.finalize()), expected, "{skill}");
        }
        let assets = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("assets");
        for (path, expected) in [
            ("artifact/anthropicSans400.woff2", "c5bbe23d93c6ca027d4f80d8126578531be9bf79fad3b3becf43c49be1b60b0e"),
            ("artifact/anthropicSerif400.woff2", "993aed14940fe69a8062ed6117f52bff394c4d68393d95e05b70154ab70fbd17"),
            ("artifact/artifact-plan.html", "b7d078b5beb32e8fb2ef5905a3c017e41caf162c7576cd09eb96b3e5e5102b0b"),
            ("bundle/file.prelude.js", "3c4b9ad35e8f78de5bf8fb44fbf610584ad96282eadce54fa540ea0cafc3b624"),
            ("bundle/kernel.prelude.js", "fcdbf61efd5b2e22ee20278cf6ec65f22d32ef032eefc191170280e8e4882e6f"),
            ("bundle/leak-scan-canary.packed", "bed837e5550c767db8a2f54d3728602bd1de6e32123f5eabe11652d77271e7a1"),
            ("bundle/permissions_external.txt", "5bc3c297efdb9d287a218159c8b2ec629a2b7971360ebe3f5c3fc2e30be17c71"),
            ("bundle/rm-stand-in.sh", "047c110e7e8c222c26a4691544332a9befcedfac5b36932fb43d323222b92e85"),
            ("bundle/shell.prelude.js", "874acc24af617e5cc6b597e9329b049cd86712c577fd1361ff618d16ebec77ff"),
            ("bundle/claude-code.d.ts", "6ed009a36504a489b18e045b48315a38a7eff7dee2f53e78c82cb5d4207b4188"),
            ("bundle/tools-external.d.ts", "45a5febf99214ca0b0473a47231fc5ba9b754c03b20b83db93c23ed35d36d96d"),
            ("bundled-skills/artifact-design-cards/legacy.md", "5347be090a9e60882e97468c880c9a5205b602861804eef941e0e7f076324b46"),
            ("bundled-skills/artifact-design-cards/contract.md", "4fd3b71237b0ed1a706105cd2bb2ebb13da25e79de83770fae8cfc360155fd1a"),
            ("bundled-skills/code-review/conventions.md", "ed0408eba8b383ad58012e91addc72a4588468fb77b78c8aaaa31a525a0bfcba"),
            ("bundled-skills/init/NEW_INIT.md", "906ca921c9342e1c0255027f7ddab83d6639a8d14ad9d837b4bb35b82e0bc030"),
            ("bundled-skills/workflow-authoring/SKILL.md", "2d62d71d73405fe5069f1af75773ee7c09e2bc5f2257f71872268c7492dcb242"),
            ("bundled-skills/eval-builder/SKILL.md", "aee205dbf830a93960750fe6119a7398b761c9cb883e6d6f599fccbfcc70d66f"),
            ("bundled-skills/claude-api/SKILL.md", "5628bedf3e186bc11a7a8d0d5dfe36f24ddc0995bf4f943c00bb1a6f570d2038"),
        ] {
            let bytes = std::fs::read(assets.join(path)).unwrap();
            assert_eq!(format!("{:x}", Sha256::digest(bytes)), expected, "{path}");
        }
    }

    #[test]
    fn plugin_authoring_uses_current_mod_api_with_annotated_tools() {
        let (_, types) = super::skill_files("plugin-authoring").unwrap().iter()
            .find(|(path, _)| *path == "types/claude-code.d.ts").unwrap();
        // The generator adds a version line and annotated tool inputs. Only
        // the API between them comes from the static declaration asset.
        assert_eq!(
            format!("{:x}", Sha256::digest(types.as_bytes())),
            "c786c91c7c98a163f52fd91e4bee0253b76ddd0fe8e750e09e3756f35e417ab1",
            "2.1.346 /plugin-authoring --model haiku",
        );
        let (header, body) = types.split_once('\n').unwrap();
        // This is the generator version of the pinned upstream asset. Fork
        // patch releases do not regenerate the Claude Code declarations.
        assert_eq!(header, "// Written by Claude Code 2.1.346.");
        let api = std::fs::read_to_string(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("assets/bundle/claude-code.d.ts")
        ).unwrap();
        let tools = body.strip_prefix(api.as_str()).expect("current mod API");
        let (_, inputs) = tools.split_once("interface BuiltinToolInputs").unwrap();
        let (_, agent) = inputs.split_once("Agent: {").unwrap();
        assert!(agent.trim_start().starts_with("/**"));
    }

    #[test]
    fn embedded_skills_and_help_match_their_files() {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("assets");
        let eval = crate::skills::bundled_body("eval-builder").unwrap();
        for (path, embedded) in [
            ("bundled-skills/artifact-design-cards/legacy.md", super::ARTIFACT_DESIGN_SKILL_MD),
            ("bundled-skills/eval-builder/SKILL.md", eval),
            ("help.txt", super::HELP),
            ("prompt/full.txt", super::PROMPT_FULL),
        ] {
            assert_eq!(embedded.as_bytes(), std::fs::read(root.join(path)).unwrap(), "{path}");
        }
        let description = eval.lines().find_map(|line| line.strip_prefix("description: ")).unwrap();
        assert_eq!(crate::skills::bundled_description("eval-builder"), Some(description));
    }

    #[test]
    fn packed_assets_are_their_files_byte_for_byte() {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
        let singles: [(&'static super::Packed, &str); 17] = [
            (&super::SETTINGS_SCHEMA, "assets/settings_schema.json"),
            (&super::MONITOR_PROMPT, "assets/monitor_prompt.txt"),
            (&super::ARTIFACT_TYPES_LISTING, "assets/artifact/types_listing.js"),
            (&super::ARTIFACT_HLJS_BUNDLE, "assets/artifact/hljsBundle.generated.min.js"),
            (&super::ARTIFACT_CHART_BUNDLE, "assets/artifact/chart.umd.min.js"),
            (&super::ARTIFACT_TOOL_DEF, "assets/artifact/tool_def.js"),
            (&super::DESKTOP_SCHEMA, "src/gateway/desktop_schema.json"),
            (&super::KIT_MODULES, "assets/bundle/kit-modules.js"),
            (&super::MCP_SERVE_TOOLS, "assets/mcp_serve_tools.json"),
            (&super::SELF_HOSTED_RUNNER_HELP, "assets/subhelp/self_hosted_runner.txt"),
            (&super::MODS_PRELUDE, "src/mods/prelude.js"),
            (&super::CODE_MODE_INSPECT, "src/code_mode/inspect.js"),
            (&super::ONBOARDING_THEMES, "assets/onboarding_themes.json"),
            (&super::CHANGELOG_MD, "assets/changelog.md"),
            (&super::CLAUDE_API_SKILL_MD, "assets/bundled-skills/claude-api/SKILL.md"),
            (&super::TOOLS_LEGACY24, "assets/tools_legacy24.json"),
            (&super::TOOLS_LEGACY12, "assets/tools_legacy12.json"),
        ];
        for (packed, path) in singles {
            assert_eq!(packed.text().as_bytes(), std::fs::read(root.join(path)).unwrap(), "{path}");
        }
        for (packed, path) in [
            (&super::PLUGIN_TYPECHECKER, "vendor/plugin-typechecker/typescript-5.9.3.json.gz"),
            (&super::HLJS_GRAMMARS, "assets/hljs_grammars.json.gz"),
        ] {
            use std::io::Read as _;
            let raw = std::fs::read(root.join(path)).unwrap();
            let mut disk = Vec::new();
            flate2::read::GzDecoder::new(raw.as_slice()).read_to_end(&mut disk).unwrap();
            assert_eq!(packed.decode().as_bytes(), disk, "{path}");
        }
        assert_eq!(super::SKILLS.len(), SKILL_FILES.len());
        for (skill, paths) in SKILL_FILES {
            let files = super::skill_files(skill).expect("skill is packed");
            assert_eq!(files.iter().map(|(path, _)| *path).collect::<Vec<_>>(), paths.to_vec(), "{skill}");
            for (path, text) in files {
                let disk = std::fs::read(root.join("assets/bundled-skills").join(skill).join(path)).unwrap();
                assert_eq!(text.as_bytes(), disk, "{skill}/{path}");
            }
        }
        assert!(super::skill_files("not-a-bundled-skill").is_none());
    }
}
