use serde_json::{json, Value};

use crate::config;

pub(crate) mod refresh;
pub(crate) mod google_credentials;

const CLOUD_CREDENTIAL_RETRIES: u32 = 2;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Refusal {
    pub text: String,
    pub kind: &'static str,
    pub retries: u32,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BedrockAuth {
    Skip,
    Bearer(String),
    Signed(Creds),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Creds {
    pub access_key: String,
    pub secret_key: String,
    pub session_token: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FoundryAuth {
    Organization,
    ApiKey(String),
    Bearer(String),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Bedrock {
    pub region: String,
    pub base_url: String,
    pub auth: BedrockAuth,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Vertex {
    pub region: String,
    pub base_url: String,
    pub project: Option<String>,
    pub token: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Foundry {
    pub base_url: String,
    pub auth: FoundryAuth,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AwsMessages {
    pub region: String,
    pub base_url: String,
    pub workspace_id: Option<String>,
    pub auth: BedrockAuth,
    pub skip_authorization: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GoogleCloud {
    pub base_url: String,
    pub token: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Lane {
    FirstParty,
    Gateway,
    Bedrock(Bedrock, Option<Refusal>),
    Vertex(Vertex, Option<Refusal>),
    Foundry(Foundry, Option<Refusal>),
    AnthropicAws(AwsMessages, Option<Refusal>),
    AnthropicGoogleCloud(GoogleCloud, Option<Refusal>),
    Mantle(AwsMessages, Option<Refusal>),
}

fn env(name: &str) -> Option<String> {
    std::env::var(name).ok().map(|value| value.trim().to_string()).filter(|value| !value.is_empty())
}

fn flag(name: &str) -> bool {
    config::env_flag(name).unwrap_or(false)
}

impl Lane {
    pub fn resolve(model: &str) -> Lane {
        if let Some(route) = crate::gateway_signin::idp::active() {
            let base_url = route.base.clone();
            return match route.project.clone() {
                Some(project) => Lane::Vertex(Vertex { base_url, project: Some(project), region: route.region.clone(), token: None }, None),
                None => Lane::Foundry(Foundry { base_url, auth: FoundryAuth::Organization }, None),
            };
        }
        match crate::tips::provider() {
            "bedrock" => Lane::bedrock(),
            "vertex" => Lane::vertex(model),
            "foundry" => Lane::foundry(),
            "anthropicAws" => Lane::aws_messages(false),
            "anthropicGoogleCloud" => Lane::google_cloud(),
            "mantle" => Lane::aws_messages(true),
            "gateway" => Lane::Gateway,
            _ => Lane::FirstParty,
        }
    }

    #[allow(dead_code)]
    pub fn name(&self) -> &'static str {
        match self {
            Lane::FirstParty => "firstParty",
            Lane::Gateway => "gateway",
            Lane::Bedrock(..) => "bedrock",
            Lane::Vertex(..) => "vertex",
            Lane::Foundry(..) => "foundry",
            Lane::AnthropicAws(..) => "anthropicAws",
            Lane::AnthropicGoogleCloud(..) => "anthropicGoogleCloud",
            Lane::Mantle(..) => "mantle",
        }
    }

    pub fn uses_session_credential(&self) -> bool {
        matches!(self, Lane::FirstParty | Lane::Gateway)
    }

    pub(super) fn base_variable(&self) -> &'static str {
        match self {
            Lane::FirstParty | Lane::Gateway => "ANTHROPIC_BASE_URL",
            Lane::Bedrock(..) => "ANTHROPIC_BEDROCK_BASE_URL",
            Lane::Mantle(..) => "ANTHROPIC_BEDROCK_MANTLE_BASE_URL",
            Lane::AnthropicAws(..) => "ANTHROPIC_AWS_BASE_URL",
            Lane::Vertex(..) => "ANTHROPIC_VERTEX_BASE_URL",
            Lane::AnthropicGoogleCloud(..) => "ANTHROPIC_GOOGLE_CLOUD_BASE_URL",
            Lane::Foundry(..) => "ANTHROPIC_FOUNDRY_BASE_URL",
        }
    }

    pub(super) fn permits_headers(&self, base: &str, name: &str, value: &str) -> bool {
        if self.uses_session_credential() {
            super::credential_origin::paired(base, name, value)
        } else {
            super::credential_origin::paired_at(self.base_variable(), base, name, value)
        }
    }

    // An endpoint override cannot opt in to ambient cloud credentials.
    // Compare against the exact service origin, including the selected region.
    pub(super) fn permits_cloud_auth(&self, base: &str) -> bool {
        use super::credential_origin::{matches, paired_at};

        let paired = |name: &str, value: &str| paired_at(self.base_variable(), base, name, value);
        let aws = |region: &str, service: &str, suffix: &str, auth: &BedrockAuth, key: &str| {
            if region_shaped(region).is_some() && matches(&format!("https://{service}.{region}.{suffix}"), base) {
                return true;
            }
            match auth {
                BedrockAuth::Signed(_) => false,
                BedrockAuth::Bearer(token) => paired(key, token),
                BedrockAuth::Skip => refresh::waits(self).is_none() && self.creds().is_none(),
            }
        };
        match self {
            Lane::FirstParty | Lane::Gateway => true,
            Lane::Bedrock(b, _) => aws(&b.region, "bedrock-runtime", "amazonaws.com", &b.auth, "AWS_BEARER_TOKEN_BEDROCK"),
            Lane::Mantle(a, _) | Lane::AnthropicAws(a, _) => {
                let (service, key) = if matches!(self, Lane::Mantle(..)) {
                    ("bedrock-mantle", "AWS_BEARER_TOKEN_BEDROCK")
                } else {
                    ("aws-external-anthropic", "ANTHROPIC_AWS_API_KEY")
                };
                aws(&a.region, service, "api.aws", &a.auth, key)
                    && a.skip_authorization.as_deref().is_none_or(|token| paired("ANTHROPIC_AUTH_TOKEN", token))
            }
            Lane::Vertex(v, _) => {
                (v.token.is_none() && refresh::waits(self).is_none())
                    || (region_shaped(&v.region).is_some() && matches(&format!("https://{}-aiplatform.googleapis.com", v.region), base))
            }
            Lane::AnthropicGoogleCloud(g, _) => {
                if flag("CLAUDE_CODE_SKIP_ANTHROPIC_GOOGLE_CLOUD_AUTH") {
                    g.token.as_deref().is_none_or(|token| paired("ANTHROPIC_AUTH_TOKEN", token))
                } else {
                    matches("https://claude.googleapis.com", base)
                }
            }
            Lane::Foundry(f, _) => {
                if env("ANTHROPIC_FOUNDRY_RESOURCE").is_some_and(|resource| {
                    foundry_resource_name(&resource) && matches(&format!("https://{resource}.services.ai.azure.com"), base)
                }) {
                    return true;
                }
                match &f.auth {
                    FoundryAuth::ApiKey(key) => paired("ANTHROPIC_FOUNDRY_API_KEY", key),
                    FoundryAuth::Bearer(token) if token == "skip-foundry-auth" => true,
                    FoundryAuth::Bearer(token) => paired("ANTHROPIC_FOUNDRY_AUTH_TOKEN", token),
                    FoundryAuth::Organization => false,
                }
            }
        }
    }

    pub fn passes_env_api_key(&self) -> bool {
        matches!(self, Lane::Vertex(..))
    }

    #[allow(dead_code)]
    pub fn off_catalog(&self) -> bool {
        !matches!(self, Lane::FirstParty | Lane::AnthropicAws(..) | Lane::AnthropicGoogleCloud(..) | Lane::Gateway)
    }

    pub fn base_url(&self, configured: Option<&str>) -> String {
        match self {
            Lane::Gateway if crate::gateway_signin::held().is_some() => crate::gateway_signin::held().map(|auth| auth.url.clone()).unwrap_or_default(),
            Lane::FirstParty | Lane::Gateway => {
                configured.map(str::to_string).unwrap_or_else(|| crate::api::DEFAULT_BASE_URL.to_string())
            }
            Lane::Bedrock(Bedrock { base_url, .. }, _) => base_url.clone(),
            Lane::Vertex(Vertex { base_url, .. }, _) => base_url.clone(),
            Lane::Foundry(Foundry { base_url, .. }, _) => base_url.clone(),
            Lane::AnthropicAws(AwsMessages { base_url, .. }, _)
            | Lane::Mantle(AwsMessages { base_url, .. }, _) => base_url.clone(),
            Lane::AnthropicGoogleCloud(GoogleCloud { base_url, .. }, _) => base_url.clone(),
        }
    }

    pub fn refusal(&self) -> Option<Refusal> {
        match self {
            Lane::Bedrock(_, Some(refusal)) | Lane::AnthropicAws(_, Some(refusal)) | Lane::Mantle(_, Some(refusal))
                if credential_refusal(refusal) && refresh::current_aws().is_some() =>
            {
                None
            }
            Lane::Vertex(vertex, Some(refusal)) if credential_refusal(refusal) && refresh::current_gcp_token().is_some() => {
                vertex.project.is_none().then(vertex_project_refusal)
            }
            Lane::AnthropicGoogleCloud(_, Some(refusal)) if credential_refusal(refusal) && refresh::current_gcp_token().is_some() => None,
            Lane::Bedrock(_, refusal) | Lane::Vertex(_, refusal) | Lane::Foundry(_, refusal)
            | Lane::AnthropicAws(_, refusal) | Lane::AnthropicGoogleCloud(_, refusal)
            | Lane::Mantle(_, refusal) => refusal.clone(),
            _ => None,
        }
    }

    pub fn wire_model(&self, model: &str) -> String {
        let tier = tier_index(model);
        if crate::model::canonical(model) == "claude-sonnet-5-5"
            && matches!(self, Lane::Vertex(..) | Lane::Foundry(..))
        {
            return model.to_string();
        }
        match (self, tier) {
            (Lane::Bedrock(Bedrock { region, .. }, _), Some(tier)) => {
                super::bedrock_profiles::tier_id(tier, region, super::bedrock_profiles::settled().as_deref())
            }
            (Lane::Vertex(..), Some(tier)) => crate::onboarding::provider::vertex_fallbacks()[tier].clone(),
            // Foundry and the gateway serve the catalog id itself.
            (Lane::Foundry(..), Some(tier)) => TIER_IDS[tier].to_string(),
            (Lane::AnthropicAws(..) | Lane::AnthropicGoogleCloud(..), _) => cloud_model(model, false),
            (Lane::Mantle(..), _) => cloud_model(model, true),
            _ => model.to_string(),
        }
    }

    pub fn path(&self, model: &str, stream: bool) -> String {
        let model = self.wire_model(model);
        match self {
            Lane::FirstParty | Lane::Gateway | Lane::Foundry(..) | Lane::AnthropicAws(..)
            | Lane::AnthropicGoogleCloud(..) | Lane::Mantle(..) => {
                "/v1/messages?beta=true".to_string()
            }
            Lane::Bedrock(..) => {
                let verb = if stream { "invoke-with-response-stream" } else { "invoke" };
                format!("/model/{model}/{verb}")
            }
            Lane::Vertex(Vertex { region, project, .. }, _) => {
                let project = project.as_deref().unwrap_or_default();
                let verb = if stream { "streamRawPredict" } else { "rawPredict" };
                format!("/projects/{project}/locations/{region}/publishers/anthropic/models/{model}:{verb}")
            }
        }
    }

    pub(crate) fn request_region(&self, model: &str, main: &str) -> Option<String> {
        self.request_region_in(&env, model, main)
    }

    fn request_region_in(&self, get: &dyn Fn(&str) -> Option<String>, model: &str, main: &str) -> Option<String> {
        matches!(self, Lane::Bedrock(..) | Lane::Mantle(..)).then(|| small_fast_region_in(get, model, main)).flatten()
    }

    pub(crate) fn request_url(&self, base: &str, model: &str, main: &str, stream: bool) -> String {
        self.request_url_in(&env, base, model, main, stream)
    }

    fn request_url_in(&self, get: &dyn Fn(&str) -> Option<String>, base: &str, model: &str, main: &str, stream: bool) -> String {
        let regional = self.request_region_in(get, model, main).and_then(|region| self.regional_base_in(get, &region));
        format!("{}{}", regional.as_deref().unwrap_or(base), self.path(model, stream))
    }

    fn regional_base_in(&self, get: &dyn Fn(&str) -> Option<String>, region: &str) -> Option<String> {
        match self {
            Lane::Bedrock(..) if get("ANTHROPIC_BEDROCK_BASE_URL").is_none() => Some(format!("https://bedrock-runtime.{region}.amazonaws.com")),
            Lane::Mantle(..) if get("ANTHROPIC_BEDROCK_MANTLE_BASE_URL").is_none() => Some(format!("https://bedrock-mantle.{region}.api.aws/anthropic")),
            _ => None,
        }
    }

    pub fn anthropic_version(&self) -> Option<&'static str> {
        match self {
            Lane::Bedrock(..) => Some("bedrock-2023-05-31"),
            Lane::Vertex(..) => Some("vertex-2023-10-16"),
            _ => None,
        }
    }

    pub(super) fn vertex_search(&self, base: &str, body: &mut Value) -> String {
        let model = body["model"].as_str().unwrap_or_default();
        let url = format!("{base}{}", self.path(model, true));
        if crate::model::info(model).is_none() {
            let tokens = crate::model::output_limits(model).0;
            if let Some(map) = body.as_object_mut() {
                map.shift_remove("output_config");
                if map.get("max_tokens").and_then(Value::as_u64).is_some_and(|max| max > u64::from(tokens)) {
                    map.insert("max_tokens".into(), json!(tokens));
                }
            }
        }
        self.prepare_body(body, true);
        url
    }

    pub(super) fn prepare_model_probe(&self, base: &str, model: &str, main: &str, body: &mut Value) -> String {
        if matches!(self, Lane::Bedrock(..) | Lane::Vertex(..)) {
            self.prepare_body(body, false);
            self.request_url(base, model, main, false)
        } else {
            format!("{base}/v1/messages?beta=true")
        }
    }

    pub fn prepare_body(&self, body: &mut Value, stream: bool) {
        if matches!(self, Lane::AnthropicAws(..) | Lane::AnthropicGoogleCloud(..) | Lane::Mantle(..)) {
            if let Some(model) = body.get("model").and_then(Value::as_str) {
                body["model"] = json!(self.wire_model(model));
            }
        }
        let Some(version) = self.anthropic_version() else { return };
        let Some(map) = body.as_object_mut() else { return };
        map.insert("anthropic_version".into(), json!(version));
        map.shift_remove("model");
        if matches!(self, Lane::Bedrock(..)) {
            // `invoke-with-response-stream` is the stream; the body never says
            // so, and the unstreamed `invoke` takes the plain body.
            map.shift_remove("stream");
        } else {
            map.insert("stream".into(), json!(stream));
        }
    }

    pub fn betas(&self, built: Vec<String>, web_search: bool, tool_search: bool) -> Vec<String> {
        match self {
            Lane::FirstParty | Lane::AnthropicAws(..) | Lane::AnthropicGoogleCloud(..) => built,
            Lane::Mantle(..) => {
                let mut betas: Vec<String> = built.into_iter().filter(|beta| matches!(beta.as_str(),
                    "interleaved-thinking-2025-05-14" | "context-management-2025-06-27" | "claude-code-20250219"
                )).collect();
                if tool_search {
                    betas.push(TOOL_SEARCH_TOOL.to_string());
                }
                betas
            }
            Lane::Gateway => {
                let mut betas = vec!["claude-code-20250219".to_string()];
                if tool_search {
                    betas.push(TOOL_SEARCH_TOOL.to_string());
                }
                betas
            }
            // Bedrock's control plane carries `claude-code-20250219` in the
            // header; the rest of the set rides the body's `anthropic_beta`.
            Lane::Bedrock(..) => vec!["claude-code-20250219".into()],
            Lane::Vertex(..) => {
                let mut betas = Vec::new();
                if web_search {
                    betas.push(WEB_SEARCH.to_string());
                }
                betas.push("claude-code-20250219".into());
                if tool_search {
                    betas.push(TOOL_SEARCH_TOOL.to_string());
                }
                betas
            }
            // Foundry serves Anthropic's betas itself, minus the first-party
            // capabilities and plus the search tool it hosts.
            Lane::Foundry(..) => {
                let mut betas: Vec<String> = built.into_iter().filter(|beta| beta != THINKING_TOKEN_COUNT).collect();
                if web_search && !betas.iter().any(|beta| beta == WEB_SEARCH) {
                    let at = betas.iter().position(|beta| beta == "claude-code-20250219").unwrap_or(betas.len());
                    betas.insert(at, WEB_SEARCH.to_string());
                }
                betas
            }
        }
    }

    pub fn body_betas(&self, betas: &[String]) -> Option<Value> {
        match self {
            Lane::Bedrock(..) => {
                let rest: Vec<&String> = betas.iter().filter(|beta| beta.as_str() != "claude-code-20250219").collect();
                (!rest.is_empty()).then(|| json!(rest))
            }
            _ => None,
        }
    }

    pub fn authorization(&self) -> Option<String> {
        if matches!(self, Lane::Vertex(..) | Lane::AnthropicGoogleCloud(..)) && refresh::waits(self).is_some() {
            if let Some(token) = refresh::current_gcp_token() {
                return Some(format!("Bearer {token}"));
            }
        }
        match self {
            Lane::Bedrock(Bedrock { auth: BedrockAuth::Bearer(token), .. }, _) => Some(format!("Bearer {token}")),
            Lane::Foundry(Foundry { auth: FoundryAuth::Bearer(token), .. }, _) => Some(format!("Bearer {token}")),
            Lane::Vertex(Vertex { token: Some(token), .. }, _) => Some(format!("Bearer {token}")),
            Lane::Mantle(AwsMessages { auth: BedrockAuth::Bearer(token), .. }, _) => Some(format!("Bearer {token}")),
            Lane::AnthropicAws(AwsMessages { skip_authorization: Some(token), .. }, _)
            | Lane::Mantle(AwsMessages { skip_authorization: Some(token), .. }, _) => Some(format!("Bearer {token}")),
            Lane::AnthropicGoogleCloud(GoogleCloud { token: Some(token), .. }, _) => Some(format!("Bearer {token}")),
            _ => None,
        }
    }

    pub fn api_key(&self) -> Option<String> {
        match self {
            Lane::Foundry(Foundry { auth: FoundryAuth::ApiKey(key), .. }, _) => Some(key.clone()),
            Lane::AnthropicAws(AwsMessages { auth: BedrockAuth::Bearer(key), .. }, _) => Some(key.clone()),
            _ => None,
        }
    }

    pub fn creds(&self) -> Option<Creds> {
        let (auth, refusal) = match self {
            Lane::Bedrock(Bedrock { auth, .. }, refusal) => (auth, refusal),
            Lane::AnthropicAws(AwsMessages { auth, .. }, refusal) | Lane::Mantle(AwsMessages { auth, .. }, refusal) => (auth, refusal),
            _ => return None,
        };
        match auth {
            BedrockAuth::Signed(creds) => Some(refresh::current_aws().unwrap_or_else(|| creds.clone())),
            BedrockAuth::Skip if refusal.as_ref().is_some_and(credential_refusal) => refresh::current_aws(),
            _ => None,
        }
    }

    pub fn signing(&self) -> Option<(&str, &'static str)> {
        match self {
            Lane::Bedrock(Bedrock { region, .. }, _) => Some((region, "bedrock")),
            Lane::AnthropicAws(AwsMessages { region, .. }, _) => Some((region, "aws-external-anthropic")),
            Lane::Mantle(AwsMessages { region, .. }, _) => Some((region, "bedrock-mantle")),
            _ => None,
        }
    }

    pub fn workspace_id(&self) -> Option<&str> {
        match self {
            Lane::AnthropicAws(aws, _) => aws.workspace_id.as_deref(),
            _ => None,
        }
    }
}

const TIER_IDS: [&str; 4] = ["claude-sonnet-4-5", "claude-opus-5-5", "claude-haiku-4-5", "claude-fable-5-2"];

const TIER_ALIASES: [(&str, usize); 4] = [
    ("claude-sonnet-5-5", 0),
    ("claude-sonnet-4-5", 0),
    ("claude-opus-5-5", 1),
    ("claude-fable-5-2", 3),
];

pub const WEB_SEARCH: &str = "web-search-2025-03-05";
pub const TOOL_SEARCH_TOOL: &str = "tool-search-tool-2025-10-19";
const THINKING_TOKEN_COUNT: &str = "thinking-token-count-2026-05-13";

fn tier_index(model: &str) -> Option<usize> {
    let canonical = crate::model::canonical(model);
    let canonical = canonical.strip_suffix("[1m]").unwrap_or(&canonical);
    let canonical = canonical.split('@').next().unwrap_or(&canonical);
    TIER_ALIASES.iter().find(|(id, _)| *id == canonical).map(|(_, tier)| *tier)
        .or_else(|| crate::onboarding::provider::TIER_DEFAULTS.iter()
            .position(|id| *id == canonical))
}

fn cloud_model(model: &str, mantle: bool) -> String {
    let canonical = crate::model::canonical(model);
    let id = canonical.strip_suffix("[1m]").unwrap_or(&canonical);
    if mantle {
        return match id {
            "claude-haiku-4-5" => "anthropic.claude-haiku-4-5".to_string(),
            "claude-haiku-5-5" | "claude-sonnet-5" | "claude-sonnet-5-5"
            | "claude-opus-4-7" | "claude-opus-4-8" | "claude-opus-5"
            | "claude-opus-5-5" | "claude-fable-5" | "claude-fable-5-1"
            | "claude-fable-5-2" => format!("anthropic.{id}"),
            _ => model.to_string(),
        };
    }
    match id {
        "claude-3-5-haiku" => "claude-3-5-haiku-20241022",
        "claude-haiku-4-5" => "claude-haiku-4-5-20251001",
        "claude-3-5-sonnet" => "claude-3-5-sonnet-20241022",
        "claude-3-7-sonnet" => "claude-3-7-sonnet-20250219",
        "claude-sonnet-4-0" => "claude-sonnet-4-20250514",
        "claude-sonnet-4-5" => "claude-sonnet-4-5-20250929",
        "claude-opus-4-0" => "claude-opus-4-20250514",
        "claude-opus-4-1" => "claude-opus-4-1-20250805",
        "claude-opus-4-5" => "claude-opus-4-5-20251101",
        _ => model,
    }.to_string()
}

impl Lane {
    fn aws_messages(mantle: bool) -> Lane {
        let region = aws_region();
        let base_url = if mantle {
            env("ANTHROPIC_BEDROCK_MANTLE_BASE_URL")
                .unwrap_or_else(|| format!("https://bedrock-mantle.{region}.api.aws/anthropic"))
        } else {
            env("ANTHROPIC_AWS_BASE_URL")
                .unwrap_or_else(|| format!("https://aws-external-anthropic.{region}.api.aws"))
        };
        let workspace_id = if mantle { None } else { env("ANTHROPIC_AWS_WORKSPACE_ID") };
        let skip = flag(if mantle { "CLAUDE_CODE_SKIP_MANTLE_AUTH" } else { "CLAUDE_CODE_SKIP_ANTHROPIC_AWS_AUTH" });
        let key = env(if mantle { "AWS_BEARER_TOKEN_BEDROCK" } else { "ANTHROPIC_AWS_API_KEY" });
        let (auth, refusal) = if !mantle && !skip && workspace_id.is_none() {
            (BedrockAuth::Skip, Some(Refusal {
                text: "API Error: No workspace ID found. Set `workspaceId` in the constructor or the `ANTHROPIC_AWS_WORKSPACE_ID` environment variable.".into(),
                kind: "unknown", retries: 0,
            }))
        } else if mantle && key.is_some() {
            (BedrockAuth::Bearer(key.unwrap()), None)
        } else if skip {
            (BedrockAuth::Skip, None)
        } else if let Some(key) = key {
            (BedrockAuth::Bearer(key), None)
        } else if let Some(creds) = chain_creds() {
            (BedrockAuth::Signed(creds), None)
        } else {
            (BedrockAuth::Skip, Some(cloud_credential_refusal()))
        };
        let skip_authorization = if skip { env("ANTHROPIC_AUTH_TOKEN") } else { None };
        let aws = AwsMessages { region, base_url, workspace_id, auth, skip_authorization };
        if mantle { Lane::Mantle(aws, refusal) } else { Lane::AnthropicAws(aws, refusal) }
    }

    fn google_cloud() -> Lane {
        if let Some(refusal) = Lane::path_segment_refusal() {
            return Lane::AnthropicGoogleCloud(GoogleCloud { base_url: String::new(), token: None }, Some(refusal));
        }
        let skip = flag("CLAUDE_CODE_SKIP_ANTHROPIC_GOOGLE_CLOUD_AUTH");
        let mut refusal = None;
        let base_url = env("ANTHROPIC_GOOGLE_CLOUD_BASE_URL").unwrap_or_else(|| {
            let project = env("ANTHROPIC_GOOGLE_CLOUD_PROJECT").or_else(|| env("GOOGLE_CLOUD_PROJECT"))
                .or_else(|| env("GCLOUD_PROJECT")).or_else(gcloud_project);
            let location = env("ANTHROPIC_GOOGLE_CLOUD_LOCATION").unwrap_or_else(|| "global".into());
            let workspace = env("ANTHROPIC_GOOGLE_CLOUD_WORKSPACE_ID");
            match (project, workspace) {
                (Some(project), Some(workspace)) =>
                    format!("https://claude.googleapis.com/v1/projects/{project}/locations/{location}/workspaces/{workspace}/invoke"),
                (None, _) => {
                    refusal = Some(Refusal {
                        text: "API Error: No project was given. Set `project` or the `ANTHROPIC_GOOGLE_CLOUD_PROJECT` environment variable (or provide `baseURL`).".into(),
                        kind: "unknown", retries: 0,
                    });
                    String::new()
                }
                (_, None) => {
                    refusal = Some(Refusal {
                        text: "API Error: No workspace ID found. Set `workspaceId` in the constructor or the `ANTHROPIC_GOOGLE_CLOUD_WORKSPACE_ID` environment variable.".into(),
                        kind: "unknown", retries: 0,
                    });
                    String::new()
                }
            }
        });
        let token = if skip { env("ANTHROPIC_AUTH_TOKEN") } else { google_token(&mut refusal) };
        if refusal.is_none() && !skip && token.is_none() {
            refusal = Some(Refusal {
                text: GOOGLE_DEFAULT_CREDENTIALS_REFUSED.into(),
                kind: "unknown", retries: CLOUD_CREDENTIAL_RETRIES,
            });
        }
        Lane::AnthropicGoogleCloud(GoogleCloud { base_url, token }, refusal)
    }

    fn bedrock() -> Lane {
        let region = aws_region();
        let base_url = env("ANTHROPIC_BEDROCK_BASE_URL")
            .unwrap_or_else(|| format!("https://bedrock-runtime.{region}.amazonaws.com"));
        let (auth, refusal) = if flag("CLAUDE_CODE_SKIP_BEDROCK_AUTH") {
            (BedrockAuth::Skip, None)
        } else if let Some(token) = env("AWS_BEARER_TOKEN_BEDROCK") {
            (BedrockAuth::Bearer(token), None)
        } else {
            match chain_creds() {
                Some(creds) => (BedrockAuth::Signed(creds), None),
                None => (BedrockAuth::Skip, Some(cloud_credential_refusal())),
            }
        };
        Lane::Bedrock(Bedrock { region, base_url, auth: BedrockAuth::Skip }, refusal).with_auth(auth)
    }

    fn with_auth(self, auth: BedrockAuth) -> Lane {
        match self {
            Lane::Bedrock(bedrock, refusal) => Lane::Bedrock(Bedrock { auth, ..bedrock }, refusal),
            other => other,
        }
    }

    fn vertex(model: &str) -> Lane {
        // The SDK builds its auth client before it resolves a project, and the
        // client validates `METADATA_SERVER_DETECTION` first: a value it does
        // not know refuses the turn there.
        let detection = env("METADATA_SERVER_DETECTION");
        let allowed = ["assume-present", "none", "bios-only", "ping-only"];
        let mut refusal = match detection.as_deref() {
            Some(value) if !allowed.contains(&value) => Some(Refusal {
                text: format!(
                    "API Error: Unknown `METADATA_SERVER_DETECTION` env variable. Got `{value}`, but it should be `assume-present`, `none`, `bios-only`, `ping-only`, or unset"
                ),
                kind: "server_error",
                retries: CLOUD_CREDENTIAL_RETRIES,
            }),
            _ => None,
        };
        let skip = flag("CLAUDE_CODE_SKIP_VERTEX_AUTH");
        let project = env("ANTHROPIC_VERTEX_PROJECT_ID")
            .or_else(|| env("GOOGLE_CLOUD_PROJECT"))
            .or_else(|| env("GCLOUD_PROJECT"))
            .or_else(gcloud_project);
        let token = if skip { None } else { google_token(&mut refusal) };
        let refusal = refusal.or_else(|| (!skip && token.is_none()).then(|| Refusal {
            text: VERTEX_CREDENTIALS_REFUSED.into(),
            kind: "cloud_credential_error",
            retries: CLOUD_CREDENTIAL_RETRIES,
        }));
        let vertex = Vertex {
            region: String::new(),
            base_url: String::new(),
            project,
            token,
        };
        let region = vertex_region(model);
        let base_url = env("ANTHROPIC_VERTEX_BASE_URL")
            .unwrap_or_else(|| format!("https://{region}-aiplatform.googleapis.com"));
        let refusal = refusal.or_else(|| vertex.project.is_none().then(vertex_project_refusal));
        Lane::Vertex(Vertex { region, base_url, ..vertex }, refusal)
    }

    fn path_segment_refusal() -> Option<Refusal> {
        [
            "ANTHROPIC_GOOGLE_CLOUD_PROJECT",
            "ANTHROPIC_GOOGLE_CLOUD_LOCATION",
            "ANTHROPIC_GOOGLE_CLOUD_WORKSPACE_ID",
            "GCLOUD_PROJECT",
            "GOOGLE_CLOUD_PROJECT",
            "gcloud_project",
            "google_cloud_project",
        ]
        .into_iter()
        .find_map(|name| {
            let value = std::env::var(name).ok().filter(|value| !value.is_empty())?;
            (!value.bytes().all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))).then(|| Refusal {
                text: format!(
                    "API Error: {name} may only contain letters, digits, hyphens, and underscores \u{2014} it is interpolated into the claude.googleapis.com request path, so URL metacharacters in its value would rewrite the project/workspace the request targets. Unset it or correct its value."
                ),
                kind: "unknown",
                retries: 0,
            })
        })
    }

    fn foundry() -> Lane {
        let raw = |name: &str| std::env::var(name).ok().filter(|value| !value.is_empty());
        let resource = raw("ANTHROPIC_FOUNDRY_RESOURCE");
        let configured = env("ANTHROPIC_FOUNDRY_BASE_URL");
        let refuse = |text: &str, kind: &'static str| Refusal { text: format!("API Error: {text}"), kind, retries: 0 };
        let refusal = match (&resource, &configured) {
            (Some(resource), None) if !foundry_resource_name(resource) => Some(refuse(FOUNDRY_RESOURCE_REFUSED, "unknown")),
            (Some(_), Some(_)) => Some(refuse("baseURL and resource are mutually exclusive", "unknown")),
            (None, None) => Some(refuse(
                "Must provide one of the `baseURL` or `resource` arguments, or the `ANTHROPIC_FOUNDRY_RESOURCE` environment variable",
                "unknown",
            )),
            _ => None,
        };
        let base_url = configured
            .or_else(|| resource.map(|resource| format!("https://{resource}.services.ai.azure.com/anthropic")))
            .unwrap_or_default();
        // A token wins over a key, and either one over the skip switch; with
        // none of them the Azure default chain is asked, and it finds nothing.
        let (auth, credential) = if let Some(token) = env("ANTHROPIC_FOUNDRY_AUTH_TOKEN") {
            (FoundryAuth::Bearer(token), None)
        } else if let Some(key) = env("ANTHROPIC_FOUNDRY_API_KEY") {
            (FoundryAuth::ApiKey(key), None)
        } else if flag("CLAUDE_CODE_SKIP_FOUNDRY_AUTH") {
            (FoundryAuth::Bearer("skip-foundry-auth".to_string()), None)
        } else {
            (FoundryAuth::Bearer("skip-foundry-auth".to_string()), Some(Refusal {
                text: AZURE_CREDENTIALS_REFUSED.to_string(),
                kind: "cloud_credential_error",
                retries: 0,
            }))
        };
        Lane::Foundry(Foundry { base_url, auth }, refusal.or(credential))
    }
}

fn foundry_resource_name(resource: &str) -> bool {
    let bytes = resource.as_bytes();
    (2..=64).contains(&bytes.len())
        && bytes.iter().all(|byte| byte.is_ascii_alphanumeric() || *byte == b'-')
        && bytes[0] != b'-'
        && bytes[bytes.len() - 1] != b'-'
}

const FOUNDRY_RESOURCE_REFUSED: &str = "ANTHROPIC_FOUNDRY_RESOURCE must be a Foundry resource name (2-64 letters, digits and hyphens, not starting or ending with a hyphen, such as my-resource), not a URL or host name. To use a full URL, set ANTHROPIC_FOUNDRY_BASE_URL instead.";

const AZURE_CREDENTIALS_REFUSED: &str = "API Error: Could not load Azure credentials \u{b7} Failed to get token from azureADTokenProvider: ChainedTokenCredential authentication failed.\nCredentialUnavailableError: EnvironmentCredential is unavailable. No underlying credential could be used. To troubleshoot, visit https://aka.ms/azsdk/js/identity/environmentcredential/troubleshoot.\nCredentialUnavailableError: ManagedIdentityCredential: Authentication failed. Message Attempted to use the IMDS endpoint, but it is not available.\nCredentialUnavailableError: Azure CLI could not be found. Please visit https://aka.ms/azure-cli for installation instructions and then, once installed, authenticate to your Azure account using 'az login'.\nCredentialUnavailableError: Error: Unable to execute PowerShell. Ensure that it is installed in your system. To troubleshoot, visit https://aka.ms/azsdk/js/identity/powershellcredential/troubleshoot.\nCredentialUnavailableError: Azure Developer CLI couldn't be found. To mitigate this issue, see the troubleshooting guidelines at https://aka.ms/azsdk/js/identity/azdevclicredential/troubleshoot. Check or refresh your Azure credentials and try again.";

const VERTEX_REGION_VARS: &[(&str, &str)] = &[
    ("claude-3-5-sonnet", "VERTEX_REGION_CLAUDE_3_5_SONNET"),
    ("claude-3-7-sonnet", "VERTEX_REGION_CLAUDE_3_7_SONNET"),
    ("claude-sonnet-4-5", "VERTEX_REGION_CLAUDE_4_5_SONNET"),
    ("claude-sonnet-4-6", "VERTEX_REGION_CLAUDE_4_6_SONNET"),
    ("claude-sonnet-5-5", "VERTEX_REGION_CLAUDE_5_5_SONNET"),
    ("claude-3-5-haiku", "VERTEX_REGION_CLAUDE_3_5_HAIKU"),
    ("claude-fable-5-1", "VERTEX_REGION_CLAUDE_FABLE_5_1"),
    ("claude-fable-5-2", "VERTEX_REGION_CLAUDE_FABLE_5_2"),
    ("claude-haiku-4-5", "VERTEX_REGION_CLAUDE_HAIKU_4_5"),
    ("claude-haiku-5-5", "VERTEX_REGION_CLAUDE_HAIKU_5_5"),
    ("claude-opus-4-1", "VERTEX_REGION_CLAUDE_4_1_OPUS"),
    ("claude-opus-4-5", "VERTEX_REGION_CLAUDE_4_5_OPUS"),
    ("claude-opus-4-6", "VERTEX_REGION_CLAUDE_4_6_OPUS"),
    ("claude-opus-4-7", "VERTEX_REGION_CLAUDE_4_7_OPUS"),
    ("claude-opus-4-8", "VERTEX_REGION_CLAUDE_4_8_OPUS"),
    ("claude-opus-5-5", "VERTEX_REGION_CLAUDE_5_5_OPUS"),
    ("claude-sonnet-4", "VERTEX_REGION_CLAUDE_4_0_SONNET"),
    ("claude-sonnet-5", "VERTEX_REGION_CLAUDE_5_SONNET"),
    ("claude-fable-5", "VERTEX_REGION_CLAUDE_FABLE_5"),
    ("claude-opus-4", "VERTEX_REGION_CLAUDE_4_0_OPUS"),
    ("claude-opus-5", "VERTEX_REGION_CLAUDE_5_OPUS"),
];

fn names_line(id: &str, prefix: &str) -> bool {
    let bytes = prefix.as_bytes();
    let versioned = bytes.len() >= 2 && matches!(bytes[bytes.len() - 2], b'-' | b'_') && bytes[bytes.len() - 1].is_ascii_digit();
    id.match_indices(prefix).any(|(at, _)| {
        !versioned || !id[at + prefix.len()..].bytes().take(3).filter(u8::is_ascii_digit).count().eq(&3)
    })
}

pub(crate) fn vertex_region_var(id: &str) -> &'static str {
    VERTEX_REGION_VARS
        .iter()
        .find(|(prefix, _)| id.starts_with(prefix) && names_line(id, prefix))
        .map_or("CLOUD_ML_REGION", |(_, var)| var)
}

pub(crate) fn region_shaped(value: &str) -> Option<String> {
    let mut parts = value.split('-');
    let head = parts.next()?;
    let rest: Vec<&str> = parts.collect();
    let shaped = head.len() >= 2
        && head.bytes().all(|b| b.is_ascii_alphabetic())
        && rest.len() <= 4
        && rest.iter().all(|part| !part.is_empty() && part.bytes().all(|b| b.is_ascii_alphanumeric()));
    shaped.then(|| value.to_string())
}

pub(crate) fn vertex_region_for(id: &str) -> String {
    let shaped = |name: &str| env(name).and_then(|value| region_shaped(value.trim()));
    let var = vertex_region_var(id);
    (var != "CLOUD_ML_REGION").then(|| shaped(var)).flatten()
        .or_else(|| shaped("CLOUD_ML_REGION"))
        .unwrap_or_else(|| "us-east5".to_string())
}

fn vertex_region(model: &str) -> String {
    let served = match tier_index(model) {
        Some(tier) => TIER_IDS[tier].to_string(),
        None => crate::model::canonical(model),
    };
    vertex_region_for(&served)
}

fn google_token(refusal: &mut Option<Refusal>) -> Option<String> {
    match refresh::gcloud_token() {
        Ok(token) => token,
        Err(reason) => {
            refusal.get_or_insert_with(|| Refusal {
                text: format!("API Error: Refusing to use Google credentials: {reason}"),
                kind: "cloud_credential_error",
                retries: 0,
            });
            None
        }
    }
}

fn gcloud_project() -> Option<String> {
    let home = dirs::home_dir()?;
    let text = std::fs::read_to_string(home.join(".config/gcloud/configurations/config_default")).ok()?;
    text.lines()
        .map(str::trim)
        .find_map(|line| line.strip_prefix("project"))
        .and_then(|rest| rest.trim_start().strip_prefix('='))
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty())
}

const AWS_CREDENTIALS_REFUSED: &str =
    "API Error: Could not load AWS credentials · Could not load credentials from any providers. Check or refresh your AWS credentials and try again.";
const VERTEX_CREDENTIALS_REFUSED: &str = "API Error: Could not load Google Cloud credentials · Could not load the default credentials. Browse to https://cloud.google.com/docs/authentication/getting-started for more information. Check or refresh your Google Cloud credentials and try again.";
const GOOGLE_DEFAULT_CREDENTIALS_REFUSED: &str =
    "API Error: Could not load the default credentials. Browse to https://cloud.google.com/docs/authentication/getting-started for more information.";

fn cloud_credential_refusal() -> Refusal {
    Refusal { text: AWS_CREDENTIALS_REFUSED.to_string(), kind: "cloud_credential_error", retries: CLOUD_CREDENTIAL_RETRIES }
}

pub(crate) fn credential_refusal(refusal: &Refusal) -> bool {
    [AWS_CREDENTIALS_REFUSED, VERTEX_CREDENTIALS_REFUSED, GOOGLE_DEFAULT_CREDENTIALS_REFUSED].contains(&refusal.text.as_str())
}

fn vertex_project_refusal() -> Refusal {
    Refusal {
        text: "API Error: No projectId was given and it could not be resolved from credentials. The client should be instantiated with the `projectId` option or the `ANTHROPIC_VERTEX_PROJECT_ID` environment variable should be set.".to_string(),
        kind: "unknown",
        retries: 0,
    }
}

pub(crate) fn aws_region() -> String {
    env("AWS_REGION")
        .or_else(|| env("AWS_DEFAULT_REGION"))
        .or_else(crate::onboarding::provider::shared_config_region)
        .unwrap_or_else(|| "us-east-1".to_string())
}

pub(crate) fn small_fast_region_in(get: &dyn Fn(&str) -> Option<String>, model: &str, main: &str) -> Option<String> {
    let region = get("ANTHROPIC_SMALL_FAST_MODEL_AWS_REGION").and_then(|value| region_shaped(value.trim()))?;
    let small = get("ANTHROPIC_SMALL_FAST_MODEL").or_else(|| get("ANTHROPIC_DEFAULT_HAIKU_MODEL"))?;
    let same = |a: &str, b: &str| crate::model::canonical(a) == crate::model::canonical(b);
    (small != main && same(model, &small) && model != main).then_some(region)
}

pub(crate) fn chain_creds() -> Option<Creds> {
    if let Some(profile) = env("AWS_PROFILE") {
        return profile_creds(&profile);
    }
    env_creds().or_else(|| profile_creds("default"))
}

fn env_creds() -> Option<Creds> {
    Some(Creds { access_key: env("AWS_ACCESS_KEY_ID")?, secret_key: env("AWS_SECRET_ACCESS_KEY")?, session_token: env("AWS_SESSION_TOKEN") })
}

fn profile_creds(profile: &str) -> Option<Creds> {
    let values = crate::onboarding::provider::aws_profile(profile);
    let get = |key: &str| values.iter().rev().find(|(name, _)| name == key).map(|(_, value)| value.clone());
    if values.iter().any(|(name, _)| name == "role_arn") {
        return None;
    }
    Some(Creds { access_key: get("aws_access_key_id")?, secret_key: get("aws_secret_access_key")?, session_token: get("aws_session_token") })
}

pub fn sign(
    creds: &Creds,
    region: &str,
    service: &str,
    method: &str,
    path: &str,
    headers: &[(String, String)],
    payload: &[u8],
) -> (String, String) {
    let date = amz_date();
    let payload_hash = sha256_hex(payload);
    let mut signed: Vec<(String, String)> = headers.to_vec();
    signed.push(("x-amz-content-sha256".into(), payload_hash.clone()));
    signed.push(("x-amz-date".into(), date.clone()));
    if let Some(token) = &creds.session_token {
        signed.push(("x-amz-security-token".into(), token.clone()));
    }
    signed.sort_by(|a, b| a.0.cmp(&b.0));
    let canonical_headers: String = signed
        .iter()
        .map(|(name, value)| format!("{name}:{}\n", value.split_whitespace().collect::<Vec<_>>().join(" ")))
        .collect();
    let names: Vec<&str> = signed.iter().map(|(name, _)| name.as_str()).collect();
    let names = names.join(";");
    let (path, query) = path.split_once('?').unwrap_or((path, ""));
    let query_url = reqwest::Url::parse(&format!("http://localhost/?{query}")).expect("valid query URL");
    let mut query: Vec<(String, String)> = query_url.query_pairs()
        .map(|(key, value)| (uri_encode(&key, false), uri_encode(&value, false))).collect();
    query.sort();
    let query = query.into_iter().map(|(key, value)| format!("{key}={value}")).collect::<Vec<_>>().join("&");
    let request = format!(
        "{method}\n{}\n{query}\n{canonical_headers}\n{names}\n{payload_hash}",
        uri_encode(path, true)
    );
    let day = &date[..8];
    let scope = format!("{day}/{region}/{service}/aws4_request");
    let to_sign = format!("AWS4-HMAC-SHA256\n{date}\n{scope}\n{}", sha256_hex(request.as_bytes()));
    let mut key = hmac_sha256(format!("AWS4{}", creds.secret_key).as_bytes(), day.as_bytes());
    for part in [region, service, "aws4_request"] {
        key = hmac_sha256(&key, part.as_bytes());
    }
    let signature = hex(&hmac_sha256(&key, to_sign.as_bytes()));
    (
        format!(
            "AWS4-HMAC-SHA256 Credential={}/{scope}, SignedHeaders={names}, Signature={signature}",
            creds.access_key
        ),
        date,
    )
}

pub fn payload_hash(payload: &[u8]) -> String {
    sha256_hex(payload)
}

fn amz_date() -> String {
    chrono::Utc::now().format("%Y%m%dT%H%M%SZ").to_string()
}

fn sha256_hex(data: &[u8]) -> String {
    use sha2::Digest;
    hex(&sha2::Sha256::digest(data))
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    use sha2::Digest;
    let mut block = [0u8; 64];
    if key.len() > 64 {
        block[..32].copy_from_slice(&sha2::Sha256::digest(key));
    } else {
        block[..key.len()].copy_from_slice(key);
    }
    let mut inner = sha2::Sha256::new();
    inner.update(block.map(|byte| byte ^ 0x36));
    inner.update(data);
    let mut outer = sha2::Sha256::new();
    outer.update(block.map(|byte| byte ^ 0x5c));
    outer.update(inner.finalize());
    outer.finalize().into()
}

fn uri_encode(text: &str, keep_slash: bool) -> String {
    let mut out = String::new();
    for byte in text.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') || (keep_slash && byte == b'/') {
            out.push(byte as char);
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

pub fn host_of(url: &reqwest::Url) -> String {
    let host = url.host_str().unwrap_or_default();
    match url.port() {
        Some(port) => format!("{host}:{port}"),
        None => host.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn bedrock(region: &str) -> Lane {
        Lane::Bedrock(
            Bedrock {
                region: region.to_string(),
                base_url: "http://127.0.0.1:9".to_string(),
                auth: BedrockAuth::Skip,
            },
            None,
        )
    }

    fn vertex(region: &str, project: Option<&str>) -> Lane {
        Lane::Vertex(
            Vertex {
                region: region.to_string(),
                base_url: "http://127.0.0.1:9".to_string(),
                project: project.map(str::to_string),
                token: None,
            },
            None,
        )
    }

    #[test]
    fn ambient_cloud_credentials_are_bound_to_the_selected_service() {
        let mut aws = bedrock("us-east-1");
        if let Lane::Bedrock(b, _) = &mut aws {
            b.auth = BedrockAuth::Signed(Creds { access_key: "test".into(), secret_key: "test".into(), session_token: None });
        }
        let mut google = vertex("us-east5", Some("test"));
        if let Lane::Vertex(v, _) = &mut google { v.token = Some("synthetic".into()); }
        for (lane, host) in [
            (aws, "bedrock-runtime.us-east-1.amazonaws.com"),
            (google, "us-east5-aiplatform.googleapis.com"),
        ] {
            assert!(lane.permits_cloud_auth(&format!("https://{host}:443/v1")));
            assert!(!lane.permits_cloud_auth(&format!("https://{host}.invalid")));
            assert!(!lane.permits_cloud_auth(&format!("https://{host}:444")));
            assert!(!lane.permits_cloud_auth("http://127.0.0.1:8080"));
        }
    }

    #[test]
    fn model_checks_target_the_selected_deployment_not_the_current_model() {
        let target = "claude-opus-4-8";
        for (lane, path) in [
            (bedrock("us-east-1"), "/model/claude-opus-4-8/invoke"),
            (vertex("global", Some("org")), "/projects/org/locations/global/publishers/anthropic/models/claude-opus-4-8:rawPredict"),
            (Lane::Foundry(Foundry { base_url: String::new(), auth: FoundryAuth::Organization }, None), "/v1/messages?beta=true"),
        ] {
            let mut body = json!({"model": target, "max_tokens": 1});
            let url = lane.prepare_model_probe("https://cloud.example", target, "claude-sonnet-5", &mut body);
            assert!(url.ends_with(path), "{url}");
            assert_eq!(body.get("model").is_some(), lane.name() == "foundry");
            assert_eq!(body.get("anthropic_version").is_some(), lane.name() != "foundry");
            assert_eq!(body["max_tokens"], 1);
        }
    }

    #[test]
    fn bedrock_paths_carry_the_stream_verb_and_no_model_in_the_body() {
        let lane = bedrock("us-east-1");
        assert_eq!(
            lane.path("claude-haiku-4-5@20251001", true),
            "/model/us.anthropic.claude-haiku-4-5-20251001-v1:0/invoke-with-response-stream"
        );
        assert_eq!(lane.path("claude-haiku-4-5@20251001", false), "/model/us.anthropic.claude-haiku-4-5-20251001-v1:0/invoke");
        let mut body = json!({"model": "claude-haiku-4-5", "stream": true, "max_tokens": 32000});
        lane.prepare_body(&mut body, true);
        assert_eq!(body["anthropic_version"], "bedrock-2023-05-31");
        assert!(body.get("model").is_none());
        assert!(body.get("stream").is_none());
    }

    #[test]
    fn the_region_moves_the_bedrock_id_but_not_the_scope() {
        let lane = bedrock("eu-west-1");
        assert_eq!(
            lane.path("claude-haiku-4-5", true),
            "/model/eu.anthropic.claude-haiku-4-5-20251001-v1:0/invoke-with-response-stream"
        );
        assert_eq!(lane.signing().map(|(region, _)| region), Some("eu-west-1"));
    }

    #[test]
    fn a_small_fast_request_goes_to_its_own_region() {
        let vars = |pairs: &'static [(&'static str, &'static str)]| {
            move |name: &str| pairs.iter().find(|(key, _)| *key == name).map(|(_, value)| value.to_string())
        };
        let set = vars(&[("ANTHROPIC_SMALL_FAST_MODEL_AWS_REGION", "us-west-2"), ("ANTHROPIC_SMALL_FAST_MODEL", "claude-haiku-4-5")]);
        assert_eq!(small_fast_region_in(&set, "claude-haiku-4-5", "claude-opus-4-6").as_deref(), Some("us-west-2"));
        assert_eq!(small_fast_region_in(&set, "claude-haiku-4-5-20251001", "claude-opus-4-6").as_deref(), Some("us-west-2"));
        assert_eq!(small_fast_region_in(&set, "claude-opus-4-6", "claude-opus-4-6"), None);
        assert_eq!(small_fast_region_in(&set, "claude-haiku-4-5", "claude-haiku-4-5"), None);
        let haiku = vars(&[("ANTHROPIC_SMALL_FAST_MODEL_AWS_REGION", "eu-west-1"), ("ANTHROPIC_DEFAULT_HAIKU_MODEL", "claude-haiku-4-5")]);
        assert_eq!(small_fast_region_in(&haiku, "claude-haiku-4-5", "claude-opus-4-6").as_deref(), Some("eu-west-1"));
        assert_eq!(small_fast_region_in(&vars(&[("ANTHROPIC_SMALL_FAST_MODEL_AWS_REGION", "us-west-2")]), "claude-haiku-4-5", "claude-opus-4-6"), None);
        assert_eq!(small_fast_region_in(&vars(&[("ANTHROPIC_SMALL_FAST_MODEL_AWS_REGION", "not a region!"), ("ANTHROPIC_SMALL_FAST_MODEL", "claude-haiku-4-5")]), "claude-haiku-4-5", "claude-opus-4-6"), None);
        let lane = bedrock("eu-west-1");
        assert_eq!(
            lane.request_url_in(&set, "http://127.0.0.1:9", "claude-haiku-4-5", "claude-opus-4-6", true),
            "https://bedrock-runtime.us-west-2.amazonaws.com/model/eu.anthropic.claude-haiku-4-5-20251001-v1:0/invoke-with-response-stream"
        );
        assert_eq!(
            lane.request_url_in(&set, "http://127.0.0.1:9", "claude-opus-4-6", "claude-opus-4-6", true),
            format!("http://127.0.0.1:9{}", lane.path("claude-opus-4-6", true))
        );
        let pinned = vars(&[
            ("ANTHROPIC_SMALL_FAST_MODEL_AWS_REGION", "us-west-2"),
            ("ANTHROPIC_SMALL_FAST_MODEL", "claude-haiku-4-5"),
            ("ANTHROPIC_BEDROCK_BASE_URL", "http://127.0.0.1:9"),
        ]);
        assert!(lane.request_url_in(&pinned, "http://127.0.0.1:9", "claude-haiku-4-5", "claude-opus-4-6", false).starts_with("http://127.0.0.1:9/model/eu."));
    }

    #[test]
    fn vertex_search_uses_the_publisher_route_and_conservative_unknown_model_limits() {
        let lane = vertex("us-east5", Some("project"));
        let mut body = json!({"model":"unknown-version","max_tokens":128000,"output_config":{"effort":"high"},"tools":[{"name":"web_search"}]});
        let url = lane.vertex_search("https://example.invalid", &mut body);
        assert!(url.ends_with("/models/unknown-version:streamRawPredict"));
        assert_eq!(body["anthropic_version"], "vertex-2023-10-16");
        assert!(body.get("model").is_none() && body.get("output_config").is_none());
        assert_eq!(body["max_tokens"], 32000);
        assert_eq!(body["tools"][0]["name"], "web_search");
    }

    #[test]
    fn vertex_paths_name_the_publisher_and_keep_the_stream_flag() {
        let lane = vertex("us-east5", Some("probe-project"));
        assert_eq!(
            lane.path("claude-haiku-4-5", true),
            "/projects/probe-project/locations/us-east5/publishers/anthropic/models/claude-haiku-4-5@20251001:streamRawPredict"
        );
        assert_eq!(
            lane.path("claude-haiku-4-5", false),
            "/projects/probe-project/locations/us-east5/publishers/anthropic/models/claude-haiku-4-5@20251001:rawPredict"
        );
        let mut body = json!({"model": "claude-haiku-4-5", "stream": true});
        lane.prepare_body(&mut body, false);
        assert_eq!(body["anthropic_version"], "vertex-2023-10-16");
        assert!(body.get("model").is_none());
        assert_eq!(body["stream"], json!(false));
    }

    #[test]
    fn cloud_messages_keep_model_and_stream_on_the_wire() {
        let aws = AwsMessages {
            region: "us-east-1".into(),
            base_url: "http://localhost".into(),
            workspace_id: Some("workspace".into()),
            auth: BedrockAuth::Skip,
            skip_authorization: None,
        };
        let cloud = Lane::AnthropicAws(aws.clone(), None);
        let mantle = Lane::Mantle(aws, None);
        let mut body = json!({"model": "claude-haiku-4-5", "stream": true});
        cloud.prepare_body(&mut body, true);
        assert_eq!(body["model"], "claude-haiku-4-5-20251001");
        assert_eq!(body["stream"], true);
        assert!(body.get("anthropic_version").is_none());
        let mut body = json!({"model": "claude-haiku-4-5", "stream": true});
        mantle.prepare_body(&mut body, true);
        assert_eq!(body["model"], "anthropic.claude-haiku-4-5");
        assert_eq!(mantle.signing(), Some(("us-east-1", "bedrock-mantle")));
        assert_eq!(cloud.workspace_id(), Some("workspace"));
    }

    #[test]
    fn explicit_haiku_picker_ids_do_not_step_down_to_the_family_default() {
        let haiku = crate::model_catalog::by_key("haiku55").unwrap();
        assert_eq!(bedrock("us-east-1").path(haiku.bedrock.unwrap(), false), "/model/us.anthropic.claude-haiku-5-5/invoke");
        assert_eq!(vertex("us-east5", Some("fixture")).path(haiku.vertex.unwrap(), true),
            "/projects/fixture/locations/us-east5/publishers/anthropic/models/claude-haiku-5-5:streamRawPredict");
        let lane = Lane::Foundry(Foundry { base_url: String::new(), auth: FoundryAuth::Bearer("t".into()) }, None);
        assert_eq!(lane.wire_model(haiku.foundry.unwrap()), "claude-haiku-5-5");
        assert_eq!(Lane::FirstParty.wire_model(haiku.id), haiku.id);
    }

    #[test]
    fn the_beta_sets_match_each_lane() {
        let built = vec![
            "interleaved-thinking-2025-05-14".to_string(),
            THINKING_TOKEN_COUNT.to_string(),
            "context-management-2025-06-27".to_string(),
            "claude-code-20250219".to_string(),
            "advanced-tool-use-2025-11-20".to_string(),
            "thinking-display-updates-2026-08-18".to_string(),
        ];
        assert_eq!(Lane::FirstParty.betas(built.clone(), true, true), built);
        assert_eq!(
            Lane::Gateway.betas(built.clone(), true, true),
            vec!["claude-code-20250219".to_string(), TOOL_SEARCH_TOOL.to_string()]
        );
        assert_eq!(bedrock("us-east-1").betas(built.clone(), true, true), vec!["claude-code-20250219".to_string()]);
        assert_eq!(
            vertex("us-east5", None).betas(built.clone(), true, true),
            vec![WEB_SEARCH.to_string(), "claude-code-20250219".to_string(), TOOL_SEARCH_TOOL.to_string()]
        );
        assert_eq!(
            Lane::Foundry(Foundry { base_url: String::new(), auth: FoundryAuth::Bearer("t".into()) }, None).betas(built, true, true),
            vec![
                "interleaved-thinking-2025-05-14".to_string(),
                "context-management-2025-06-27".to_string(),
                WEB_SEARCH.to_string(),
                "claude-code-20250219".to_string(),
                "advanced-tool-use-2025-11-20".to_string(),
                "thinking-display-updates-2026-08-18".to_string(),
            ]
        );
    }

    #[test]
    fn sigv4_names_every_header_and_its_scope() {
        let creds = Creds {
            access_key: "AKIAPROBEPROBEPROBE".into(),
            secret_key: "probe-aws-secret".into(),
            session_token: Some("probe-aws-session".into()),
        };
        let headers = vec![
            ("accept".to_string(), "application/json".to_string()),
            ("host".to_string(), "127.0.0.1:9".to_string()),
            ("x-app".to_string(), "cli".to_string()),
        ];
        let (authorization, date) = sign(&creds, "us-east-1", "bedrock", "POST", "/model/m/invoke", &headers, b"{}");
        assert!(authorization.starts_with("AWS4-HMAC-SHA256 Credential=AKIAPROBEPROBEPROBE/"));
        assert!(authorization.contains(&format!("/{}/us-east-1/bedrock/aws4_request", &date[..8])));
        assert!(authorization.contains(
            "SignedHeaders=accept;host;x-amz-content-sha256;x-amz-date;x-amz-security-token;x-app"
        ));
        assert_eq!(authorization.rsplit("Signature=").next().unwrap().len(), 64);
    }

    #[test]
    fn the_lane_names_are_the_reference_ones() {
        assert_eq!(Lane::FirstParty.name(), "firstParty");
        assert_eq!(Lane::Gateway.name(), "gateway");
        assert_eq!(bedrock("us-east-1").name(), "bedrock");
        assert_eq!(vertex("us-east5", None).name(), "vertex");
    }
}
