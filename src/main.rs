use clap::{Parser, Subcommand};
use reqwest::{
    Client, StatusCode,
    header::{ACCEPT, AUTHORIZATION, HeaderMap, WWW_AUTHENTICATE},
};
use rusqlite::{Connection, OptionalExtension, params};
use std::error::Error;
use std::fmt;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

type Result<T> = std::result::Result<T, Box<dyn Error>>;

const MANIFEST_ACCEPT: &str = "application/vnd.oci.image.index.v1+json, \
    application/vnd.oci.image.manifest.v1+json, \
    application/vnd.docker.distribution.manifest.list.v2+json, \
    application/vnd.docker.distribution.manifest.v2+json";

#[derive(Subcommand)]
enum Commands {
    History { image: String },
}

#[derive(Parser)]
#[command(name = "tagwatch")]
#[command(about = "Track mutable container image tags by recording their manifest digests")]
struct Cli {
    #[arg(long, default_value = "tagwatch.sqlite3")]
    db: PathBuf,

    #[command(subcommand)]
    command: Option<Commands>,

    image: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ImageRef {
    original: String,
    registry: String,
    repository: String,
    reference: String,
}

#[derive(Debug)]
struct TagwatchError(String);

impl fmt::Display for TagwatchError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl Error for TagwatchError {}

fn err(message: impl Into<String>) -> Box<dyn Error> {
    Box::new(TagwatchError(message.into()))
}

impl ImageRef {
    fn parse(input: &str) -> Result<Self> {
        let input = input.trim();
        if input.is_empty() {
            return Err(err("image reference cannot be empty"));
        }

        let (without_digest, digest) = match input.rsplit_once('@') {
            Some((name, digest)) if !name.is_empty() && !digest.is_empty() => {
                (name, Some(digest.to_string()))
            }
            Some(_) => return Err(err(format!("invalid image reference: {input}"))),
            None => (input, None),
        };

        let last_slash = without_digest.rfind('/');
        let tag_separator = without_digest.rfind(':').filter(|colon| match last_slash {
            Some(slash) => *colon > slash,
            None => true,
        });

        let (name, tag) = match tag_separator {
            Some(colon) => (&without_digest[..colon], Some(&without_digest[colon + 1..])),
            None => (without_digest, None),
        };

        if name.is_empty() || tag == Some("") {
            return Err(err(format!("invalid image reference: {input}")));
        }

        let mut parts = name.split('/');
        let first = parts
            .next()
            .ok_or_else(|| err("image reference cannot be empty"))?;
        let first_is_registry =
            first.contains('.') || first.contains(':') || first.eq_ignore_ascii_case("localhost");

        let (registry, repository) = if first_is_registry {
            let rest: Vec<&str> = parts.collect();
            if rest.is_empty() {
                return Err(err(format!(
                    "missing repository in image reference: {input}"
                )));
            }
            (first.to_string(), rest.join("/"))
        } else {
            let repository = if name.contains('/') {
                name.to_string()
            } else {
                format!("library/{name}")
            };
            ("registry-1.docker.io".to_string(), repository)
        };

        if repository.split('/').any(str::is_empty) {
            return Err(err(format!(
                "invalid repository path in image reference: {input}"
            )));
        }

        Ok(Self {
            original: input.to_string(),
            registry,
            repository,
            reference: digest.unwrap_or_else(|| tag.unwrap_or("latest").to_string()),
        })
    }

    fn manifest_url(&self) -> String {
        format!(
            "https://{}/v2/{}/manifests/{}",
            self.registry, self.repository, self.reference
        )
    }
}

fn open_db(path: &PathBuf) -> Result<Connection> {
    let conn = Connection::open(path).map_err(|error| {
        err(format!(
            "failed to open database at {}: {error}",
            path.display()
        ))
    })?;

    conn.execute_batch(
        r#"
        CREATE TABLE IF NOT EXISTS observations (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            image TEXT NOT NULL,
            digest TEXT NOT NULL,
            observed_at TEXT NOT NULL
        );

        CREATE INDEX IF NOT EXISTS idx_observations_image_observed_at
        ON observations(image, observed_at);
        "#,
    )?;

    Ok(conn)
}

fn latest_digest(conn: &Connection, image: &str) -> Result<Option<String>> {
    let digest = conn
        .query_row(
            r#"
            SELECT digest
            FROM observations
            WHERE image = ?1
            ORDER BY observed_at DESC, id DESC
            LIMIT 1
            "#,
            params![image],
            |row| row.get(0),
        )
        .optional()?;

    Ok(digest)
}

fn record_observation(conn: &Connection, image: &str, digest: &str) -> Result<()> {
    conn.execute(
        "INSERT INTO observations (image, digest, observed_at) VALUES (?1, ?2, ?3)",
        params![image, digest, timestamp()],
    )?;
    Ok(())
}

fn print_history(conn: &Connection, image: &str) -> Result<()> {
    let mut stmt = conn.prepare(
        r#"
        SELECT digest, observed_at
        FROM observations
        WHERE image = ?1
        ORDER BY observed_at DESC
        "#,
    )?;

    let mut rows = stmt.query(params![image])?;

    println!("history for {image}");

    let mut found = false;

    while let Some(row) = rows.next()? {
        found = true;
        let digest: String = row.get(0)?;
        let observed_at: String = row.get(1)?;
        println!("{observed_at}  {digest}");
    }

    if !found {
        println!("no observations yet");
    }

    Ok(())
}

async fn fetch_manifest_digest(client: &Client, image: &ImageRef) -> Result<String> {
    let response = manifest_request(client, image, None).send().await?;

    let response = if response.status() == StatusCode::UNAUTHORIZED {
        let challenge = response
            .headers()
            .get(WWW_AUTHENTICATE)
            .and_then(|value| value.to_str().ok())
            .ok_or_else(|| err("registry requires authentication but did not send a challenge"))?;
        let token = fetch_bearer_token(client, challenge).await?;
        manifest_request(client, image, Some(&token)).send().await?
    } else {
        response
    };

    let status = response.status();
    if !status.is_success() {
        return Err(err(format!(
            "registry returned {status} for {}",
            image.manifest_url()
        )));
    }

    let headers: HeaderMap = response.headers().clone();
    headers
        .get("Docker-Content-Digest")
        .and_then(|value| value.to_str().ok())
        .map(str::to_string)
        .ok_or_else(|| err("registry response did not include Docker-Content-Digest"))
}

fn manifest_request<'a>(
    client: &'a Client,
    image: &'a ImageRef,
    token: Option<&'a str>,
) -> reqwest::RequestBuilder {
    let mut request = client
        .get(image.manifest_url())
        .header(ACCEPT, MANIFEST_ACCEPT)
        .header("User-Agent", "tagwatch/0.1.0");

    if let Some(token) = token {
        request = request.header(AUTHORIZATION, format!("Bearer {token}"));
    }

    request
}

async fn fetch_bearer_token(client: &Client, challenge: &str) -> Result<String> {
    let params = parse_bearer_challenge(challenge)?;
    let realm = params
        .iter()
        .find_map(|(key, value)| (key == "realm").then_some(value.as_str()))
        .ok_or_else(|| err("Bearer challenge did not include a realm"))?;

    let query: Vec<(&str, &str)> = params
        .iter()
        .filter_map(|(key, value)| match key.as_str() {
            "service" | "scope" => Some((key.as_str(), value.as_str())),
            _ => None,
        })
        .collect();
    let token_url = append_query(realm, &query);

    let body = client
        .get(token_url)
        .header("User-Agent", "tagwatch/0.1.0")
        .send()
        .await?
        .error_for_status()?
        .text()
        .await?;

    json_string_field(&body, "token")
        .or_else(|| json_string_field(&body, "access_token"))
        .ok_or_else(|| err("token service response did not include a token"))
}

fn append_query(base: &str, query: &[(&str, &str)]) -> String {
    if query.is_empty() {
        return base.to_string();
    }

    let separator = if base.contains('?') { '&' } else { '?' };
    let encoded = query
        .iter()
        .map(|(key, value)| format!("{}={}", percent_encode(key), percent_encode(value)))
        .collect::<Vec<_>>()
        .join("&");
    format!("{base}{separator}{encoded}")
}

fn percent_encode(value: &str) -> String {
    let mut encoded = String::new();
    for byte in value.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
                encoded.push(byte as char)
            }
            _ => encoded.push_str(&format!("%{byte:02X}")),
        }
    }
    encoded
}

fn parse_bearer_challenge(challenge: &str) -> Result<Vec<(String, String)>> {
    let challenge = challenge.trim();
    let params = challenge
        .strip_prefix("Bearer ")
        .or_else(|| challenge.strip_prefix("bearer "))
        .ok_or_else(|| err(format!("unsupported auth challenge: {challenge}")))?;

    let mut pairs = Vec::new();
    for part in params.split(',') {
        let (key, value) = part
            .trim()
            .split_once('=')
            .ok_or_else(|| err(format!("invalid auth challenge parameter: {part}")))?;
        pairs.push((
            key.trim().to_string(),
            trim_quotes(value.trim()).to_string(),
        ));
    }

    Ok(pairs)
}

fn trim_quotes(value: &str) -> &str {
    value
        .strip_prefix('"')
        .and_then(|value| value.strip_suffix('"'))
        .unwrap_or(value)
}

fn json_string_field(body: &str, field: &str) -> Option<String> {
    let needle = format!("\"{field}\"");
    let start = body.find(&needle)?;
    let after_field = &body[start + needle.len()..];
    let colon = after_field.find(':')?;
    let after_colon = after_field[colon + 1..].trim_start();
    let after_quote = after_colon.strip_prefix('"')?;
    let end = after_quote.find('"')?;
    Some(after_quote[..end].to_string())
}

fn timestamp() -> String {
    let seconds = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    format!("{seconds:020}")
}

#[tokio::main]
async fn main() -> Result<()> {
    let arg = Cli::parse();

    let db_connection = open_db(&arg.db)?;

    if let Some(command) = arg.command {
        match command {
            Commands::History { image } => {
                print_history(&db_connection, &image)?;
            }
        }
        return Ok(());
    }

    let image = arg
        .image
        .as_deref()
        .ok_or_else(|| err("provide an image, example: tagwatch python:latest"))?;
    let image_ref = ImageRef::parse(image)?;

    let client = Client::new();
    let previous_digest = latest_digest(&db_connection, &image_ref.original)?;
    let digest = fetch_manifest_digest(&client, &image_ref).await?;

    record_observation(&db_connection, &image_ref.original, &digest)?;

    match previous_digest {
        None => println!(
            "recorded first observation for {}: {digest}",
            image_ref.original
        ),
        Some(previous) if previous == digest => {
            println!("unchanged {}: {digest}", image_ref.original)
        }
        Some(previous) => {
            println!("changed {}:", image_ref.original);
            println!("previous: {previous}");
            println!("current:  {digest}");
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_docker_hub_short_name() {
        let image = ImageRef::parse("redis").unwrap();
        assert_eq!(image.registry, "registry-1.docker.io");
        assert_eq!(image.repository, "library/redis");
        assert_eq!(image.reference, "latest");
        assert_eq!(
            image.manifest_url(),
            "https://registry-1.docker.io/v2/library/redis/manifests/latest"
        );
    }

    #[test]
    fn parses_docker_hub_namespace_with_tag() {
        let image = ImageRef::parse("minimus/python:latest").unwrap();
        assert_eq!(image.registry, "registry-1.docker.io");
        assert_eq!(image.repository, "minimus/python");
        assert_eq!(image.reference, "latest");
    }

    #[test]
    fn parses_explicit_registry_with_port() {
        let image = ImageRef::parse("localhost:5000/team/app:v1").unwrap();
        assert_eq!(image.registry, "localhost:5000");
        assert_eq!(image.repository, "team/app");
        assert_eq!(image.reference, "v1");
    }

    #[test]
    fn parses_digest_reference() {
        let image = ImageRef::parse("ghcr.io/acme/app@sha256:abc123").unwrap();
        assert_eq!(image.registry, "ghcr.io");
        assert_eq!(image.repository, "acme/app");
        assert_eq!(image.reference, "sha256:abc123");
    }

    #[test]
    fn parses_bearer_auth_challenge() {
        let params = parse_bearer_challenge(
            r#"Bearer realm="https://auth.docker.io/token",service="registry.docker.io",scope="repository:library/redis:pull""#,
        )
        .unwrap();

        assert_eq!(
            params,
            vec![
                (
                    "realm".to_string(),
                    "https://auth.docker.io/token".to_string()
                ),
                ("service".to_string(), "registry.docker.io".to_string()),
                (
                    "scope".to_string(),
                    "repository:library/redis:pull".to_string()
                ),
            ]
        );
    }
}
