# TagWatch

## Idea

Minimus recommends pulling fresh images because the same tag can be rebuilt with a new digest when security fixes ship, so TagWatch tracks when mutable tags change, store digest history, and alert/diff later.

It does the following: 
1. Parse the image ref 
2. Ask the registry for the manifest
3. Read the `Docker-Content-Digest` response header
4. Store the digest in SQLite
5. Tell you whether the tag changed since the last run

## Usage

```sh
cargo run -- redis:latest
cargo run -- ghcr.io/owner/image:latest
cargo run -- --db tagwatch.sqlite3 history redis:latest
```

## Verification

- `cargo fmt --check`
- `cargo test` 
- Live Docker Hub test passed with `redis:latest`

## Notes

- Fetch manifests from the OCI/Docker Registry using `GET /v2/<name>/manifests/<reference>`
- registry response can include Docker-Content-Digest
