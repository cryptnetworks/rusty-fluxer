# Configuration reference

Always read the settings in the context of the [selected profile](README.md#profiles-at-a-glance). This port does not read every upstream Fluxer variable. Some controls exist only in an isolated candidate.

## Rust binary

| Setting | Default or source | Profile and effect |
| --- | --- | --- |
| FLUXER_DISCOVERY_FILE | Required for the normal process; the preview image supplies a built-in path | Discovery JSON read on startup. Set the client-visible origins to the addresses the intended clients actually use. Changing the file requires a restart. |
| FLUXER_RUST_LISTEN | Native 127.0.0.1:8088; preview container uses 0.0.0.0:8088 inside the container | Numeric bind address. The two authenticated profiles require loopback. An all-interface container bind is not permission to publish the port on the host. |
| FLUXER_LOCAL_ACCOUNTS_FILE | Unset | Read-only disposable account fixture; the local redb profile also requires FLUXER_LOCAL_SESSIONS_DB. Never include real password hashes. |
| FLUXER_LOCAL_SESSIONS_DB | Unset | redb session path. One process, dedicated writable mount. Treat this store as private. Do not combine it with PostgreSQL. |
| FLUXER_LOCAL_GUILDS_FILE | Unset | Synthetic fixture only. Not a supported way to import communities from another system. |
| FLUXER_LOCAL_TEST_SESSION_LOCATION | Unset | Synthetic location metadata for the local redb test profile. Do not use it to set an operator's location. |
| FLUXER_POSTGRES_CONFIG_FILE | Unset | Points to the role-specific PostgreSQL connection file. Use the runtime role for the service and the migration role only for the documented one-shot operation. |
| FLUXER_POSTGRES_CA_FILE | Unset in the process; mounted by the TLS deployment | Trusted database CA. Match the connection hostname to the certificate. |
| FLUXER_OPERATOR_ORIGIN | Unset; console off | Enables the separate private listener and fixes the operator origin allowed for interactive requests. A port-forward change must match the configured origin. |
| FLUXER_OPERATOR_LISTEN | 127.0.0.1:8089 when enabled | Private operator bind. Follow the documented profile, not a public admin ingress. |
| FLUXER_ATTACHMENT_DIRECTORY and FLUXER_ATTACHMENT_TOKEN_SECRET_FILE | Both unset | Must be supplied together and require PostgreSQL. Mount the attachment path separately and the signing-secret source privately. Secret rotation invalidates existing short-lived links. |

[Sourced from the startup code](../../rust-port/src/main.rs). Test-only switches used by the disposable harness are not operator settings for a live instance. Keep the runtime role, migration role, operator session and attachment-signing key independent.

## Docker Compose and publishing

| Setting | Default or source | Notes |
| --- | --- | --- |
| RUSTY_FLUXER_IMAGE | Digest-pinned preview image in the base Compose file | Select the correct profile and architecture. A label such as main does not pin bytes. |
| RUSTY_FLUXER_HTTP_PORT | 8088, host loopback | Base discovery profile only. |
| RUSTY_FLUXER_HOST, RUSTY_FLUXER_ACME_EMAIL | Required with the optional HTTPS overlay | Hostname without scheme or port, and ACME contact. |
| RUSTY_FLUXER_HTTPS_BIND_IP, RUSTY_FLUXER_HTTPS_PORT | 127.0.0.1 and 8443 | Discovery-only HTTPS override. Change the bind only when intended; the overlay removes the direct app port. |
| RUSTY_FLUXER_DISCOVERY_FILE | Required with the HTTPS overlay | Absolute host path to a discovery JSON that describes the HTTPS origin. |
| RUSTY_FLUXER_CLOUDFLARE_TOKEN_FILE and RUSTY_FLUXER_ACME_DIR | Required with the Cloudflare DNS-01 overlay | Zone-scoped token mounted only to the proxy, and dedicated private ACME state stored by environment. Staging is the default. |

See [Compose](../../deploy/compose/README.md#opt-in-dns-01-https) and [Helm DNS-01](../../deploy/helm/rusty-fluxer/DNS01.md) for the exact resolver and issuer options. TLS at the discovery edge does not add chat, a browser app, operator ingress, or a voice transport to that image.

## Helm values by profile

- **Common:** image.digest selects the exact artifact; imagePullSecrets refers to existing registry credentials. discovery.existingConfigMap or discovery.existingSecret supplies the document; discovery.key defaults to discovery.json.
- **Discovery only:** ingress.enabled defaults to false. Do not enable ingress merely to test local auth. ingress.host and the configured discovery URLs must agree. For certificates choose the documented pre-existing TLS Secret or DNS-01 path.
- **Local auth:** localAuth.enabled is off by default. Use localAuth.accountsSecret and localAuth.existingClaim; the default key is accounts.json.
- **External PostgreSQL:** postgres.enabled is off by default. Use postgres.runtimeSecret and postgres.caSecret; when explicitly rendering the migration Job also supply postgres.migrationJob.connectionSecret. Keep migration credentials out of the long-running application.
- **Operator:** postgres.operatorEnabled is off by default. Keep postgres.operatorOrigin aligned with the exact loopback browser address.

[Checked-in chart defaults](../../deploy/helm/rusty-fluxer/values.yaml) · [Chart deployment and validation](../../deploy/helm/rusty-fluxer/README.md)
