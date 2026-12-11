# Rusty Fluxer Helm chart

The default release serves discovery and the pinned OpenAPI document from a ClusterIP Service on port 8088. It starts with the image's built-in preview discovery document. Supply an exported discovery document through an existing ConfigMap or Secret when clients need real instance URLs. Use the resource's `discovery.json` key or set `discovery.key` to its key name. Restart the Deployment after changing the document because the process reads it on startup.

```sh
helm lint deploy/helm/rusty-fluxer
helm template rusty-fluxer deploy/helm/rusty-fluxer
```

Set `image.digest` to a `sha256:<64 lowercase hex characters>` registry digest for a repeatable image reference. Set `imagePullSecrets` to a list of existing Secret name objects if the registry requires authentication. To enable the optional Ingress, set `ingress.enabled=true` and `ingress.host`. Set `ingress.className` and `ingress.tlsSecret` when needed. Use the same external origin in the mounted discovery document.

## Disposable local auth

Local auth requires an exported username-mode self-hosted discovery document with email, CAPTCHA and SSO disabled, an existing accounts Secret, and an existing PVC. The default accounts key is `accounts.json`. Its format is described in the [local auth runbook](../../../rust-port/README.md#compare-authenticated-http-requests). Use disposable credentials and a dedicated PVC writable by UID or group 65532. The Deployment uses a single replica and replaces the pod before starting its successor to preserve redb's exclusive access. It listens on pod loopback and renders only the Deployment.

```sh
helm template rusty-fluxer deploy/helm/rusty-fluxer \
  --set discovery.existingConfigMap=disposable-discovery \
  --set localAuth.enabled=true \
  --set localAuth.accountsSecret=disposable-accounts \
  --set localAuth.existingClaim=disposable-sessions
```

If an isolated test release is installed, use pod port-forwarding and bind the local listener to loopback.

```sh
kubectl port-forward --address 127.0.0.1 deployment/rusty-fluxer 8088:8088
```
