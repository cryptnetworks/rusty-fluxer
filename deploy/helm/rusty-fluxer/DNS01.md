# DNS-01 TLS for Rusty Fluxer

Set `ingress.dns01.enabled` to request a certificate for the discovery and OpenAPI ingress. The chart creates a `Certificate` and sets the Ingress to use its TLS Secret. The Secret, `Certificate`, and Ingress share the release namespace. Install cert-manager and its CRDs, an ingress controller, and one approved ACME issuer separately. Use either an `Issuer` in the release namespace or an operator-managed `ClusterIssuer`. Configure the discovery document with the same HTTPS origin. [cert-manager ACME issuer configuration](https://cert-manager.io/docs/configuration/acme/)

## Cloudflare

Create a revocable API token with **Zone → DNS → Edit** and **Zone → Zone → Read**. Limit the token to the public authoritative zone, or the dedicated delegated challenge zone when using delegation. Store it as key `api-token` of the `cloudflare-dns-token` Secret through the cluster's secret manager. Put the Secret in the `Issuer` namespace or, for a `ClusterIssuer`, in cert-manager's cluster resource namespace (usually `cert-manager`). [Cloudflare solver requirements](https://cert-manager.io/docs/configuration/acme/dns01/cloudflare/)

Replace the example namespace, email and zone with disposable values when testing:

```yaml
apiVersion: cert-manager.io/v1
kind: Issuer
metadata:
  name: fluxer-letsencrypt-staging
  namespace: rusty-fluxer-test
spec:
  acme:
    server: https://acme-staging-v02.api.letsencrypt.org/directory
    email: operator@example.com
    privateKeySecretRef:
      name: fluxer-le-account-staging
    solvers:
      - selector:
          dnsZones: [example.com]
        dns01:
          cloudflare:
            apiTokenSecretRef:
              name: cloudflare-dns-token
              key: api-token
```

## AWS Route 53

Use EKS Pod Identity or IRSA for the cert-manager **controller** ServiceAccount. Bind the role to that specific ServiceAccount and apply the identity configuration through your cluster's existing infrastructure code. Use a Route 53 public hosted zone ID in the solver. Restrict `route53:ChangeResourceRecordSets` to that hosted zone and TXT records, scope `route53:ListResourceRecordSets` to the same zone, and allow `route53:GetChange` for change status. With `hostedZoneID` configured, omit `route53:ListHostedZonesByName`. Limit who can create or edit issuers because ambient controller credentials are available to their solvers. [Route 53 policy and EKS identity setup](https://cert-manager.io/docs/configuration/acme/dns01/route53/)

```yaml
apiVersion: cert-manager.io/v1
kind: ClusterIssuer
metadata:
  name: fluxer-route53-staging
spec:
  acme:
    server: https://acme-staging-v02.api.letsencrypt.org/directory
    email: operator@example.com
    privateKeySecretRef:
      name: fluxer-route53-account-staging
    solvers:
      - selector:
          dnsZones: [example.com]
        dns01:
          route53:
            hostedZoneID: REPLACE_WITH_PUBLIC_HOSTED_ZONE_ID
```

The examples choose one DNS provider per issuer. If you delegate `_acme-challenge` using a CNAME, configure the issuer's DNS-01 `cnameStrategy: Follow` and scope the provider identity to the delegated zone. Confirm the public authoritative query reaches the delegated record before requesting a certificate. [Delegated DNS-01 zones](https://cert-manager.io/docs/configuration/acme/dns01/)

## Staging, verification and production

Use a disposable staging hostname and namespace first. Keep staging and production issuer names, ACME account Secrets, and TLS Secrets distinct. A staging chain is intended for issuing tests. For production use `https://acme-v02.api.letsencrypt.org/directory` with the production issuer and verify its chain with the system trust store. [Let's Encrypt staging environment](https://letsencrypt.org/docs/staging-environment/)

Example `dns01-staging.values.yaml` with the Cloudflare `Issuer` above:

```yaml
ingress:
  enabled: true
  className: nginx
  host: rusty-fluxer-test.example.com
  dns01:
    enabled: true
    secretName: rusty-fluxer-staging-tls
    issuerRef:
      kind: Issuer
      name: fluxer-letsencrypt-staging
```

For Route 53, select `kind: ClusterIssuer` and `name: fluxer-route53-staging`. Render and check the target and issuer before applying in a disposable context. After installation, wait for the Certificate, check related events, and inspect just the Secret metadata. The Certificate name is the configured TLS Secret name. [Certificate resource](https://cert-manager.io/docs/usage/certificate/)

```sh
helm template rusty-fluxer deploy/helm/rusty-fluxer -n rusty-fluxer-test -f dns01-staging.values.yaml
kubectl get crd certificates.cert-manager.io
kubectl -n rusty-fluxer-test wait --for=condition=Ready certificate/rusty-fluxer-staging-tls --timeout=5m
kubectl -n rusty-fluxer-test describe certificate rusty-fluxer-staging-tls
kubectl -n rusty-fluxer-test get certificaterequest,order,challenge
kubectl -n rusty-fluxer-test get secret rusty-fluxer-staging-tls -o custom-columns=NAME:.metadata.name,TYPE:.type
```

On production, verify HTTPS and the discovery document through the actual ingress with a trusted TLS client. During a production change, keep the existing trusted ingress certificate available until the replacement is Ready. The `Certificate` readiness check covers issuance. The external HTTPS request also exercises DNS, ingress routing and the served chain.

## Rollback

Keep the previous release values and valid TLS Secret before switching. Restore the last known working ingress revision with Helm, or use `ingress.dns01.enabled: false` and set `ingress.tlsSecret` to the previously verified Secret in the release namespace. Verify the ingress host and HTTPS response again after rollback.

The chart marks the `Certificate` for Helm retention so rollback or uninstall may leave the Certificate and renewal active. Keep a certificate while its Secret has any consumer. Before separately removing an unused Certificate, check the TLS Secret's ownership and retention behavior in the installed cert-manager configuration. Remove only the Certificate, provider credentials, and account Secrets that your deployment owns and no remaining issuer or ingress uses. [Certificate cleanup and Secrets](https://cert-manager.io/docs/usage/certificate/)
