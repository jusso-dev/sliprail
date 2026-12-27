# Kubernetes Access

Operators use their own `kubectl` during an approved grant. Requests go through Sliprail, which checks the grant, records the request, and forwards it to the cluster.

- **The cluster token stays in the vault.** The downloaded kubeconfig holds a Sliprail token that works for one session only.
- **The cluster sees the real person.** Sliprail impersonates the operator's email address, so the cluster's RBAC and audit log apply to them and not to a shared account.
- **Access ends with the grant.** Expiry, revocation, the kill switch, an emergency freeze, or 15 minutes with no new requests stops new requests and cuts open log streams and watches.

## Set up a cluster

Sliprail needs a service account that can do one thing: impersonate users and one group. Save this as `sliprail.yaml`:

```yaml
apiVersion: v1
kind: ServiceAccount
metadata:
  name: sliprail
  namespace: kube-system
---
apiVersion: v1
kind: Secret
type: kubernetes.io/service-account-token
metadata:
  name: sliprail-token
  namespace: kube-system
  annotations:
    kubernetes.io/service-account.name: sliprail
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: sliprail-impersonator
rules:
  - apiGroups: [""]
    resources: ["users"]
    verbs: ["impersonate"]
  - apiGroups: [""]
    resources: ["groups"]
    verbs: ["impersonate"]
    resourceNames: ["sliprail-jit-admin"]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata:
  name: sliprail-impersonator
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: ClusterRole
  name: sliprail-impersonator
subjects:
  - kind: ServiceAccount
    name: sliprail
    namespace: kube-system
```

Keep the `resourceNames` line. Without it, the service account could impersonate `system:masters`, which bypasses RBAC.

Create it, and decide what operators can do by binding a role to the group. This example lets them change most things in the namespace `web`:

```sh
kubectl apply -f sliprail.yaml
kubectl create rolebinding sliprail-operators --clusterrole=edit --group=sliprail-jit-admin --namespace=web
```

These commands print what Sliprail needs to know: the address of the API server, its CA certificate, and the token.

```sh
kubectl config view --minify -o 'jsonpath={.clusters[0].cluster.server}'
kubectl -n kube-system get secret sliprail-token -o 'jsonpath={.data.ca\.crt}' | base64 -d
kubectl -n kube-system get secret sliprail-token -o 'jsonpath={.data.token}' | base64 -d
```

In Sliprail:

1. Add the token to **Credentials** as a **Kubernetes token**, and limit it to the address of the API server.
2. Add a **Kubernetes** target with that address and port. Attach the token, enter the group and the namespace, and paste the CA certificate.
3. In the menu beside the target, select **Test the connection**. It signs in as an operator would, changes nothing, and says what to put right.
4. Set `SLIPRAIL_BASE_URL` to the `https://` address that operators use. `kubectl` does not send tokens over plain HTTP.

If Sliprail's own certificate comes from a private CA, operators also need `kubectl --certificate-authority <file>`.

### Protect the token

**Treat this token like the password of a cluster administrator.** Sliprail uses it only for the person who has signed in, and never shows it. But whoever gets hold of it can act for any user, also for one that Kubernetes itself uses, such as `system:kube-controller-manager`, which can read every secret. RBAC cannot limit this to your own people by a pattern.

- Keep the token only in Sliprail, or in Azure Key Vault.
- If the cluster allows it, accept connections to the API server only from Sliprail and from your administrators.
- With a small team, list the people. Put this in place of the first rule, the one for `users`, and keep the rule for `groups`. Then the token can act for nobody else. Add each new operator here, and everyone who tests the connection:

```yaml
rules:
  - apiGroups: [""]
    resources: ["users"]
    verbs: ["impersonate"]
    resourceNames: ["olga@example.com.au", "sam@example.com.au"]
```

If the token may have leaked, delete the secret `sliprail-token`, create it again, and store the new token under **Credentials**.

## Use it

Request access as usual. Once approved, select **Download kubeconfig**, or use the CLI:

```sh
sliprail cli kubeconfig --grant <request-id> --out ./web.yaml
kubectl --kubeconfig ./web.yaml get pods
```

Creating a new kubeconfig for the same grant replaces the previous one.

## What Sliprail records and blocks

Each request appears in the session's command log, for example `patch deployments.apps/api (scale) -n web`. Calls that `kubectl` makes on its own to discover the cluster's features are not logged.

| Request | Result |
| --- | --- |
| Reading or changing secrets, cluster permissions, certificates, or admission webhooks | Allowed if RBAC allows it, and flagged for review |
| Bulk deletes, and deleting namespaces, nodes, or persistent volumes | Allowed if RBAC allows it, and flagged for review |
| `exec` and `attach` | Recorded in full. Needs `kubectl` 1.31 or later. |
| `port-forward`, API server proxying, other interactive connections, and `exec` from older versions of `kubectl` | Blocked unless the target allows them. Sliprail cannot record what happens inside these connections. |
| Creating service account tokens, or secrets that hold them | Always blocked, because they would outlive the grant |
| `--as` and other impersonation options | Always blocked |

Each `exec` or `attach` becomes a session of its own, linked to the same grant:

- Play it back, watch it live, or end it from **Sessions**. Ending one shell leaves the rest of the grant working.
- Your command rules apply to the command itself and to anything typed or piped into a shell. Sliprail checks a whole line before it sends any of it. If a rule blocks the line, none of it reaches the cluster.
- What you pipe into any other program, such as `tar` or `psql`, is checked only against rules that end the session. Its lines are recorded but not listed as commands.
- Text piped into a command is recorded. Take care with files that hold secrets, including anything copied with `kubectl cp`.
- A shell ends when the recording reaches `SLIPRAIL_MAX_RECORDING_BYTES`, or after 15 minutes with nothing typed. Commands without a terminal can run until the grant ends.

For all other requests, bodies are not recorded, so the log shows that a secret was read but never its value.

These blocks are a safety net, not a replacement for RBAC. Someone who can create pods can run one as another service account in that namespace, and the built-in `edit` role can read secrets. Bind the narrowest role that covers the work.
