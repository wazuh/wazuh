# Configuration

The Container Images module is configured in the agent `ossec.conf` file, in the `<images>` section of the `<container_security>` block. The settings are agent-only: a manager reads them only to validate a shared `agent.conf`.

Synchronization options are not available in this stage. State synchronization and manager-side cleanup are planned for later development stages; this stage stores the inventory locally on the agent.

The section is optional. Without `<images>` the module is not started. When the section is present, all settings have defaults and the module can be disabled with `<enabled>no</enabled>`.

All the options on this page go inside `<images>`, which goes inside `<container_security>`. The examples below show the `<images>` section; the fragments for `<registry_auth>` and `<references>` are written inside it.

> **Note:** Images are read from three kinds of source. On disk through `<archive>`: saved image archives (`docker save`) and OCI image layout directories. From a remote registry through `<ref>`, which supports GitHub Container Registry (`ghcr.io`) and Amazon Elastic Container Registry (public and private). From the Docker engine on the host through `<local>docker`, on Linux agents, which uses the engine configured in the same `<container_security>` block.

---

## Basic Configuration

### Minimal Configuration

```xml
<container_security>
  <images>
    <enabled>yes</enabled>
    <references>
      <archive>/var/tmp/images/myapp.tar</archive>
    </references>
  </images>
</container_security>
```

This enables the module with default settings:

- Scan on start: enabled
- Scan interval: `1h`
- Source type: image archive or OCI image layout on disk

### Full Configuration Example

```xml
<container_security>
  <images>
    <enabled>yes</enabled>
    <scan_on_start>yes</scan_on_start>
    <interval>1h</interval>
    <references>
      <archive>/var/tmp/images/myapp.tar</archive>
      <archive>/var/tmp/images/myapp-oci-layout</archive>
    </references>
  </images>
</container_security>
```

### The `<container_security>` Block

`<container_security>` is shared with container runtime security, which reads its own children (`<container_instances>`, `<syscheck>` and `<syscollector>`). The images module reads only `<images>`.

| Where the block is read | `<images>` | Other children of `<container_security>` |
|-------------------------|------------|------------------------------------------|
| Linux agent | Read. | The runtime children (`<container_instances>`, `<syscheck>`, `<syscollector>`) are left to runtime security and not reported here. Any other child, such as a `<docker>` section or a typo like `<image>`, is reported once, by the runtime security reader in `wazuh-modulesd`, with `Unknown option '<tag>' in <container_security>.`. The images module and `wazuh-syscheckd` stay silent about it. |
| Manager validating a shared `agent.conf` | Read and validated. | Runtime security has no reader there. The runtime children are stepped over, and any other child is reported once by the images module with `No such tag '<tag>' inside 'container_security', ignoring it.`. |
| macOS and Windows agents | Read. | Runtime security is not available. Each runtime child is reported once with `The '<tag>' tag inside 'container_security' is only supported on Linux agents, ignoring it.`, any other child with `No such tag '<tag>' inside 'container_security', ignoring it.`, and the agent keeps running. |

A block that holds only `<images>` is valid: runtime security stays off without an error. Settings can be split across `ossec.conf` and a shared `agent.conf`, and across several `<container_security>` blocks: every `<images>` section configures the same module. References and registry entries add up, and every other option keeps the last value read.

The top-level `<container_images>` block no longer exists. It is ignored, and each daemon that reads the configuration logs this line once, like any other obsolete setting:

```sql
wazuh-modulesd: WARNING: (1223): 'container_images' is no longer supported and will be ignored. Image scanning is configured in <container_security><images>.
```

Move its children, unchanged, into `<container_security><images>`.

---

## Configuration Options

### Core Settings

| Option | Type | Default | Description |
|--------|------|---------|-------------|
| `enabled` | boolean | `yes` | Enable or disable the module. When disabled, the module thread exits without scanning. |
| `scan_on_start` | boolean | `yes` | Run a scan when the agent starts. |
| `interval` | time | `1h` | Time between scans. |

### Reference Management

| Option | Type | Default | Description |
|--------|------|---------|-------------|
| `references` | section | empty | Container section for image sources. |
| `references/archive` | string | empty | Path to a saved image archive or to an OCI image layout directory. This element can be repeated. |
| `references/ref` | string | empty | Image in a remote GHCR or Amazon ECR registry, by tag, by digest, or by both. This element can be repeated. |
| `registry_auth` | section | empty | Container section for per-registry credentials. See [Registry Credentials](#registry-credentials). |
| `ca_bundle` | string | detected | Path to the certificate bundle used to verify a registry, and the AWS API endpoint a private Amazon ECR token is requested from. Detected at run time when unset. |
| `references/local` | string | empty | Name of a container engine configured in the same `<container_security>` block. Every image the engine holds is inventoried. Only `docker` is supported, on Linux agents. See [Local Engine References](#local-engine-references). |

---

## Time Interval Format

The `interval` option accepts a positive integer with an optional unit suffix:

| Format | Example | Description |
|--------|---------|-------------|
| Seconds | `3600s` or `3600` | Scan every 3600 seconds |
| Minutes | `60m` | Scan every 60 minutes |
| Hours | `1h` | Scan every hour |
| Days | `1d` | Scan once per day |

Invalid values include `0`, an empty value, or a value with an unsupported suffix.

---

## Reference Configuration

### Entry Types

The grammar holds three entry types.

| Entry | Meaning | Status |
|-------|---------|--------|
| `<archive>` | Saved image archive or OCI image layout on disk. | Implemented. |
| `<ref>` | Image in a remote registry. | Implemented for `ghcr.io` and Amazon ECR. |
| `<local>` | Every image held by a container engine on the host. | Implemented for `docker`, on Linux agents. |

```xml
<references>
  <archive>/var/tmp/images/myapp.tar</archive>
  <archive>/var/tmp/images/myapp-oci-layout</archive>
  <ref>ghcr.io/owner/app:1.4</ref>
  <ref>ghcr.io/owner/other@sha256:2f3a4b5c6d7e8f900112233445566778899aabbccddeeff00112233445566778</ref>
  <ref>public.ecr.aws/docker/library/alpine:3.20</ref>
  <ref>123456789012.dkr.ecr.us-east-1.amazonaws.com/my-backend:stable</ref>
</references>
```

### Local Engine References

`<local>` names a container engine, not an image, and the module inventories every image that engine holds. The engine is the one already configured in the same `<container_security>` block, so its socket is written once and there is no socket option under `<images>`.

```xml
<container_security>
  <container_instances>
    <type>docker</type>
    <socket_path>/var/run/docker.sock</socket_path>
  </container_instances>
  <images>
    <references>
      <local>docker</local>
    </references>
  </images>
</container_security>
```

The engine block is read as runtime security writes it: only a `<container_instances>` block with `<type>docker</type>` is the Docker engine, so both readers agree on which engine is configured. Its options may come in any order, and the module reads only its `<socket_path>` and `<enabled>`; the rest is validated by runtime security. A `<docker>` or `<kubernetes>` section is not an engine block: runtime security does not parse it, so `<local>docker</local>` does not bind to it.

An image pulled by digest has no tag, so it is named by the repository its digest names. When the block holds several Docker engine blocks, an enabled one is used, whatever its position, over a disabled one.

| Case | Result |
|------|--------|
| The engine block has a `<socket_path>` | That socket. |
| The engine block has no `<socket_path>` | `/var/run/docker.sock`, the socket runtime security uses by default. |
| No Docker engine in the block, or it is switched off with `<enabled>no</enabled>` | The `<local>` entry is reported and ignored. The rest of `<images>` keeps running. |
| `<local>kubernetes</local>` | Reported and ignored: Kubernetes has no image export, name its images with `<ref>`. |
| Any other name | Reported and ignored: only `docker` is supported. |
| A second `<local>docker</local>`, in the block or in a later block | Reported and ignored. The socket of the first one is used. |
| macOS and Windows agents | Reported and ignored: container engines are supported on Linux agents only. |

Each ignored entry logs one warning, for example:

```sql
wazuh-modulesd:container_images: WARNING: The 'local' reference 'docker' at module 'container_images' needs the Docker engine of the same 'container_security' block, and none is configured. Ignoring it.
```

The images are read from the Docker Engine API on that socket: `GET /images/json` lists them and `GET /images/{id}/get` exports one as a saved image archive, which is read by the same code as an `<archive>`, streamed and never written to disk. An export is read in two passes (metadata, then layers), so it is requested twice, and the image is charged to the per scan allowance once, for the first pass. The limits of a registry image apply to it: the per image byte allowance (`2 GiB`) and the per scan one (`8 GiB`, an image is not started once it is reached; its stored inventory is kept), plus the decompressed layer ceiling. The allowance is checked against the size the engine reports for the image, and the stream of the export, which is a tar and so carries headers and padding the reported size does not, is allowed that much plus a quarter and 16 MiB.

Each image is one row, keyed `local:docker/<image id>`. The engine reports its names, tags and digests, which are the ones stored: the name and tags are normalised like those of a saved archive, and the digests are the ones the engine pins the name to, then the configuration digest (the image id). An image with no name is inventoried with an empty name and no tags. The row keeps its key when the image is retagged and is rewritten with the new names. An image whose id is already stored is not exported again. An image the engine no longer lists is removed like any reference that goes away. An image the engine reports as larger than the per image allowance is not exported: it is skipped with one warning per image (not per scan) and does not use the scan allowance, and the stream limit stays as a backstop for an engine that under-reports. An image exported with several platforms is read as the one matching the agent, else the first. When the engine cannot be reached (socket missing, daemon stopped, an error answer) the scan keeps everything stored for it and logs one warning, since an unreachable engine says nothing about what it holds.

### Remote References

A `<ref>` entry names an image in GitHub Container Registry or in Amazon Elastic Container Registry, by tag, by digest, or by both:

```xml
<ref>ghcr.io/owner/app:1.4</ref>
<ref>ghcr.io/owner/app</ref>
<ref>ghcr.io/owner/app@sha256:2f3a...</ref>
<ref>ghcr.io/owner/app:1.4@sha256:2f3a...</ref>
```

An entry with no tag and no digest is read as `latest`, matching every other registry client. An entry carrying both a tag and a digest is pinned by the digest: the registry is asked for that digest, and the tag is not used to select the image.

Three kinds of registry are supported, told apart by the host of the reference:

| Registry | Host | Repository path | Credential |
|----------|------|-----------------|------------|
| GitHub Container Registry | `ghcr.io` | `owner/name`, at least two components | Optional user name and token. |
| Amazon ECR Public | `public.ecr.aws` | `alias/name`, at least two components | None. |
| Amazon ECR private | `<12 digit account>.dkr.ecr.<region>.amazonaws.com` | One or more components, so `my-backend` is a complete repository | AWS access key, required. |

The host is matched exactly. A host that only resembles one of these, such as `123456789012.dkr.ecr.us-east-1.amazonaws.com.example.org`, is not a supported registry. The region in a private host is validated as well: it has to look like an AWS region, such as `us-east-1`, `eu-west-3` or `us-gov-west-1`. The China domain (`amazonaws.com.cn`) is accepted by the parser but has not been verified against a real account. FIPS endpoints (`ecr-fips`) are not supported. A host with a port is not supported.

A reference naming any other registry, or naming none at all, is reported and skipped rather than fetched from somewhere it was not asked for:

```sql
wazuh-modulesd:container_images: WARNING: Reference 'docker.io/library/nginx:1.27' cannot be used: only ghcr.io, public.ecr.aws and Amazon ECR private registries are supported, and the reference names 'docker.io'.
```

An image published for several platforms is inventoried from the variant matching the agent's architecture. The operating system matched is always `linux`, not the agent's own: a container image is a Linux image whatever runs the engine, so on a macOS agent matching `darwin` would reject every image that exists. A reference that offers no matching variant is reported with the platforms it does offer:

```sql
wazuh-modulesd:container_images: WARNING: Reference 'ghcr.io/owner/app:1.4' was not inventoried: no image variant matches linux/arm64, the reference offers linux/amd64.
```

A reference whose image still reports the configuration digest already stored is not retrieved again. Its metadata is read, no layer is fetched, and its stored inventory is kept as it is.

### Registry Credentials

A public repository needs no credential. A private one is read with a user name and an access token, and neither is written into this file: the configuration names the keys, and the values live in the agent credential store.

```xml
<registry_auth>
  <registry>
    <host>ghcr.io</host>
    <user_keystore_key>ghcr_user</user_keystore_key>
    <passkey_keystore_key>ghcr_token</passkey_keystore_key>
  </registry>
</registry_auth>
```

| Element | Meaning |
|---------|---------|
| `host` | Registry host the entry applies to, written as a bare host name such as `ghcr.io`. Stored in lower case, so `GHCR.IO` is read as `ghcr.io`. An entry whose host carries a scheme (`https://ghcr.io`), a path (`ghcr.io/owner`) or whitespace is reported and skipped. |
| `user_keystore_key` | Name of the key holding the user name. |
| `passkey_keystore_key` | Name of the key holding the access token. |

The values are deposited beforehand, with the value read from standard input so it does not appear in the shell history or in the process list:

```
echo "owner" | /var/ossec/bin/wazuh-agent-keystore -f container_security -k ghcr_user
echo "$GHCR_TOKEN" | /var/ossec/bin/wazuh-agent-keystore -f container_security -k ghcr_token
```

The paths above are those of a Linux agent. On a macOS agent the installation directory is `/Library/Ossec`. In both cases the tool locates the installation from its own path, and `WAZUH_AGENT_HOME` overrides it.

A registry with no entry in this block is attempted with no credential. A registry with an entry whose keys are not in the store is reported once and the remaining references are still scanned:

```sql
wazuh-modulesd:container_images: WARNING: Reference 'ghcr.io/owner/private:1.0' could not be resolved: the credential configured for ghcr.io is missing from the agent credential store.
```

That reference is not retried anonymously: keys missing from the store are a configuration mistake, and an anonymous read would hide it behind an unrelated "not found" answer.

A credential the registry itself refuses is handled differently. The credential is sent for every reference on its host, so a wrong or expired one would otherwise also fail the public references there. When the registry answers `401` or `403` to the token request carrying the credential, that reference is tried once more with an anonymous token. If the registry then serves it, the reference is inventoried and the module logs one warning per scan and host:

```sql
wazuh-modulesd:container_images: WARNING: The credential configured for ghcr.io (keys 'ghcr_user' and 'ghcr_token') was refused by the registry. References on ghcr.io that need no credential are being read anonymously.
```

The same applies when the registry issues a token for the credential and then answers the manifest request with `401` or `403`, for example because the token lacks the scope the repository needs. The reference is tried once more anonymously, with the same success rule and the same warning.

If the anonymous attempt fails as well, as it does for a private repository, the reference is reported with the error the credential produced, for example `the token request failed: the registry answered 403`. Nothing else triggers the retry: an unreachable registry, throttling, a missing image and a platform mismatch are reported as they are. A manifest answered with `401` is reported as `the registry rejected the credential` when a credential was sent, and as `the registry requires a credential for this reference` when the token was anonymous. The anonymous token is used for that reference only and never for another one.

Once the token endpoint has refused the credential for a registry and organization (the first path segment of the repository, `ghcr.io/owner`), the later references under that organization in the same scan are not sent it. They ask for an anonymous token straight away, so a scan of N public references of one organization costs N token requests instead of 2N. A private reference under that organization is reported with the reason the registry gave when it refused the credential. A reference under another organization on the same host still sends the credential, because a registry can answer per organization and one organization's refusal says nothing about another's. The next scan sends the credential again.

A refusal at the manifest, after a token was issued for the credential, is not remembered. It speaks for that one repository, as it does when the credential is not authorized for the organization that owns it, and the same credential may read the other repositories on the host. Each reference on the host still sends the credential and, when its manifest is refused, is tried once more anonymously. The warning above is logged once per scan and host for either kind of refusal, whatever the organization.

No credential value is written to the log at any level, and the configuration dump reports the key names only.

#### Amazon ECR

A public ECR repository (`public.ecr.aws`) is read with no credential and needs no entry. Any entry for `public.ecr.aws` is reported and skipped, whatever it holds.

A private ECR repository is read with an AWS access key. The module uses the key pair to sign a request to AWS that returns a registry token, and then sends that token to the registry. It does not need the AWS command line tools. The configuration names the keys, as for any other registry:

```xml
<registry_auth>
  <registry>
    <host>123456789012.dkr.ecr.us-east-1.amazonaws.com</host>
    <access_key_id_keystore_key>ecr_key_id</access_key_id_keystore_key>
    <secret_access_key_keystore_key>ecr_secret</secret_access_key_keystore_key>
    <region>us-east-1</region>
  </registry>
</registry_auth>
```

| Element | Required | Meaning |
|---------|----------|---------|
| `host` | yes | The private registry host, exactly as written in the references. |
| `access_key_id_keystore_key` | yes | Name of the key holding the AWS access key id. |
| `secret_access_key_keystore_key` | yes | Name of the key holding the AWS secret access key. |
| `region` | no | AWS region the credential is used in. |

The values are deposited beforehand with the agent keystore, reading them from standard input so they do not appear in the shell history or in the process list:

```
echo "$AWS_ACCESS_KEY_ID" | /var/ossec/bin/wazuh-agent-keystore -f container_security -k ecr_key_id
echo "$AWS_SECRET_ACCESS_KEY" | /var/ossec/bin/wazuh-agent-keystore -f container_security -k ecr_secret
```

The command is `wazuh-agent-keystore`, and the family is always `container_security`. Do not pass the value with `-v`: an argument is visible in the shell history and in the process list while the command runs.

**Region.** A private host names its own region (`us-east-1` in the example above), and that is used when `<region>` is absent. When `<region>` is configured it overrides the host's: the token is requested from the configured region and one debug line names both regions when they differ. A configured region that is not a valid AWS region skips the entry with a warning. A `<region>` inside an entry for a host that is not an Amazon one, `ghcr.io` for instance, is reported and ignored, and the entry is otherwise applied. When the registry then refuses the token, the warning says so plainly and no second token is requested, because one from the same region would be refused the same way:

```sql
wazuh-modulesd:container_images: WARNING: Reference '123456789012.dkr.ecr.us-east-1.amazonaws.com/my-backend:stable' could not be resolved: the registry refused the token requested in the configured region 'eu-west-1', and the registry host is in 'us-east-1'. The configured <region> overrides the host's, so it has to be the registry's region. The token was not renewed.
```

**One entry per host.** An ECR entry uses the three AWS elements and cannot be mixed with `user_keystore_key` or `passkey_keystore_key`. The AWS elements apply only to a private Amazon ECR host, so an entry using them for another host, and an entry using the user and passkey elements for an Amazon host, are each reported and skipped.

**Temporary credentials, instance profiles, environment variables and assumed roles are not supported.** The credential is a long-term IAM user access key held in the credential store.

**Certificate bundle.** `<ca_bundle>`, or the bundle detected on the host, verifies two hosts: the registry and `api.ecr.<region>.amazonaws.com`, where the token is requested. A bundle holding only a private authority for an internal registry fails the signed request with `SSL certificate problem`, so it has to contain the Amazon roots as well.

**Token reuse.** The registry token is requested once and reused for every reference of the same registry, the same credential and the same region, until ten minutes before it expires, when it is requested again. The credential is identified by its key names and by a fingerprint of the stored access key id and secret, so the reuse follows the stored values: a credential that is replaced or rotated gets a new token at the next scan, even under the same key names. The fingerprint is a SHA-256 digest held in memory only, and neither it nor the values are logged. A failed request is never remembered, so a corrected credential works at the next scan. Restarting the agent starts from an empty cache.

**Token renewal.** A token the registry says it refuses is dropped and replaced once, and the request is repeated. That is a `401`, or a `400` or `403` whose body names the token as invalid or expired, which is how a private registry was measured to answer a token it did not issue. When a layer is refused there is no body to read, so the manifest is requested again to find out. A `400` or `403` that does not name the token, a missing permission for instance, or a refusal by the content host after a redirect, is not a reason to ask AWS again: the reference fails with the reason and the shared token stays, so any number of references denied by a missing permission cost one signed request. A token refused after `<region>` overrode the host's region is not renewed either: see [Region](#amazon-ecr).

**No anonymous retry, and what is remembered.** A private ECR registry has no anonymous access, so the retry without the credential that GHCR gets does not exist for it: a refused credential is the answer, and its error stands. Amazon ECR Public takes no credential, so there is none to refuse, and a `401` from it is reported as the registry requiring a credential for the reference, as for any anonymous read. The refusal memory of a scan applies to a private ECR repository under the account host and the repository, `123456789012.dkr.ecr.us-east-1.amazonaws.com/my-backend`, not under the host: IAM grants access per repository. After one reference of a repository was refused, another tag of it fails at once with the same reason and nothing is requested. When AWS refuses the credential itself, with a `4xx` that is not throttling, the reason is remembered under the account host, since it is the same for every repository: a mistyped secret costs one signed call and one reason from AWS per scan, and the later references fail with it at once. A server error, throttling and a call that got no answer are not remembered. Nothing is remembered past the scan, so a corrected store works at the next one, and the token cache is never touched by this memory.

**Retries of the token request.** The `GetAuthorizationToken` call is retried like the token exchange of any other registry: on `5xx`, on `429`, and on the `ThrottlingException` AWS answers with `400`, with the usual back-off, waiting for `Retry-After` when AWS sends one, and giving up at once when the module is asked to stop. A call that fails in a way that repeats itself, a certificate that does not verify or a URL that is not usable, is tried once. The call is made without content decoding, as a layer is requested.

##### Permissions the IAM user needs

Create a dedicated IAM user that can only pull, and give it nothing else. The actions the module's requests need, taken from the AWS documentation on pulling images, are:

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Action": "ecr:GetAuthorizationToken",
      "Resource": "*"
    },
    {
      "Effect": "Allow",
      "Action": [
        "ecr:BatchGetImage",
        "ecr:GetDownloadUrlForLayer",
        "ecr:BatchCheckLayerAvailability"
      ],
      "Resource": "arn:aws:ecr:us-east-1:123456789012:repository/my-backend"
    }
  ]
}
```

`ecr:GetAuthorizationToken` does not support a resource, which is why it is granted on `*`. The other actions are limited to the repositories that are scanned. Add one resource per repository.

> **Partly verified.** An IAM user holding exactly this policy reads the images of a real private repository, and a user holding only `ecr:GetAuthorizationToken` is refused with `403 DENIED`. Whether each of the three repository actions is required was not tested: `ecr:BatchCheckLayerAvailability` may not be needed for the requests this module makes.

##### Failures

A reference whose credential is missing, invalid, expired or insufficient is reported with one line naming the reference and the reason, and the other references are still scanned. The stored inventory of that reference is kept. The first two lines below are produced by the module itself. The others are illustrative of the shape: the reason after the last colon is AWS's or the registry's own. A stored access key id that is not made of letters and digits is reported as `the stored access key id is not well-formed` without quoting it, and nothing is sent to AWS.

```sql
wazuh-modulesd:container_images: WARNING: Reference '123456789012.dkr.ecr.us-east-1.amazonaws.com/my-backend:stable' could not be resolved: no credential is configured for 123456789012.dkr.ecr.us-east-1.amazonaws.com, which needs a <registry> entry with access_key_id_keystore_key and secret_access_key_keystore_key.
wazuh-modulesd:container_images: WARNING: Reference '123456789012.dkr.ecr.us-east-1.amazonaws.com/my-backend:stable' could not be resolved: the credential configured for 123456789012.dkr.ecr.us-east-1.amazonaws.com is missing from the agent credential store.
wazuh-modulesd:container_images: WARNING: Reference '123456789012.dkr.ecr.us-east-1.amazonaws.com/my-backend:stable' could not be resolved: AWS did not issue a registry token: AWS does not accept the access key id (UnrecognizedClientException).
wazuh-modulesd:container_images: WARNING: Reference '123456789012.dkr.ecr.us-east-1.amazonaws.com/my-backend:stable' could not be resolved: AWS did not issue a registry token: AWS rejected the signature, so the secret access key does not match the access key id (InvalidSignatureException).
wazuh-modulesd:container_images: WARNING: Reference '123456789012.dkr.ecr.us-east-1.amazonaws.com/my-backend:stable' could not be resolved: the registry answered 403: DENIED: User: arn:aws:iam::123456789012:user/wazuh-ci is not authorized to perform: ecr:BatchGetImage on resource: arn:aws:ecr:us-east-1:123456789012:repository/my-backend because no identity-based policy allows the ecr:BatchGetImage action. Go to https://us-east-1.console.aws.amazon.com/iam/home?region=us-east-1#/authorization-details/abc123 for complete details, or call the GetRequestAuthorizationDetails API with the following authori...
```

An AWS error is reported as a sentence chosen by the module plus the AWS error type. The text AWS sends with the error is deliberately not copied into the log, because AWS may quote the request it received. A reason sent by the registry is cleaned and capped at 480 characters, which keeps the principal, the action and the resource ARN of an IAM denial; the rest of AWS's text, such as its link to the console, is cut and ends with `...`, as the `403` line above shows. The reason is replaced by its code alone when it looks like it quotes a header, an access key id or a token, or when it contains the stored credential. The ARNs an IAM denial names are identifiers and are kept.

The reason is complete when the manifest is refused. When a layer is refused, the line carries the status only (`layer sha256:... could not be retrieved: the registry answered 403`), because the layer is streamed and its error body is not read.

The same line appears for a clock problem. A signed request is refused when the agent clock is off by more than a few minutes, and the reason then says so:

```sql
wazuh-modulesd:container_images: WARNING: Reference '123456789012.dkr.ecr.us-east-1.amazonaws.com/my-backend:stable' could not be resolved: AWS did not issue a registry token: AWS refused the signature because the agent clock differs too much from AWS time, so the system time has to be corrected (InvalidSignatureException).
```

> **Not verified.** The message above, the `403` line, and the exact answer of AWS to an expired or insufficient credential were not observed against a real account. Only these were measured, on 19/10/2026, with no credential: a private registry answers an unauthenticated request with a `Basic` challenge, refuses a made-up token with `400` and `{"errors":[{"code":"DENIED","message":"Your Authorization Token is invalid."}]}`, and the AWS API answers an unsigned request with `400` and `MissingAuthenticationTokenException`. The form of an IAM denial above is the one AWS documents, not one that was observed.

#### What the credential store protects

The store keeps the credential out of `ossec.conf`, and therefore out of configuration backups, out of shared-configuration pushes and out of support bundles. That is what it is for.

It is not encryption at rest. The stored bytes are produced by the same mechanism the manager keystore uses, which keeps the key alongside the value, so anyone able to read the file can recover the credential. What protects it locally is the file's permissions: `queue/credentials/credentials.json`, mode `0640`, owned by root. An attacker who already has root on the agent can read it, exactly as they could read the manager keystore.

Storing a credential is not supported on Windows agents. The module is built there, but its registry support is not, and the store refuses to write a value whose permissions it cannot restrict rather than leaving it readable by every local user. That holds on every platform: when the permissions of the file about to receive the value cannot be restricted, the temporary file is removed, nothing is stored and the keystore tool reports the reason.

Two keystore runs at the same time keep each other's keys. Each run takes an exclusive advisory lock on `queue/credentials/credentials.json.lock` for its whole read, change and replace, writes the new content to a temporary file created exclusively under a unique name in the same directory, and renames it over the store. The temporary file is removed on every failure path. The lock file stays in the directory. Windows takes no lock, since no value is written there.

### Certificate Verification

A registry is verified against a certificate bundle. The same bundle verifies the AWS API endpoint a private Amazon ECR token is requested from. When `<ca_bundle>` is not set, the bundle is looked for at the usual locations for the distribution, in this order:

```
/etc/ssl/certs/ca-certificates.crt
/etc/pki/tls/certs/ca-bundle.crt
/usr/share/ssl/certs/ca-bundle.crt
/usr/local/share/certs/ca-root-nss.crt
/etc/ssl/cert.pem
/etc/ssl/ca-bundle.pem
```

This is the list the agent's other HTTPS modules probe, in the same order.

The first one that exists is used. This is resolved on the agent rather than taken from the HTTP library's build-time default, because that default is whichever path existed on the machine that built the package and is not necessarily present on the host running it.

When no bundle is found, or when a configured one does not exist, the reference is reported and skipped. It is never fetched over an unverified connection:

```sql
wazuh-modulesd:container_images: WARNING: Reference 'ghcr.io/owner/app:1.4' cannot be verified: no certificate bundle was found at any of the well-known locations, so the registry's certificate cannot be verified.
```

### Bounds on a Scan

A remote reference is bounded so one slow or hostile registry cannot hold the module thread. These are fixed defaults rather than configuration.

| Bound | Default | What it protects |
|-------|---------|------------------|
| Bytes per image | 2 GiB | One reference cannot consume the whole scan. |
| Bytes per scan | 8 GiB | Checked before a reference starts, so a scan stops taking on new work rather than abandoning an image half read. |
| Decompressed bytes per layer | 8 GiB | The two ceilings above count compressed bytes, which a layer that expands a thousandfold barely moves. A layer that expands past this bound fails the reference, and the module logs one warning naming the layer and the bound. The previously stored inventory is kept. The bound is the one the archive reader applies to a saved layer. |
| Time per metadata request | 30 s | A registry that accepts a connection and then says nothing. |
| Time without progress per layer | 5 min | A registry that accepts a layer request and then stops sending. The wait restarts whenever bytes arrive and does not run while the transfer is suspended for the agent to catch up, so a large layer is bounded by its byte ceiling and not by the time it takes. A transfer that stays under 1 KiB/s for 30 s is ended earlier by the stall detector. |
| Attempts per request | 4 | With a doubling back-off from one second, honouring `Retry-After` when the registry sends one. Applies to manifests, to the token exchange and to layers: a layer that fails after its transfer began is started again from its first byte, and the bytes each attempt delivered count against the image's byte ceiling. A transfer ended by a stop request, by the no-progress bound or by the byte ceiling is not retried. A manifest, token or other metadata request that fails the same way on every attempt is attempted once: a certificate that does not verify against the configured bundle, a bundle that cannot be loaded, a response over the 16 MiB limit, a redirect loop, or an address or protocol that cannot be used. Connection, name resolution, timeout, send and receive errors and partial transfers are retried. A layer whose size in the manifest exceeds what is left of the image's byte ceiling is not transferred: the reference fails at once, naming the layer size and the ceiling. A retry that would need more than what is left is not started, and the reference is reported with the cause of the failed attempt. |

A scan that is asked to stop abandons what it is reading, including a layer transfer in progress and a layer being decompressed. The reference being read fails whatever point its layer had reached, including a stop that lands between two entries of the last layer, and a stop that arrives after the last reference has been read still keeps the scan from storing anything. The stored inventory stays as the previous scan left it, so a stop never turns into packages reported as deleted. This matters because every module shares one shutdown budget: a reference that would not return would delay every other module's clean stop.

### Network Requirements

The hosts to allow over HTTPS on port 443 depend on the registries in use:

| Host | What for |
|------|----------|
| `ghcr.io` | GHCR authentication, image indexes and manifests. |
| `pkg-containers.githubusercontent.com` | GHCR layer contents. A layer request to `ghcr.io` is redirected here. |
| `public.ecr.aws` | Amazon ECR Public authentication, image indexes and manifests. |
| `*.cloudfront.net` | Amazon ECR Public layer contents. A layer request to `public.ecr.aws` is redirected to a CloudFront host (measured: `d2glxqk2uabbnd.cloudfront.net`). |
| `<account>.dkr.ecr.<region>.amazonaws.com` | Private Amazon ECR image indexes, manifests and layer requests. |
| `api.ecr.<region>.amazonaws.com` | The signed request that obtains the private registry token. |
| Amazon S3 in the registry's region | Private Amazon ECR layer contents. AWS documents that private layers are served from S3. This was not measured here, so the exact host is not listed. |

The redirects are followed, and the access token is deliberately not carried across them: the redirect target is already a signed URL, and sending the credential to it would disclose it to a host that does not need it. The signed request to `api.ecr.<region>.amazonaws.com` is never redirected.

### Archive Input Detection

An `<archive>` value is either a file or a directory, and the layout it holds is identified from its content:

| Input | Marker | Behavior |
|-------|--------|----------|
| Saved image archive | A tar file holding `index.json` or `manifest.json` | The images it holds are inventoried. |
| OCI image layout directory | `oci-layout` file | The images it holds are inventoried. |
| Saved archive extracted into a directory | `manifest.json` file | The images it holds are inventoried. |
| containerd content store | `io.containerd.content.v1.content` entry | Reported as unimplemented, it belongs to the engine store. |
| Unknown | none of the above | Logged and skipped. |

An input that cannot be read is not fatal. The module logs a warning and continues with the remaining references.

### Supported Package Formats

The packages of an image come from the package database its layers carry:

| Format | Database path | Status |
|--------|---------------|--------|
| dpkg | `var/lib/dpkg/status`, `var/lib/dpkg/status.d/` | Parsed. Installed packages only. A distroless image has one file per package under `status.d` and no `status` file, and a layer on top can add a `status` file: both are read and merged, and a package in both, by name and architecture, is the one `status` describes, whatever state `status` gives it (a package it marks as removed is not brought back by `status.d`). The `.md5sums` files next to them are not packages. When the files of `status.d` of one layer add up to more than 64 MiB the directory is dropped as a whole, whatever earlier or later layers add to it, until a layer deletes it, and one warning says so. |
| apk | `lib/apk/db/installed`, `usr/lib/apk/db/installed` | Parsed. The second path is used by Wolfi and Chainguard images. |
| rpm, sqlite | `var/lib/rpm/rpmdb.sqlite`, `usr/lib/sysimage/rpm/rpmdb.sqlite` | Parsed. The format rpm 4.16 and later use, so the current Red Hat, Fedora and Amazon Linux families. |
| rpm, ndb | `var/lib/rpm/Packages.db`, `usr/lib/sysimage/rpm/Packages.db` | Parsed. The format the SUSE family uses. |
| rpm, Berkeley DB | `var/lib/rpm/Packages`, `usr/lib/sysimage/rpm/Packages` | Parsed on Linux agents. The format rpm used before 4.16, so Red Hat and CentOS 7, Amazon Linux 2. A Berkeley DB file left next to a sqlite or ndb database is ignored. The file is read by libdb in a child process with a 30 second limit and a memory limit, and when the agent runs as root the child drops to the `nobody` account first (no supplementary groups, no new privileges, no core file), so the agent's own account and its files are out of reach of what parses the bytes of an image. A damaged file, one that ends in the middle, or one that is neither sqlite nor ndb where those are read, is reported with a warning and costs only that database. A failure that says nothing about the file (the read timed out, no process could be started, the child was killed, the account cannot read the copy, the module was stopped) is not stored: the image keeps what it had and is read again by the next scan. When that happens to the same image for three scans in a row, whatever the reason, the module stops trying, in one of two ways, with one warning that says which. A read that ran past its 30 second limit (a file that hangs libdb does so every time, so it is a property of the image) is recorded as unreadable: that result is stored like a damaged file with the image's digest, so it stays until the image changes, and later scans and restarts do not try it again. Any other cause (no process or temporary file, a child ended from outside, a missing `nobody` account, an account that cannot read the copy) is a property of the host, which can be fixed: the image is only left alone for the life of the agent process, nothing is stored for it, what an earlier scan stored stays, and its layers are not fetched or exported again. A restart of the agent, or a change of its configuration (which builds the module again), reads the image again. The count towards three is kept in memory only. A shutdown that cuts a read short does not count. When the cause was the host rather than the image (no `nobody` account, an agent without the capability to change user, no room in the temporary directory), fix the host and restart the agent: the image is read again. After 3 timeouts the database is recorded as unreadable for that image; to read it again before the image changes, stop the agent, delete `queue/container_images/db/container_images.db` and start it again. On other platforms it is recognized, not parsed, and reported. |
| pacman | `var/lib/pacman/local/` | Recognized, not parsed yet. |
| portage | `var/db/pkg/` | Recognized, not parsed yet. |
| xbps | `var/db/xbps/` | Recognized, not parsed yet. |
| swupd | `usr/share/clear/bundles/` | Recognized, not parsed yet. |

The rpm database format is taken from the content of the database, not from where it was found, so both formats are read at either location.

The rpm sqlite database is read from the database file alone. An image whose database still holds uncommitted write-ahead log entries is inventoried as of its last checkpoint, which is what a committed image carries.

Package versions are stored the way the distribution expresses them, `version-release`, with the epoch kept as `epoch:version-release` whenever the package carries one.

An image whose package format is recognized but not parsed is still inventoried, with zero packages and one warning:

```sql
wazuh-modulesd:container_images: WARNING: NOT IMPLEMENTED: image at '/var/tmp/images/archlinux.tar' uses the package format(s) pacman, which are recognized but not supported yet. Reporting zero packages.
```

### Layer Compression

A layer blob is identified from its own first bytes rather than from the media type the image declares:

| Compression | Status |
|-------------|--------|
| gzip | Decompressed. |
| zstd | Decompressed. |
| none | Read as a plain tar. |
| xz, bzip2, lz4 | Recognized, not supported. The layer is skipped and reported. |

A layer using a compression that is recognized but not supported is skipped, and the image is inventoried with whatever its other layers hold. A remote reference is handled the same way and names the layer by its digest:

```sql
wazuh-modulesd:container_images: WARNING: NOT IMPLEMENTED: layer 'blobs/sha256/<digest>' of '/var/tmp/images/myapp.tar' is xz compressed, which is recognized but not supported yet. Skipping it.
```

```sql
wazuh-modulesd:container_images: WARNING: NOT IMPLEMENTED: layer 'sha256:<digest>' of 'ghcr.io/owner/app:1.0' is xz compressed, which is recognized but not supported yet. Skipping it.
```

---

## Configuration Validation

### Validation Rules

The Container Images module validates configuration at startup:

1. `enabled` must be `yes` or `no`.
2. `scan_on_start` must be `yes` or `no`.
3. `interval` must be a positive time value.

### Error Handling

An invalid module setting, meaning `enabled`, `scan_on_start` or `interval`, causes a configuration error and rejects the module block.

Anything wrong with a single entry inside `<references>` costs that entry only: it is logged with a warning and ignored, and the remaining references are still configured. This covers an entry name that is not one of the three types, and an entry whose value is empty. Unknown elements directly inside `<images>` are also logged with a warning and ignored.

The same holds inside `<registry_auth>`: an entry naming no host, an entry whose host is not a bare host name (it carries a scheme, a path or whitespace), an entry naming no keystore key, and an unrecognised element are each reported and skipped, and the rest of the block is still applied. A second entry for a host already configured is reported and ignored, and the first is used, whatever tags either one uses. The host is read in lower case before any rule below looks at it. For an Amazon ECR entry the rules are:

1. `access_key_id_keystore_key` and `secret_access_key_keystore_key` must both be present and non-empty, as `user_keystore_key` and `passkey_keystore_key` must both be for any other registry.
2. `region`, when present, must look like an AWS region (`us-east-1`): two letters, one or more lower-case words, one or two digits.
3. The host must be a private ECR registry, `<12 digit account>.dkr.ecr.<region>.amazonaws.com` or its `.amazonaws.com.cn` form, the shape the module reads. Any other host under `amazonaws.com`, an S3 or a FIPS one for instance, is reported and skipped.
4. The AWS elements and `user_keystore_key` or `passkey_keystore_key` cannot be used in the same entry, and an Amazon host cannot use the user and passkey elements. An Amazon host is checked for the AWS elements first, so the first warning names them.
5. `public.ecr.aws` takes no credential, so any entry for it is reported and skipped, whatever it holds. An entry for another Amazon host that is not a private ECR registry is reported and skipped as well.

A reference entry is skipped rather than rejected because rejecting it invalidates the whole module configuration, which stops `wazuh-modulesd` from starting; since the control script tests every daemon's configuration before starting any of them, a single empty entry would otherwise leave the agent with no daemon running.

---

## Platform Notes

- The module is configured only on agents.
- Images are read from disk, through saved archives and OCI image layout directories, and from GitHub Container Registry and Amazon ECR through `<ref>`. No container engine and no AWS command line tool is involved.
- Remote references are not supported on Windows agents.
- Layers are streamed, gzip-compressed, zstd-compressed or plain, so no image is extracted to disk and the image filesystem is never reconstructed.
- No existing module configuration options are changed by this block.
