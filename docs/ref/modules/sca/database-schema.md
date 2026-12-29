# Database Schema

The SCA module uses SQLite database to store policy metadata and check results. The database maintains the state of security configuration assessments and enables change detection between scans.

> **`db_status_field_dm`:** every table synchronized through DBSync also has the column `db_status_field_dm INTEGER DEFAULT 1` in the live database. DBSync adds it at start for change detection; it is internal and not part of the DDL shown here.

## Wazuh Common Schema (WCS)

The schema according to the Wazuh Common Schema (WCS) is available in `src/external/indexer-plugins` and is downloaded during the agent build process as part of external dependencies (`make deps`):

- `sca.json`

This schema defines the standardized format for SCA data that is sent to the Wazuh indexer.

---

## Tables

### Policy Table

```sql
CREATE TABLE IF NOT EXISTS sca_policy (
    id TEXT PRIMARY KEY,
    name TEXT,
    file TEXT,
    description TEXT,
    refs TEXT
);
```

This table stores data for each security policy used in the SCA module, including its unique ID, name, source file, description, and external references.

| Mandatory | Column        | Data Type | Description                                           | ECS Mapping | ECS Data Type |
| :-------: | ------------- | --------- | ----------------------------------------------------- | ----------- | ------------- |
|     ✔️    | `id`          | TEXT      | Unique identifier of the policy                      | policy.id   | keyword       |
|           | `name`        | TEXT      | Human-readable name of the policy                    | policy.name | keyword       |
|           | `file`        | TEXT      | The policy's `file` field (the policy file name the policy declares) | policy.file | keyword       |
|           | `description` | TEXT      | Description of the policy purpose and content        | policy.description | text    |
|           | `refs`        | TEXT      | The policy's `references`, as a JSON array            | policy.references | keyword  |

**Indexes:**
- Primary key on `id` for fast policy lookups

**Example Data:**
```sql
INSERT INTO sca_policy VALUES (
    'cis_debian10',
    'CIS Debian Linux 10 Benchmark v2.0.0',
    'cis_debian10.yml',
    'This document provides prescriptive guidance for establishing a secure configuration posture for Debian Linux 10.',
    '["https://www.cisecurity.org/cis-benchmarks/"]'
);
```

---

### Check Table

```sql
CREATE TABLE IF NOT EXISTS sca_check (
    checksum TEXT NOT NULL,
    id TEXT PRIMARY KEY,
    policy_id TEXT REFERENCES sca_policy(id),
    name TEXT,
    description TEXT,
    rationale TEXT,
    remediation TEXT,
    refs TEXT,
    result TEXT DEFAULT 'Not run',
    reason TEXT,
    condition TEXT,
    compliance TEXT,
    mitre TEXT,
    rules TEXT,
    regex_type TEXT DEFAULT 'pcre2',
    version INTEGER NOT NULL DEFAULT 1,
    sync INTEGER NOT NULL DEFAULT 0
);
```

This table stores individual checks associated with a policy. Each check includes metadata, logic conditions, rules to be evaluated, and tracking fields for results and compliance.

| Mandatory | Column        | Data Type | Description                                                               | ECS Mapping | ECS Data Type |
| :-------: | ------------- | --------- | ------------------------------------------------------------------------- | ----------- | ------------- |
|     ✔️    | `checksum`    | TEXT      | SHA1 of the check definition (id, policy, texts, references, condition, compliance, MITRE, rules, `regex_type`); the result is not part of it | checksum.hash.sha1 | keyword |
|     ✔️    | `id`          | TEXT      | Unique identifier of the check                                           | check.id    | keyword       |
|     ✔️    | `policy_id`   | TEXT      | Reference to the associated policy ID                                    | policy.id   | keyword       |
|           | `name`        | TEXT      | Short name summarizing the check                                         | check.name  | keyword       |
|           | `description` | TEXT      | Detailed explanation of what the check evaluates                         | check.description | text    |
|           | `rationale`   | TEXT      | Justification or reason behind the check                                 | check.rationale | text      |
|           | `remediation` | TEXT      | Instructions for correcting a failed check                               | check.remediation | text    |
|           | `refs`        | TEXT      | The check's `references`, as a JSON array                                | check.references | keyword  |
|           | `result`      | TEXT      | Current evaluation result (Passed, Failed, Not run, Not applicable)      | check.result | keyword      |
|           | `reason`      | TEXT      | Explanation for the check's result (see [Reading `reason`](architecture.md#reading-reason)) | check.reason | text         |
|           | `condition`   | TEXT      | How the results of the rules are combined (all, any, none)              | check.condition | keyword    |
|           | `compliance`  | TEXT      | JSON-serialized compliance object (see [Compliance format](#compliance-format)) | check.compliance.* | keyword |
|           | `mitre`       | TEXT      | JSON-serialized MITRE ATT&CK object (see [MITRE format](#mitre-format))         | check.mitre.*      | keyword |
|           | `rules`       | TEXT      | The check's rules, as a JSON array of rule strings                      | check.rules | text          |
|           | `regex_type`  | TEXT      | The check's `regex_type` field, stored but ignored: rules are always evaluated with PCRE2 | N/A         | N/A          |
|     ✔️    | `version`     | INTEGER   | Monotonic version for stateful synchronization                          | state.document_version | long |
|     ✔️    | `sync`        | INTEGER   | `1` when the check is within the synchronization limit (see [Document Limits](README.md#document-limits)) and is synchronized, `0` when it is kept local only | N/A         | N/A          |

**Indexes:**
- Primary key on `id` for fast check lookups
- `policy_id` references `sca_policy(id)`; there are no secondary indexes

**Result Values:**
- `Not run`: Check has not been evaluated yet (after it was added or its policy changed), or a rule could not be run (a command that timed out)
- `Passed`: Check passed successfully
- `Failed`: Check failed
- `Not applicable`: Check is not applicable to this system

#### Compliance format

The `compliance` column stores a JSON-serialized object that maps compliance framework keys to arrays of identifier strings. Only the following keys are allowed:

`cmmc`, `fedramp`, `gdpr`, `hipaa`, `iso_27001`, `nis2`, `nist_800_171`, `nist_800_53`, `pci_dss`, `tsc`

Unknown keys are rejected with a warning during policy parsing and excluded from the stored value.

#### MITRE format

The `mitre` column stores a JSON-serialized object that maps MITRE ATT&CK categories to their identifiers and names. The following keys are supported:

`tactic`, `technique`, `subtechnique`

Each key is an object with two parallel arrays, `id` and `name`, of equal length. The name at each position corresponds to the identifier at the same position. Names are taken from the MITRE ATT&CK catalog (https://attack.mitre.org/).

**Example Data:**
```sql
INSERT INTO sca_check (checksum, id, policy_id, name, description, rationale, remediation, refs, result, reason,
                       condition, compliance, mitre, rules, regex_type, version, sync)
VALUES (
    'f1e2d3c4b5a697887766554433221100aabbccdd',
    '5501',
    'cis_debian10',
    'Ensure permissions on /etc/ssh/sshd_config are configured',
    'The /etc/ssh/sshd_config file contains configuration specifications for sshd',
    'The /etc/ssh/sshd_config file needs to be protected from unauthorized changes',
    'Run: chmod og-rwx /etc/ssh/sshd_config',
    '["https://www.cisecurity.org"]',
    'Passed',
    NULL,
    'all',
    '{"pci_dss":["5.2.1"],"nist_800_53":["14.6"]}',
    '{"tactic":{"id":["TA0005"],"name":["Stealth"]},"technique":{"id":["T1548"],"name":["Abuse Elevation Control Mechanism"]}}',
    '["c:stat -L /etc/ssh/sshd_config -> r:Access:\\s*\\(0600"]',
    'pcre2',
    1,
    1
);
```

---

## Relationships

### Policy-Check Relationship
- **Type**: One-to-Many
- **Description**: Each policy contains multiple checks
- **Foreign Key**: `sca_check.policy_id` references `sca_policy.id`
- **Cascade**: The foreign key has no `ON DELETE CASCADE`. When a policy is removed from the configuration, the checks of that policy are removed, with their delete events, by the next policy synchronization in which every enabled policy loads

---

### Metadata Table

```sql
CREATE TABLE IF NOT EXISTS sca_metadata (
    key TEXT PRIMARY KEY,
    value INTEGER
);
```

This table stores module-level metadata for tracking operational state, such as the last integrity check timestamp.

| Mandatory | Column  | Data Type | Description                                     |
| :-------: | ------- | --------- | ----------------------------------------------- |
|     ✔️    | `key`   | TEXT      | Unique identifier for the metadata entry        |
|           | `value` | INTEGER   | Numeric value associated with the key           |

**Current Keys:**
- `last_integrity_check`: Unix timestamp (seconds since epoch) of the last integrity check
- `first_sync_completed`: Unix timestamp (seconds since epoch) of the first completed synchronization with the manager, rewritten after a resync caused by an agent ID change
- `first_scan_completed`: `1` once SCA has completed a full scan; absent while a first scan is still pending
- `synced_agent_id`: Agent ID under which the manager holds this module's data; when the agent's current ID differs (for example, after re-enrolling), SCA resends a full snapshot

**Example Data:**
```sql
INSERT INTO sca_metadata VALUES ('last_integrity_check', 1733316000);
```

---

## State Management

### Change Detection
The database enables change detection by:
1. Storing previous check results
2. Comparing new scan results with stored state
3. Generating appropriate events (create, update, delete)
4. Tracking result transitions (e.g., Passed → Failed)

### Result Persistence
- Results persist across agent restarts
- Database acts as source of truth for check states
- Enables historical tracking of compliance status
