# 009_partial_mirror_requests_resync

Same setup as `008_diff_reconciles_empty_mirror`: agent `004`'s document is seeded straight into
the index through `pre_existing_data.json`, so the local mirror never holds it, and agent `004`
then runs two `integrity_check_global` sessions. The difference is `wazuh_db` in `config.json`: the
test tool's wazuh-db stub answers that `sys_groups` of agent `004` holds `preseeded` and `sudo`,
which the mirror lacks.

`result.json` expects the index unchanged after both sessions: the index sync runs, but it does not
delete the documents of items wazuh-db still has. The first session only records the missing items
(they may still be on their way); the second finds them still missing and asks the agent for a full
resync (the request itself leaves through remoted's queue, which this tool does not provide).
