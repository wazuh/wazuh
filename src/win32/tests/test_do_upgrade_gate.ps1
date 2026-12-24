# Copyright (C) Wazuh Inc.
#
# This program is free software; you can redistribute it
# and/or modify it under the terms of the GNU General Public
# License (version 2) as published by the FSF - Free Software
# Foundation.

# Drives the TLS gate of do_upgrade.ps1: the <ssl> resolution and the verdict for each
# <verification_mode>, from where the script reads <ssl> up to where it installs a delivered CA.
# That block is cut out of the real script and run against a throwaway install directory, with
# stubs for the config reader, the trust store probe and abort_upgrade, so no manager, MSI or
# Windows host is needed. The trust store probe itself, probe_server_verified(), is cut out the
# same way and driven with a stubbed Invoke-WebRequest, together with probe_server(), which tells it
# whether a handshake without verification works on this host. agent_runs_current_ssl() is driven
# with a stubbed Get-Process and file_changed_utc(), and abort_upgrade() with a stubbed
# agent_runs_current_ssl() and Restart-Service; the compiled type file_changed_utc() reads the
# NTFS change time with is only compiled here, since it needs Windows. Runs on any PowerShell 7
# (pwsh), Linux included.
#
#   pwsh -NoProfile -File test_do_upgrade_gate.ps1

$target = Join-Path $PSScriptRoot "../do_upgrade.ps1"
$source = Get-Content -Raw $target
$start = $source.IndexOf('$ssl_verification_mode = get_conf_value "agent" "ssl" "verification_mode"')
$end = $source.IndexOf('# Installed only past the last gate that can abort')
if ($start -lt 0 -or $end -le $start) {
    Write-Output "FAIL - the gate block was not found in $target"
    exit 1
}
$gate = $source.Substring($start, $end - $start)

$script:checks = 0
$script:failures = 0

# $mode and $ca are what get_conf_value answers for <verification_mode> and
# <certificate_authorities> ($null: absent). $anchor and $marker create certs\root-ca.pem and
# certs\.anchor-committed. $probe is what the trust store probe answers. The case passes when the
# gate aborts (or not) as $abort says, the log matches $pattern and, with $no_probe, the store
# was never probed. $endpoint is the prefix the agent dials ("": none) and $agent what
# agent_runs_current_ssl answers.
function Test-Gate($name, $mode, $ca, $anchor, $marker, $probe, $abort, $pattern, $no_probe, $endpoint = 'wazuh-manager', $agent = 'yes') {
    $root = Join-Path ([IO.Path]::GetTempPath()) ([guid]::NewGuid().ToString())
    New-Item -ItemType Directory -Path (Join-Path $root "upgrade"), (Join-Path $root "certs") | Out-Null
    if ($anchor) { Set-Content -Path (Join-Path $root "certs/root-ca.pem") -Value "anchor" }
    if ($marker) { Set-Content -Path (Join-Path $root "certs/.anchor-committed") -Value "" }

    $global:stub_mode = $mode
    $global:stub_ca = $ca
    $global:stub_probe = $probe
    $global:stub_probed = $false
    $global:stub_agent = $agent
    $block = [ScriptBlock]::Create(@"
function get_conf_value(`$block, `$sub, `$tag) {
    if (`$tag -eq 'verification_mode') { return `$global:stub_mode }
    return `$global:stub_ca
}
function abort_upgrade(`$code) {
    write-output "ABORT `$code" >> .\upgrade\upgrade.log
    throw 'gate-aborted'
}
function probe_server_verified {
    `$global:stub_probed = `$true
    return `$global:stub_probe
}
function agent_runs_current_ssl {
    return `$global:stub_agent
}
`$wazuhDir = '$root\'
`$normalizedWazuhDir = '$root'
`$default_ca_file = Join-Path `$wazuhDir 'certs\root-ca.pem'
`$ca_validated = `$false
`$server_address = '192.0.2.10'
`$server_port = '1517'
`$server_endpoint = '$endpoint'
$gate
"@)

    Push-Location $root
    $aborted = $false
    try {
        & $block
    } catch {
        if ($_.Exception.Message -ne 'gate-aborted') { throw }
        $aborted = $true
    }
    $log = ""
    if (Test-Path "./upgrade/upgrade.log") { $log = Get-Content -Raw "./upgrade/upgrade.log" }
    Pop-Location
    Remove-Item -Recurse -Force $root

    $script:checks++
    if ($aborted -eq $abort -and $log -match $pattern -and -not ($no_probe -and $global:stub_probed)) {
        Write-Output "ok   - $name"
    } else {
        $script:failures++
        Write-Output "FAIL - $name"
        Write-Output "--- aborted: $aborted, store probed: $($global:stub_probed), log ---"
        Write-Output $log
        Write-Output "---"
    }
}

# An unset <verification_mode> resolves as the agent resolves it: 'full' with an anchor, 'none'
# without one, and a refusal to start (4125) when the marker says the agent held an anchor.
Test-Gate "unset, no anchor: proceeds under 'none'" $null $null $false $false "not_verified" $false "resolves to 'none' and runs unverified; proceeding" $true
Test-Gate "unset, no anchor: the hint names --certs-only" $null $null $false $false "not_verified" $false "mint a token on the master \(wazuh-manager-authd --create-enrollment-token --address 192\.0\.2\.10 --port 1517 --prefix wazuh-manager --no-credential\).*wazuh-agent-auth\.exe --token-file <file> --certs-only from [^ ]*[^\\] and start the agent" $true
Test-Gate "unset, no anchor, unprefixed endpoint: the token keeps it unprefixed" $null $null $false $false "not_verified" $false "--address 192\.0\.2\.10 --port 1517 --prefix / --no-credential" $true ""
Test-Gate "unset, marker but no anchor: aborts" $null $null $false $true "verified" $true "is unset and no trust anchor is present .* shows this agent held one" $true
Test-Gate "unset, marker but no anchor: the no-anchor line says the agent would refuse to start" $null $null $false $true "verified" $true "No trust anchor is present at [^;]*; [^ ]*\.anchor-committed shows this agent held one, so with no <ssl><verification_mode> the upgraded agent refuses to start instead of running unverified" $true
Test-Gate "unset, marker but no anchor: no line promises an unverified agent" $null $null $false $true "verified" $true "^(?![\s\S]*will run unverified)" $true
Test-Gate "unset with a CA, marker but no anchor: the no-anchor line does not say the agent refuses to start" $null "C:\missing\ca.pem" $false $true "verified" $true "No trust anchor is present at [^;]*; the upgraded agent will run unverified unless" $true
Test-Gate "unset, anchor: 'full', the store is not probed" $null $null $true $false "not_verified" $false "A trust anchor will be in place" $true
Test-Gate "unset, marker and anchor: no abort" $null $null $true $true "not_verified" $false "A trust anchor will be in place" $true
Test-Gate "unset, <certificate_authorities> missing: 'certificate', aborts" $null "C:\missing\ca.pem" $false $false "verified" $true "'certificate' but <certificate_authorities> \('C:\\missing\\ca\.pem'\) is missing or unreadable" $true

# 'full' and 'certificate' use the anchor when no <certificate_authorities> is configured.
Test-Gate "explicit full, no CA, anchor: proceeds" "full" $null $true $false "not_verified" $false "A trust anchor will be in place" $true
Test-Gate "explicit certificate, no CA, anchor: proceeds" "certificate" $null $true $false "not_verified" $false "A trust anchor will be in place" $true
Test-Gate "explicit full, no CA, no anchor: aborts" "full" $null $false $false "verified" $true "'full' but no <certificate_authorities> is configured and no trust anchor is present" $true
Test-Gate "explicit full, CA missing: aborts even with an anchor" "full" "C:\missing\ca.pem" $true $false "verified" $true "'full' but <certificate_authorities> \('C:\\missing\\ca\.pem'\) is missing or unreadable" $true

# An explicit 'system' aborts only when the store was checked and does not verify the manager.
Test-Gate "explicit system, verified: proceeds" "system" $null $false $false "verified" $false "already verifies the manager's certificate" $false
Test-Gate "explicit system, not verified, no anchor: aborts" "system" $null $false $false "not_verified" $true "explicitly 'system' but the system trust store does not verify the manager's certificate at 192\.0\.2\.10:1517.*Import the manager's CA" $false
# Proceeding on a store that could not be checked rests on the running agent: it must run the
# <ssl> the upgraded one will read.
Test-Gate "explicit system, could not be checked, no anchor: proceeds" "system" $null $false $false "unknown" $false "explicitly 'system' and the system trust store could not be checked against the manager's certificate at 192\.0\.2\.10:1517 from this host.*The running agent started after ossec\.conf last changed.*proceeding" $false
Test-Gate "explicit system, could not be checked, no anchor, ossec.conf changed since the agent started: aborts" "system" $null $false $false "unknown" $true "no trust anchor is present at [^,]*, and ossec\.conf changed after the running agent started.*Restart the agent so it reads ossec\.conf.*See the 'No trust anchor' line above" $false 'wazuh-manager' 'changed'
Test-Gate "explicit system, could not be checked, no anchor, change time unreadable: aborts" "system" $null $false $false "unknown" $true "could not tell whether ossec\.conf changed after the running agent started.*Interrupting upgrade\.\s+ABORT 2" $false 'wazuh-manager' 'unknown'
Test-Gate "explicit system, could not be checked, no anchor, no running agent: aborts" "system" $null $false $false "unknown" $true "and no running wazuh-agent process was found[^\r\n]*Interrupting upgrade\.\s+ABORT 2" $false 'wazuh-manager' 'not_running'
Test-Gate "explicit system, could not be checked, anchor, ossec.conf changed: the anchor decides" "system" $null $true $false "unknown" $false "could not be checked against the manager's certificate at 192\.0\.2\.10:1517, but a trust anchor is present" $false 'wazuh-manager' 'changed'
Test-Gate "explicit system, verified, ossec.conf changed: the store decides" "system" $null $false $false "verified" $false "already verifies the manager's certificate" $false 'wazuh-manager' 'changed'
Test-Gate "explicit system, not verified, anchor: proceeds on the anchor" "system" $null $true $false "not_verified" $false "does not verify the manager's certificate at 192\.0\.2\.10:1517, but a trust anchor is present" $false
Test-Gate "explicit system, could not be checked, anchor: proceeds on the anchor" "system" $null $true $false "unknown" $false "could not be checked against the manager's certificate at 192\.0\.2\.10:1517, but a trust anchor is present" $false
Test-Gate "explicit system with a CA: aborts before probing" "system" "C:\ca.pem" $false $false "verified" $true "is 'system' but <certificate_authorities> \('C:\\ca\.pem'\) is also set" $true

# Explicit 'none' is what the operator asked for, marker or not; malformed modes abort.
Test-Gate "explicit none, marker but no anchor: proceeds" "none" $null $false $true "verified" $false "No trust anchor is present" $true
Test-Gate "empty mode: aborts" "" $null $true $false "verified" $true "is present but empty" $true
Test-Gate "unknown mode: aborts" "Full" $null $true $false "verified" $true "'Full', which is not a value this agent recognizes" $true

# probe_server_verified(): how each failure of the verifying request is classified.
$start = $source.IndexOf('function probe_server_verified(')
$end = $source.IndexOf('# Defaults for the components an <endpoint> value leaves out')
if ($start -lt 0 -or $end -le $start) {
    Write-Output "FAIL - probe_server_verified() was not found in $target"
    exit 1
}
$probe_fn = $source.Substring($start, $end - $start)

# $failure is what the stubbed Invoke-WebRequest throws: $null (it answers), a WebExceptionStatus
# name, or "other" for an exception that is not a WebException. $handshake_ok is what
# probe_server() left behind and $no_iwr hides Invoke-WebRequest, as on PowerShell 2.0. The case
# passes when the function returns $expected and the log matches $pattern.
function Test-Verify($name, $failure, $handshake_ok, $no_iwr, $expected, $pattern, $endpoint = 'wazuh-manager') {
    $root = Join-Path ([IO.Path]::GetTempPath()) ([guid]::NewGuid().ToString())
    New-Item -ItemType Directory -Path (Join-Path $root "upgrade") | Out-Null

    $global:stub_failure = $failure
    $global:stub_no_iwr = $no_iwr
    $global:stub_uri = $null
    $block = [ScriptBlock]::Create(@"
function Get-Command(`$name) {
    if (`$global:stub_no_iwr) { return `$null }
    return `$true
}
function Invoke-WebRequest(`$Uri, [switch]`$UseBasicParsing, `$TimeoutSec) {
    `$global:stub_uri = `$Uri
    if (`$null -eq `$global:stub_failure) { return 'ok' }
    if (`$global:stub_failure -eq 'other') { throw [System.Net.Http.HttpRequestException]::new('stubbed') }
    throw [System.Net.WebException]::new('stubbed', [System.Net.WebExceptionStatus]::`$(`$global:stub_failure))
}
`$script:probe_handshake_ok = `$$handshake_ok
$probe_fn
probe_server_verified '192.0.2.10' '1517' '$endpoint'
"@)

    Push-Location $root
    $verdict = & $block
    $log = ""
    if (Test-Path "./upgrade/upgrade.log") { $log = Get-Content -Raw "./upgrade/upgrade.log" }
    Pop-Location
    Remove-Item -Recurse -Force $root

    $script:checks++
    if ($verdict -eq $expected -and $log -match $pattern) {
        Write-Output "ok   - $name"
    } else {
        $script:failures++
        Write-Output "FAIL - $name"
        Write-Output "--- returned: $verdict, uri: $($global:stub_uri), log ---"
        Write-Output $log
        Write-Output "---"
    }
}

Test-Verify "answers: verified" $null $false $false "verified" "^$"
Test-Verify "HTTP error status: verified (the handshake already passed)" "ProtocolError" $false $false "verified" "^$"
Test-Verify "TrustFailure: not verified" "TrustFailure" $false $false "not_verified" "does not validate against the system trust store"
Test-Verify "handshake failure after an unverified one worked: not verified" "SecureChannelFailure" $true $false "not_verified" "works without verification but not with it"
Test-Verify "handshake failure and no unverified one: unknown" "SecureChannelFailure" $false $false "unknown" "not possible: the HTTPS request failed before any verdict"
Test-Verify "no answer: unknown" "Timeout" $true $false "unknown" "not possible: the HTTPS request failed before any verdict"
Test-Verify "not a WebException: unknown" "other" $true $false "unknown" "not possible: the HTTPS request failed before any verdict on the certificate \(HttpRequestException"
Test-Verify "no Invoke-WebRequest: unknown" $null $false $true "unknown" "Invoke-WebRequest is not available"

# probe_server() then probe_server_verified(), as the script runs them: whether a handshake
# without verification worked decides what a failed verified one means.
$start = $source.IndexOf('function probe_server(')
$end = $source.IndexOf('# Same target as probe_server(), but with the OS')
if ($start -lt 0 -or $end -le $start) {
    Write-Output "FAIL - probe_server() was not found in $target"
    exit 1
}
$probe_server_fn = $source.Substring($start, $end - $start)
if (-not ([System.Management.Automation.PSTypeName]'WazuhProbeTrust').Type) {
    Add-Type -TypeDefinition 'public static class WazuhProbeTrust { public static System.Net.Security.RemoteCertificateValidationCallback Always = null; }'
}

# $server_failure and $verify_failure are what the stubbed Invoke-WebRequest throws on the
# unverified and on the verified request ($null: it answers). probe_tcp answers $true. The case
# passes when probe_server() leaves $flag in $script:probe_handshake_ok and the verified check
# returns $expected.
function Test-Handshake($name, $server_failure, $verify_failure, $flag, $expected) {
    $root = Join-Path ([IO.Path]::GetTempPath()) ([guid]::NewGuid().ToString())
    New-Item -ItemType Directory -Path (Join-Path $root "upgrade") | Out-Null

    $global:stub_failures = [System.Collections.Generic.Queue[object]]::new()
    $global:stub_failures.Enqueue($server_failure)
    $global:stub_failures.Enqueue($verify_failure)
    $block = [ScriptBlock]::Create(@"
function Get-Command(`$name) { return `$true }
function probe_tcp(`$server, `$port) { return `$true }
function Invoke-WebRequest(`$Uri, [switch]`$UseBasicParsing, `$TimeoutSec, [switch]`$DisableKeepAlive) {
    `$failure = `$global:stub_failures.Dequeue()
    if (`$null -eq `$failure) { return [pscustomobject]@{ StatusCode = 200 } }
    throw [System.Net.WebException]::new('stubbed', [System.Net.WebExceptionStatus]::`$failure)
}
`$script:probe_handshake_ok = `$false
$probe_server_fn
$probe_fn
`$null = probe_server '192.0.2.10' '1517' 'wazuh-manager'
`$script:probe_handshake_ok
probe_server_verified '192.0.2.10' '1517' 'wazuh-manager'
"@)

    Push-Location $root
    $flag_left, $verdict = & $block
    Pop-Location
    Remove-Item -Recurse -Force $root

    $script:checks++
    if ($flag_left -eq $flag -and $verdict -eq $expected) {
        Write-Output "ok   - $name"
    } else {
        $script:failures++
        Write-Output "FAIL - $name"
        Write-Output "--- probe_handshake_ok: $flag_left, verdict: $verdict ---"
    }
}

Test-Handshake "unverified handshake works, verified one fails: not verified" $null "SecureChannelFailure" $true "not_verified"
Test-Handshake "no handshake at all (TCP fallback): unknown" "SecureChannelFailure" "SecureChannelFailure" $false "unknown"
Test-Handshake "unverified handshake works, verified one answers: verified" $null $null $true "verified"

# agent_runs_current_ssl(): the running agent against the time ossec.conf was last written.
$start = $source.IndexOf('function agent_runs_current_ssl')
$end = $source.IndexOf('# Write the upgrade result, remove upgrade files')
if ($start -lt 0 -or $end -le $start) {
    Write-Output "FAIL - agent_runs_current_ssl() was not found in $target"
    exit 1
}
$agent_fn = $source.Substring($start, $end - $start)

# $starts holds the start time of each wazuh-agent process the stubbed Get-Process returns, in
# minutes from the time ossec.conf last changed ("none": a process whose start time cannot be
# read); $readable says whether file_changed_utc() can tell that time, and $dir is the
# installation directory.
function Test-Agent($name, $starts, $readable, $expected, $dir = [IO.Path]::GetTempPath()) {
    $changed = [datetime]::new(2026, 1, 1, 12, 0, 0, [DateTimeKind]::Utc)
    $global:stub_changed = $null
    if ($readable) { $global:stub_changed = $changed }
    $global:stub_procs = @(foreach ($start in $starts) {
        if ($start -eq 'none') { [pscustomobject]@{ StartTime = $null } }
        else { [pscustomobject]@{ StartTime = $changed.AddMinutes($start).ToLocalTime() } }
    })
    $block = [ScriptBlock]::Create(@"
function Get-Process(`$Name, `$ErrorAction) { return `$global:stub_procs }
function file_changed_utc(`$path) { return `$global:stub_changed }
`$wazuhDir = '$dir'
$agent_fn
agent_runs_current_ssl
"@)
    $answer = & $block

    $script:checks++
    if ($answer -eq $expected) {
        Write-Output "ok   - $name"
    } else {
        $script:failures++
        Write-Output "FAIL - $name"
        Write-Output "--- returned: $answer ---"
    }
}

Test-Agent "agent started after ossec.conf last changed: yes" @(5) $true "yes"
Test-Agent "ossec.conf changed after the agent started: changed" @(-5) $true "changed"
Test-Agent "one of two processes started before the change: changed" @(5, -5) $true "changed"
Test-Agent "no wazuh-agent process: not_running" @() $true "not_running"
Test-Agent "a start time that cannot be read: unknown" @('none') $true "unknown"
Test-Agent "the time ossec.conf changed cannot be read: unknown" @(5) $false "unknown"
Test-Agent "no installation directory: unknown" @(5) $true "unknown" ""

# abort_upgrade(): the service is restarted to report the result only when the agent runs the
# ossec.conf on disk, or does not run.
$start = $source.IndexOf('function abort_upgrade(')
$end = $source.IndexOf('function get_wazuh_installation_directory')
if ($start -lt 0 -or $end -le $start) {
    Write-Output "FAIL - abort_upgrade() was not found in $target"
    exit 1
}
$abort_fn = $source.Substring($start, $end - $start).Replace('exit 1', "throw 'aborted'")

# $agent is what the stubbed agent_runs_current_ssl answers ("throws": it fails). The case passes
# when the service is restarted as $restart says, the result is written and the log matches
# $pattern.
function Test-Abort($name, $agent, $restart, $pattern) {
    $root = Join-Path ([IO.Path]::GetTempPath()) ([guid]::NewGuid().ToString())
    New-Item -ItemType Directory -Path (Join-Path $root "upgrade") | Out-Null

    $global:stub_agent = $agent
    $global:stub_restarted = $false
    $block = [ScriptBlock]::Create(@"
function remove_upgrade_files { }
function Restart-Service(`$Name, [switch]`$Force, `$ErrorAction) { `$global:stub_restarted = `$true }
function agent_runs_current_ssl {
    if (`$global:stub_agent -eq 'throws') { throw 'stubbed' }
    return `$global:stub_agent
}
$abort_fn
abort_upgrade "2"
"@)

    Push-Location $root
    $aborted = $false
    try {
        & $block
    } catch {
        if ($_.Exception.Message -ne 'aborted') { throw }
        $aborted = $true
    }
    $result = ""
    if (Test-Path "./upgrade/upgrade_result") { $result = (Get-Content -Raw "./upgrade/upgrade_result").Trim() }
    $log = ""
    if (Test-Path "./upgrade/upgrade.log") { $log = Get-Content -Raw "./upgrade/upgrade.log" }
    Pop-Location
    Remove-Item -Recurse -Force $root

    $script:checks++
    if ($aborted -and $result -eq "2" -and $global:stub_restarted -eq $restart -and $log -match $pattern) {
        Write-Output "ok   - $name"
    } else {
        $script:failures++
        Write-Output "FAIL - $name"
        Write-Output "--- aborted: $aborted, result: $result, restarted: $($global:stub_restarted), log ---"
        Write-Output $log
        Write-Output "---"
    }
}

Test-Abort "abort, the agent runs the ossec.conf on disk: restarted" "yes" $true "^$"
Test-Abort "abort, no running agent: started" "not_running" $true "^$"
Test-Abort "abort, ossec.conf changed since the agent started: not restarted" "changed" $false "The agent is not restarted, since ossec\.conf changed after it started and a restart would load it; the result is reported when it next starts\."
Test-Abort "abort, change time unreadable: not restarted" "unknown" $false "not restarted, since the installer could not tell whether ossec\.conf changed after it started"
Test-Abort "abort, the check itself fails: not restarted" "throws" $false "not restarted, since the installer could not tell"

# file_changed_utc(): the later of the last write time and the NTFS change time, which only Windows
# can read. Here the compiled type must build, and a host without the call gives $null and logs
# why.
$start = $source.IndexOf('function file_changed_utc(')
$end = $source.IndexOf('# Whether the running agent runs the <ssl> that ossec.conf holds now.', $start)
$changed_fn = $source.Substring($start, $end - $start)
$type_start = $changed_fn.IndexOf('Add-Type @"') + 'Add-Type @"'.Length
$type_end = $changed_fn.IndexOf('"@', $type_start)
$script:checks++
try {
    Add-Type -TypeDefinition $changed_fn.Substring($type_start, $type_end - $type_start)
    Write-Output "ok   - the change time reader compiles"
} catch {
    $script:failures++
    Write-Output "FAIL - the change time reader compiles"
    Write-Output $_.Exception.Message
}
$root = Join-Path ([IO.Path]::GetTempPath()) ([guid]::NewGuid().ToString())
New-Item -ItemType Directory -Path (Join-Path $root "upgrade") | Out-Null
$file = Join-Path $root "ossec.conf"
Set-Content -Path $file -Value "<ossec_config/>"
$block = [ScriptBlock]::Create(@"
$changed_fn
file_changed_utc '$file'
file_changed_utc '$file.missing'
"@)
Push-Location $root
$answers = @(& $block)
$log = ""
if (Test-Path "./upgrade/upgrade.log") { $log = Get-Content -Raw "./upgrade/upgrade.log" }
Pop-Location
Remove-Item -Recurse -Force $root
$script:checks++
$on_windows = [Environment]::OSVersion.Platform -eq [PlatformID]::Win32NT
$first_ok = if ($on_windows) { $answers[0] -is [datetime] } else { $null -eq $answers[0] }
if ($answers.Count -eq 2 -and $first_ok -and $null -eq $answers[1]) {
    Write-Output "ok   - file_changed_utc: a time on Windows, `$null without the call or the file"
} else {
    $script:failures++
    Write-Output "FAIL - file_changed_utc: a time on Windows, `$null without the call or the file"
    Write-Output "--- returned: $($answers -join ', ') ---"
}
$script:checks++
$log_ok = if ($on_windows) { $log -eq "" } else { $log -match "Could not read when [^ ]*ossec\.conf last changed: " }
if ($log_ok) {
    Write-Output "ok   - file_changed_utc: logs why the change time could not be read"
} else {
    $script:failures++
    Write-Output "FAIL - file_changed_utc: logs why the change time could not be read"
    Write-Output "--- log ---"
    Write-Output $log
    Write-Output "---"
}

Write-Output ""
Write-Output "$($script:checks) checks, $($script:failures) failed"
if ($script:failures -ne 0) { exit 1 }
exit 0
