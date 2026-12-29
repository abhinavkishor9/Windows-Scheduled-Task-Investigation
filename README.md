# Windows Scheduled Task Investigation
## Overview

This lab investigates Windows Scheduled Tasks as a potential persistence mechanism.

The investigation examines scheduled task configuration, execution actions, arguments, triggers, security principals, task settings, event telemetry, and process creation evidence.

A controlled scheduled task was created to launch Notepad. Its execution was correlated with Sysmon Event ID 1, and the test task was subsequently removed.

The investigation also identified an action-extraction defect that caused a potentially relevant pre-existing task to be missed by the initial review filter.

## Objectives

- Enumerate scheduled tasks on the Windows endpoint.
- Examine task actions, arguments, triggers, and principals.
- Review task execution information and settings.
- Identify tasks requiring additional investigation.
- Examine Task Scheduler and Security event logging.
- Correlate task execution with Sysmon process creation telemetry.
- Perform a controlled scheduled task execution test.
- Verify cleanup of the controlled task.
- Preserve evidence and generate SHA256 hashes.

## Environment

| Component | Details |
|---|---|
| Operating System | Windows 11 Pro |
| Build | 26300 |
| PowerShell | 7.7.1 |
| Sysmon Service | Sysmon64 |
| Wazuh Agent Service | WazuhSvc |
| Defender Service | WinDefend |
| Workspace | `C:\EPP-EDR-Labs\Step03-Lab06` |

## Investigation Window

| Field | Value |
|---|---|
| Date | 29 December 2026 |
| Start Time | 07:59:06 |
| End Time | 08:22:18 |
| Duration | 00:23:12 |

## Key Findings

### 1. Scheduled Task Enumeration

A total of 320 scheduled tasks were enumerated.

The collection included task inventory, execution information, actions, principals, triggers, and settings.

### 2. Pre-existing Task Requiring Review

The task `CompromiseLab-Persistence` was identified.

Observed properties:

- State: Ready
- Description: Controlled workstation compromise investigation
- Trigger: Logon
- Arguments: `-NoProfile -File C:\CompromisedWorkstationLab\payload.ps1`
- Last run: 28 December 2026 at 18:31:23
- Last result: `4294770688`

The task is relevant to the investigation, but its authorization and legitimacy were not established.

It remains an investigation lead, not a confirmed malicious task.

### 3. Task Action Extraction Defect

The initial extraction logic attempted to read `$Action.Execute`.

The executable is represented by the `<Command>` element in the scheduled task XML.

Consequently, the executable field was blank in the generated CSV. The initial review filter did not identify `CompromiseLab-Persistence`.

This demonstrated how an extraction defect can create a false negative during task review.

### 4. Event Logging Limitations

The Task Scheduler Operational channel was disabled.

Queries for relevant Task Scheduler event IDs returned no matching records.

Security event queries for IDs 4698, 4699, 4700, 4701, and 4702 also returned no matching records in the selected investigation window.

These empty results do not establish that no task activity occurred.

### 5. Controlled Task Execution

A controlled task named `LAB06_ScheduledTask_Test` was created to launch:

`C:\Windows\System32\notepad.exe`

The task was manually started.

Sysmon Event ID 1 captured the resulting Notepad process:

- Process: `notepad.exe`
- PID: 26492
- Integrity: Medium
- Parent process: `svchost.exe`
- Parent command: `C:\WINDOWS\system32\svchost.exe -k netsvcs -p -s Schedule`

The timestamp and parent-process context support correlation with the controlled Task Scheduler execution.

Sysmon Event ID 1 does not directly identify the scheduled task name.

### 6. Separate WMI-Launched PowerShell Activity

Recurring PowerShell execution launched by `WmiPrvSE.exe` was also visible in process telemetry.

The command referenced:

`C:\WMIPermanentEventLab\Payload\wmi-payload.ps1`

This is a separate investigation lead. The available evidence does not establish that this activity was launched by a scheduled task.

## Evidence Collection

The investigation generated 23 evidence files.

Collected evidence included:

- Endpoint baseline information.
- Security service status.
- Task Scheduler channel status.
- Scheduled task inventory.
- Task execution information.
- Task actions and principals.
- Task triggers and settings.
- Task Scheduler event queries.
- Security event queries.
- Sysmon process creation events.
- Controlled task XML.
- Controlled task execution records.
- Cleanup verification.
- SHA256 evidence manifest.

## Limitations

- Task Scheduler Operational logging was disabled.
- Security task-event queries returned no matching records in the selected window.
- The initial action extraction logic did not correctly populate executable paths.
- The legitimacy of `CompromiseLab-Persistence` was not established.
- The WMI-launched PowerShell activity was not investigated in depth.
- Sysmon process telemetry does not independently identify the scheduled task name.

## Conclusion

This investigation demonstrated how Windows Scheduled Tasks can be examined through configuration analysis, execution metadata, event logging, and process telemetry.

It also highlighted the importance of validating collection scripts against original task XML.

The controlled Notepad test demonstrated process-level correlation between a manually started scheduled task and Sysmon Event ID 1.

The findings do not establish that the endpoint was compromised.
