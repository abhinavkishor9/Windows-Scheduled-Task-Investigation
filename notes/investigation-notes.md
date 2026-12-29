# Investigation Notes – Windows Scheduled Task Investigation

## 1. Investigation Details

| Field | Details |
|---|---|
| Lab | Step03 Lab06 |
| Date | 29 December 2026 |
| Operating System | Windows 11 Pro |
| Build | 26300 |
| PowerShell | 7.7.1 |
| Workspace | `C:\EPP-EDR-Labs\Step03-Lab06` |
| Start Time | 07:59:06 |
| End Time | 08:22:18 |
| Duration | 00:23:12 |

## 2. Investigation Scope

The investigation focused on Windows Scheduled Tasks as a potential persistence mechanism.

The following areas were examined:

- Scheduled task enumeration.
- Task execution information.
- Actions and arguments.
- Execution principals.
- Trigger configuration.
- Task settings.
- Task Scheduler Operational logging.
- Security event logging.
- Sysmon process creation telemetry.
- Controlled task execution.
- Evidence integrity.

Pre-existing tasks were not modified or removed.

## 3. Endpoint Baseline

The following services were observed running:

- Sysmon64
- WazuhSvc
- WinDefend

Event-log baseline observations:

| Log | Observation |
|---|---|
| Task Scheduler Operational | Disabled |
| Security | Enabled; 2,655 records at baseline |
| Sysmon Operational | Enabled; 51,897 records at baseline |

The disabled Task Scheduler Operational channel limited historical task activity analysis.

## 4. Scheduled Task Enumeration

A total of 320 scheduled tasks were enumerated.

The collection included:

- Task name and path.
- Task state.
- Author and description.
- Last-run information.
- Last-run result.
- Actions and arguments.
- Execution principals.
- Triggers.
- Task settings.

The inventory included Windows, Microsoft application, third-party application, security software, and lab-related tasks.

Task names and descriptions were not treated as sufficient evidence of malicious activity.

## 5. Task Requiring Further Review: CompromiseLab-Persistence

The task `CompromiseLab-Persistence` was identified in the task inventory.

### Observed properties

| Property | Observation |
|---|---|
| Task Name | `CompromiseLab-Persistence` |
| Task Path | `\` |
| State | Ready |
| Description | Controlled workstation compromise investigation |
| Trigger | Logon |
| Arguments | `-NoProfile -File C:\CompromisedWorkstationLab\payload.ps1` |
| Last Run | 28 December 2026, 18:31:23 |
| Last Result | `4294770688` |

### Assessment

The task warrants further review because its description, trigger, and referenced script path are relevant to a persistence investigation.

However, the following were not established:

- Whether the task was authorized.
- Who created or configured it.
- Whether the referenced script is legitimate.
- Whether the script contains malicious functionality.
- Whether the task was intentionally configured for unauthorized persistence.

The task is classified as an investigation lead, not confirmed malicious activity.

No changes were made to this pre-existing task.

## 6. Task Action Extraction Defect

The initial extraction logic attempted to retrieve the executable using:

```powershell
$Action.Execute
```

This did not correctly extract the executable path from the scheduled task action.

The executable is represented by the `<Command>` element in the task XML.

The generated `task-actions-and-principals.csv` therefore contained blank executable fields.

### Impact

The initial review filter identified `CleanupTemporaryState`, but did not identify `CompromiseLab-Persistence`.

The latter contained:

```text
-NoProfile -File C:\CompromisedWorkstationLab\payload.ps1
```

Because the executable field was blank, the review filter did not match the task as expected.

This created a false negative.

### Investigation lesson

Task-action extraction must be validated against original task XML.

A corrected process should:

1. Read the task XML.
2. Extract the executable from `<Command>`.
3. Extract arguments from `<Arguments>`.
4. Account for XML namespaces.
5. Validate extracted values against the original XML.
6. Re-run the review filter.

## 7. Task Scheduler Event Review

The Task Scheduler Operational channel was disabled during the investigation.

Queries were performed for event IDs:

- 100
- 102
- 106
- 140
- 141
- 200
- 201

No matching records were returned.

Because the channel was disabled, the empty results cannot establish that no task activity occurred.

## 8. Security Event Review

The following Security event IDs were queried:

| Event ID | General significance |
|---|---|
| 4698 | Scheduled task created |
| 4699 | Scheduled task deleted |
| 4700 | Scheduled task enabled |
| 4701 | Scheduled task disabled |
| 4702 | Scheduled task updated |

No matching records were returned in the selected investigation window.

The Security log was enabled, but the relevant audit subcategory configuration and retention coverage were not fully established.

The empty query results must therefore be treated as a telemetry limitation.

## 9. Sysmon Process Investigation

Sysmon Event ID 1 process creation telemetry was collected.

Recurring PowerShell processes launched by `WmiPrvSE.exe` were observed.

The command referenced:

```text
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "C:\WMIPermanentEventLab\Payload\wmi-payload.ps1"
```

The execution context was:

```text
NT AUTHORITY\SYSTEM
```

### Assessment

This activity is a separate investigation lead.

The available evidence does not establish that the PowerShell processes were launched by scheduled tasks.

The WMI permanent event subscription and referenced script were not examined as part of this lab.

## 10. Controlled Scheduled Task Test

A controlled task named:

`LAB06_ScheduledTask_Test`

was created.

### Configuration

| Property | Value |
|---|---|
| Task Name | `LAB06_ScheduledTask_Test` |
| Action | `C:\Windows\System32\notepad.exe` |
| Trigger | One-time trigger configured for the following day |
| Principal | Current interactive user |
| Logon Type | Interactive |
| Run Level | Limited |

The task XML was exported.

The task was manually started using:

```powershell
Start-ScheduledTask -TaskName "LAB06_ScheduledTask_Test"
```

### Execution observations

The task was observed in the Running state after the start request.

Task execution information recorded:

- Last run: 29 December 2026 at 08:18:44
- Last result: 0
- Missed runs: 0
- Next run: 30 December 2026 at 08:16:37

### Sysmon correlation

Sysmon Event ID 1 captured the Notepad process.

| Field | Observation |
|---|---|
| Process | `notepad.exe` |
| PID | 26492 |
| Integrity | Medium |
| Parent | `svchost.exe` |
| Parent command | `C:\WINDOWS\system32\svchost.exe -k netsvcs -p -s Schedule` |
| Event time | 29 December 2026, 08:18:44.575 UTC |

The process timestamp and parent-process context are consistent with the controlled Task Scheduler execution.

Sysmon Event ID 1 does not directly contain the scheduled task name. The correlation is based on the controlled execution window and process ancestry.

### Event-log results

The controlled Task Scheduler event export was empty.

The controlled Security event export was also empty.

The controlled Sysmon process export captured the Notepad process.

## 11. Cleanup

The controlled task was removed using:

```powershell
Unregister-ScheduledTask `
    -TaskName "LAB06_ScheduledTask_Test" `
    -Confirm:$false
```

A subsequent task lookup confirmed that the controlled task was no longer present.

No pre-existing scheduled tasks were removed or modified.

## 12. Evidence Integrity

The investigation generated 23 evidence files and a SHA256 manifest.

Selected hashes from the collected evidence:

| Artifact | SHA256 |
|---|---|
| `scheduled-task-inventory.csv` | `6BCF591A9378370B82AE1C19D0965C748040D658790A5518F4F2C2A566851DAC` |
| `task-execution-information.csv` | `5C8AB9997747710576E4FE98611A99D7BD28CDF2D909E5E0BEFA2DBD1E8373DA` |
| `task-actions-and-principals.csv` | `3E98DD8CC26A39C242B8EFBD9A0A8E1E2B26D8697BE91E77C2086E1F94E7E893` |
| `task-settings.csv` | `A1DA6328612B8BABDBDB01661ACFA659AE0F3EB0B483E95408EA2E172E511156` |
| `task-triggers.csv` | `732045DAF1273EBFDC5336D91E473D4E9A43C26E20BD6CE486841BEF6D805DF9` |
| `sysmon-process-events.csv` | `83AD5CFA6384463C44FBC5B08DEB3567104F0FB60464C6A19EAC49560655D5A9` |

Empty event exports were retained as evidence of the query results.

An empty export does not prove that no corresponding activity occurred.

## 13. Final Assessment

The investigation demonstrated that scheduled task analysis requires more than task-name enumeration.

Task actions, arguments, principals, triggers, execution history, and process telemetry must be examined together.

The most important technical issue was the incorrect extraction of executable paths from scheduled task actions. This caused the initial review filter to miss a relevant task.

The controlled test demonstrated process-level correlation between a manually started scheduled task and Sysmon Event ID 1.

The investigation did not establish that the endpoint was compromised or that the pre-existing task was malicious.

## 14. Recommended Follow-up

- Correct the task-action extraction logic.
- Validate command paths against original XML.
- Re-run the task review filter.
- Examine the `CompromiseLab-Persistence` task XML.
- Review its referenced script as a read-only artifact.
- Establish task ownership and authorization.
- Investigate recurring WMI-launched PowerShell activity separately.
- Conduct a future controlled logging exercise only after confirming authorization and enabling the required event channels.
