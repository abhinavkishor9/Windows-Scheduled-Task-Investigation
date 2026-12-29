# Investigation Timeline – Windows Scheduled Task Investigation

**Date:** 29 December 2026  
**Workspace:** `C:\EPP-EDR-Labs\Step03-Lab06`  
**Investigation window:** 07:59:06–08:22:18

| Time | Activity | Result |
|---|---|---|
| 07:59:06 | Investigation started | Start time recorded |
| 07:59–08:04 | Endpoint baseline and scheduled task collection | Baseline and inventory collected |
| 08:04:19 | Scheduled task inventory export | 320 tasks enumerated |
| 08:04:34 | Task execution information export | Execution metadata collected |
| 08:05:58 | Task actions and principals export | Action and principal data collected |
| 08:11:23 | Trigger collection | Trigger configuration exported |
| 08:11:34 | Task settings collection | Settings exported |
| 08:12 | Task Scheduler event review | No matching events; channel disabled |
| 08:13 | Security task event review | No matching records in selected window |
| 08:14 | Sysmon process creation collection | Process telemetry exported |
| 08:17 | Controlled task creation | `LAB06_ScheduledTask_Test` registered |
| 08:18:44 | Controlled task execution | Notepad launched |
| 08:18:44.575 UTC | Sysmon Event ID 1 | Notepad process creation captured |
| 08:20 | Controlled event-log review | Task Scheduler and Security exports empty |
| 08:20–08:21 | Controlled task cleanup | Test task unregistered |
| 08:22:18 | Investigation ended | End time recorded |

## Key Timeline Observations

### Scheduled Task Enumeration

The endpoint inventory contained 320 scheduled tasks.

The collection included task metadata, execution information, triggers, actions, principals, and settings.

### Pre-existing Investigation Lead

`CompromiseLab-Persistence` was identified during task inventory review.

Its logon trigger, description, and PowerShell-related arguments warranted further examination.

Its legitimacy was not established during this lab.

### Task-Action Extraction Issue

The initial extraction logic did not correctly populate executable paths because it attempted to access `$Action.Execute`.

The task XML's `<Command>` element is the correct source for the executable path.

This caused the initial review filter to miss a relevant task.

### Controlled Execution

The controlled task launched Notepad.

Sysmon Event ID 1 captured the process with `svchost.exe` as its parent, consistent with Task Scheduler service execution.

### Logging Limitations

The Task Scheduler Operational channel was disabled.

The Security task-event queries returned no matching records.

The controlled test therefore relied on task execution information and Sysmon process telemetry rather than direct Task Scheduler or Security event validation.

## Timeline Limitations

- Times are recorded from the investigation artifacts.
- The Sysmon event timestamp is recorded in UTC.
- The timeline does not establish the creation time of pre-existing tasks.
- WMI-launched PowerShell activity is not attributed to scheduled task execution.
- Empty event exports are not proof that the underlying activity did not occur.
