# Windows-Scheduled-Task-Investigation
## Overview
### 1. What Are Windows Scheduled Tasks?

Windows Task Scheduler is a built-in Windows component that allows programs and scripts to execute automatically or on demand.

Tasks can be configured to run based on:

- A specific time.
- A recurring schedule.
- User logon.
- System startup.
- Workstation idle state.
- Specific system events.
- Manual execution.

Scheduled tasks are commonly used for system maintenance, application updates, backups, and administrative automation.

However, attackers can also abuse scheduled tasks to maintain persistence or execute commands without repeated manual interaction.

### 2. Why Scheduled Tasks Matter in Threat Investigations

A scheduled task can provide an execution mechanism that survives user logoff or system restart, depending on its configuration.

An investigation should examine more than the task name.

Important properties include:

| Property | Investigation relevance |
|---|---|
| Task Name | Identifies the registered task |
| Task Path | Shows the task's location in the scheduler hierarchy |
| State | Indicates whether the task is ready, running, or disabled |
| Action | Identifies the executable or command |
| Arguments | Reveals parameters and referenced scripts |
| Trigger | Explains when the task can execute |
| Principal | Identifies the security context |
| Run Level | Indicates the configured privilege level |
| Last Run Time | Provides execution-history context |
| Last Result | Provides the recorded result of the last execution |
| Settings | Reveals execution and retry behavior |

### 3. Scheduled Task Persistence

Scheduled tasks can be abused to execute programs or scripts at recurring times or in response to configured triggers.

Examples of suspicious patterns include:

- Tasks launching scripts from temporary directories.
- Tasks referencing unusual user-writable locations.
- PowerShell launched with suspicious arguments.
- Unexpected tasks configured to run at logon.
- Tasks using highly privileged execution contexts without a clear business reason.
- Unrecognized tasks with unusual names or descriptions.
- Tasks whose command, arguments, and execution history do not match their stated purpose.

These characteristics are investigation indicators, not automatic proof of malicious activity.

### 4. Task Actions

The task action defines what Windows executes.

An executable action is represented in task XML using the `<Exec>` element.

Example:

```xml
<Exec>
  <Command>C:\Windows\System32\notepad.exe</Command>
  <Arguments></Arguments>
</Exec>
```

Important elements include:

- `<Command>`: Executable path.
- `<Arguments>`: Command-line arguments.
- `<WorkingDirectory>`: Optional working directory.

The executable and its arguments must be examined together.

A task can invoke PowerShell with a script path supplied through its arguments.

A review process that extracts only the executable name may miss important context.

### 5. Task Triggers

Triggers determine when a task can execute.

Common trigger types include:

| Trigger | Meaning |
|---|---|
| LogonTrigger | Executes when a user logs on |
| BootTrigger | Executes during system startup |
| TimeTrigger | Executes at a configured time |
| CalendarTrigger | Executes according to a calendar schedule |
| IdleTrigger | Executes when the system is idle |
| EventTrigger | Executes in response to an event |

An investigation should compare trigger configuration with the task's stated purpose and expected behavior.

### 6. Security Principals and Execution Context

A scheduled task runs under a configured security principal.

The principal determines the account and logon context used for execution.

Relevant investigation questions include:

- Which account is configured?
- Does the task run as the interactive user?
- Does it run as SYSTEM?
- Is the configured privilege level justified?
- Does the task require an interactive session?
- Is the principal consistent with the task's intended function?

A task running as SYSTEM is not automatically malicious. Many legitimate Windows tasks use highly privileged service contexts.

### 7. Task Execution and Event Logging

Scheduled task activity can be investigated through multiple telemetry sources.

#### Task Scheduler Operational Log

The Task Scheduler Operational channel can record task registration, triggering, action execution, and completion-related events.

Examples of relevant event IDs include:

| Event ID | General meaning |
|---|---|
| 100 | Task started |
| 102 | Task completed |
| 106 | Task registered |
| 140 | Task updated |
| 141 | Task deleted |
| 200 | Action started |
| 201 | Action completed |

Event availability depends on channel configuration, retention, and the activity being investigated.

#### Security Event Log

Relevant Security event IDs include:

| Event ID | General meaning |
|---|---|
| 4698 | Scheduled task created |
| 4699 | Scheduled task deleted |
| 4700 | Scheduled task enabled |
| 4701 | Scheduled task disabled |
| 4702 | Scheduled task updated |

The relevant audit policy must be configured for these records to be generated.

#### Sysmon

Sysmon Event ID 1 records process creation.

It can provide:

- Process image.
- Command line.
- Process ID.
- Parent process.
- Parent command line.
- User context.
- Integrity level.
- Hash information, depending on configuration.

Sysmon Event ID 1 does not directly identify the scheduled task name.

Task execution correlation therefore requires additional context.

### 8. Process Correlation

A scheduled task may launch an executable through the Windows Task Scheduler service.

Process ancestry can help establish whether a process was launched through the scheduler.

For example, a controlled task execution may produce a process whose parent is:

```text
C:\WINDOWS\system32\svchost.exe -k netsvcs -p -s Schedule
```

A process event with this parent context can support task-execution correlation.

However, parent-process information alone does not prove which task initiated the process.

Correlation should consider:

1. Task configuration.
2. Task execution time.
3. Process creation time.
4. Process image and command line.
5. Parent process and parent command line.
6. User and integrity context.
7. Relevant event-log records.

### 9. XML Validation and Extraction Accuracy

Scheduled task XML provides a useful source for validating extracted task properties.

An automated inventory script should be tested against original task definitions.

This lab demonstrated why that matters.

The initial extraction logic attempted to access:

```powershell
$Action.Execute
```

The executable was actually represented by the XML `<Command>` element.

The resulting blank executable field caused the initial review filter to miss a relevant task.

This is an example of how collection and parsing errors can create detection blind spots.

### 10. Evidence-Based Classification

Scheduled task findings should be classified according to the available evidence.

| Classification | Meaning |
|---|---|
| Confirmed observation | Directly supported by collected evidence |
| Investigation lead | Requires additional examination |
| Plausible explanation | Consistent with evidence but not established |
| Unknown | Not determined during the investigation |

For example:

- A task's existence is a confirmed observation.
- An unusual task description may be an investigation lead.
- A task being malicious is not established merely because its name appears suspicious.
- An empty event export does not establish that no activity occurred.

### 11. Key Takeaways

- Scheduled tasks are legitimate administrative mechanisms that can also be abused for persistence.
- Task actions and arguments must be examined together.
- Triggers and principals provide important execution context.
- Event logging must be enabled and retained to support historical reconstruction.
- Sysmon process telemetry can support execution correlation.
- Process ancestry does not independently identify the scheduled task.
- XML extraction must be validated against original task definitions.
- Empty query results must be interpreted in the context of telemetry availability.
- Evidence-based classification prevents overstatement.

### Conclusion

Scheduled task investigation is most effective when task configuration, execution context, event logs, and process telemetry are correlated.

The quality of the investigation also depends on the reliability of the collection and parsing logic.

A technically incorrect extraction can create false negatives even when the original task inventory contains the relevant information.

This lab investigates Windows Scheduled Tasks as a potential persistence mechanism.

The investigation examines scheduled task configuration, execution actions, arguments, triggers, security principals, task settings, event telemetry, and process creation evidence.

A controlled scheduled task was created to launch Notepad. Its execution was correlated with Sysmon Event ID 1, and the test task was subsequently removed.

The investigation also identified an action-extraction defect that caused a potentially relevant pre-existing task to be missed by the initial review filter.

## Lab Objectives 
### Primary Objective

Investigate Windows Scheduled Tasks as a potential persistence mechanism by examining task configuration, execution actions, triggers, principals, settings, event telemetry, and process creation evidence.

### Specific Objectives

#### Objective 1 – Scheduled Task Enumeration

- Enumerate scheduled tasks across the endpoint.
- Record task names, paths, states, authors, and descriptions.
- Identify tasks that require additional review.
- Preserve the original inventory.

#### Objective 2 – Task Execution Information

- Collect last-run information.
- Review last-run result values.
- Examine task execution settings.
- Understand the limitations of task execution metadata.

#### Objective 3 – Task Actions and Principals

- Extract executable paths and command-line arguments.
- Identify configured execution principals.
- Examine interactive and service execution contexts.
- Validate extracted values against original task XML.

#### Objective 4 – Trigger Analysis

- Identify logon, time-based, calendar, idle, and other configured triggers.
- Determine when tasks are configured to execute.
- Identify trigger configurations that warrant further examination.

#### Objective 5 – Task Settings Review

- Examine task settings and execution behavior.
- Review enabled and disabled states.
- Identify configuration details relevant to persistence and execution.

#### Objective 6 – Event Log Investigation

- Check Task Scheduler Operational channel availability.
- Review relevant Task Scheduler event IDs.
- Query Security event IDs associated with scheduled task lifecycle activity.
- Document empty results and logging limitations.

#### Objective 7 – Sysmon Process Correlation

- Collect Sysmon Event ID 1 process creation telemetry.
- Review process image and command-line details.
- Examine parent-process relationships.
- Correlate process execution with the controlled scheduled task test.

#### Objective 8 – Controlled Task Execution

- Create a clearly named test task.
- Configure it to launch Notepad.
- Record its execution information.
- Validate process creation through Sysmon.
- Remove the controlled task.
- Verify cleanup.

#### Objective 9 – Evidence Integrity

- Preserve collected evidence.
- Generate SHA256 hashes.
- Maintain an evidence inventory.
- Document empty exports and collection limitations.

### Expected Learning Outcomes

After completing this lab, the investigator should be able to:

1. Enumerate Windows scheduled tasks.
2. Interpret task actions, arguments, triggers, and principals.
3. Identify scheduled tasks that require further investigation.
4. Understand how scheduled tasks can be abused for persistence.
5. Validate task-action extraction against XML.
6. Review Task Scheduler and Security event telemetry.
7. Correlate scheduled task execution with Sysmon process creation.
8. Recognize the limitations of process-level correlation.
9. Preserve evidence and validate integrity using SHA256.
10. Distinguish confirmed observations from investigation leads.

### Success Criteria

| Requirement | Expected result |
|---|---|
| Task enumeration | Scheduled task inventory collected |
| Execution information | Last-run and result information exported |
| Action analysis | Actions and arguments reviewed |
| Principal analysis | Execution contexts examined |
| Trigger analysis | Trigger configuration collected |
| Settings analysis | Task settings exported |
| Event review | Channel status and event queries documented |
| Sysmon review | Process creation telemetry collected |
| Controlled test | Notepad execution captured |
| Cleanup | Controlled task removed and absence verified |
| Integrity | SHA256 evidence manifest generated |

### Scope Boundaries

This lab focuses on scheduled task investigation.

It does not attempt to:

- Remove or modify pre-existing scheduled tasks.
- Execute unknown scripts.
- Declare a task malicious based only on its name.
- Attribute WMI-launched PowerShell activity to scheduled tasks.
- Treat empty event exports as proof of no activity.
- Claim direct task-name attribution from Sysmon Event ID 1 alone.

### Final Deliverable

A documented scheduled task investigation containing:

- Endpoint baseline.
- Scheduled task inventory.
- Task actions and principals.
- Trigger and settings information.
- Event-log review.
- Sysmon process correlation.
- Controlled task execution evidence.
- Cleanup verification.
- SHA256 evidence manifest.
- Investigation findings and limitations.

## Lab Scenario 
### Scenario

You are performing an endpoint security investigation on a Windows workstation.

During routine endpoint review, scheduled tasks are identified as an area requiring examination because they can be used for legitimate automation as well as persistence.

Your objective is to examine the workstation's scheduled task configuration, identify tasks that warrant further investigation, and determine whether available endpoint telemetry can support task-execution analysis.

The investigation must remain evidence-driven. A task should not be classified as malicious solely because of its name, description, trigger, or execution context.

### Investigation Context

The workstation contains a mixture of:

- Windows system tasks.
- Microsoft application tasks.
- Third-party application tasks.
- Security software tasks.
- Lab-related scheduled tasks.

You must determine which task properties are relevant to the investigation and document limitations in the available telemetry.

### Investigation Tasks

#### Task 1 – Establish the Endpoint Baseline

Collect:

- Operating system information.
- PowerShell version.
- Relevant security service status.
- Task Scheduler Operational channel status.
- Security log status.
- Sysmon log status.

Record the investigation start and end times.

#### Task 2 – Enumerate Scheduled Tasks

Collect the scheduled task inventory.

Review:

- Task names.
- Task paths.
- States.
- Authors.
- Descriptions.

Identify tasks that warrant additional examination.

Do not assume unfamiliar task names are malicious.

#### Task 3 – Examine Task Configuration

Collect and review:

- Task actions.
- Command-line arguments.
- Execution principals.
- Trigger types.
- Trigger conditions.
- Task settings.
- Last-run information.
- Last-run result values.

Validate extracted command and argument fields against the original task XML.

#### Task 4 – Investigate a Relevant Pre-existing Task

During inventory review, identify:

`CompromiseLab-Persistence`

Examine its:

- Task description.
- Trigger.
- Execution context.
- Arguments.
- Last-run information.
- Referenced script path.

Determine what is established by the available evidence and what remains unknown.

Do not execute, remove, or modify the pre-existing task.

#### Task 5 – Review Event Telemetry

Check whether the Task Scheduler Operational channel is enabled.

Review relevant Task Scheduler event IDs and Security task-lifecycle event IDs.

Document:

- Channel availability.
- Query time window.
- Matching records.
- Empty results.
- Audit and retention limitations.

Do not interpret an empty query as proof that no activity occurred.

#### Task 6 – Correlate Sysmon Process Activity

Collect Sysmon Event ID 1 process creation telemetry.

Examine:

- Process image.
- Command line.
- Process ID.
- Parent process.
- Parent command line.
- User context.
- Integrity level.

Identify process activity that may warrant separate investigation.

Do not attribute a process to a scheduled task without sufficient correlation evidence.

#### Task 7 – Perform a Controlled Execution Test

Create a controlled scheduled task named:

`LAB06_ScheduledTask_Test`

Configure the task to launch:

`C:\Windows\System32\notepad.exe`

Use a clearly identified test configuration and record the task XML and execution information.

Manually start the task and collect the resulting process creation telemetry.

Compare the process creation timestamp and parent-process context with the controlled execution window.

#### Task 8 – Remove the Controlled Test Task

Unregister only the controlled task.

Verify that it is no longer present.

Do not modify or remove pre-existing tasks.

#### Task 9 – Preserve Evidence

Generate a SHA256 manifest.

Preserve:

- Baseline information.
- Scheduled task inventory.
- Task configuration exports.
- Event-log query results.
- Sysmon process telemetry.
- Controlled task XML.
- Controlled execution records.
- Cleanup verification.
- Hash manifest.

### Evidence Provided by the Investigation

The investigation should produce evidence supporting:

- Scheduled task enumeration.
- Task configuration analysis.
- Identification of investigation leads.
- Event-log availability assessment.
- Process-level execution correlation.
- Controlled task cleanup.
- Evidence integrity verification.

### Expected Investigation Challenges

The investigator should be prepared to address:

1. Disabled Task Scheduler Operational logging.
2. Security task-event queries with no matching records.
3. Incorrect extraction of executable paths from task actions.
4. False negatives caused by incomplete task review filters.
5. Sysmon process events that do not directly contain task names.
6. Separate WMI-launched PowerShell activity that must not be attributed to scheduled tasks without evidence.

### Reporting Requirements

The final report must distinguish:

#### Confirmed Observations

Facts directly supported by collected task configuration, process telemetry, event-log status, and controlled test evidence.

#### Investigation Leads

Tasks or processes that require additional examination but have not been established as malicious.

#### Limitations

Missing telemetry, disabled event channels, incomplete audit configuration, and extraction errors.

#### Unknowns

Questions that could not be resolved within the investigation scope.

### Expected Conclusion

The investigation should determine what scheduled task activity can be established from the available evidence.

It should also identify collection and parsing limitations that could affect detection quality.

The final assessment must avoid declaring the workstation compromised unless the collected evidence supports that conclusion.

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

