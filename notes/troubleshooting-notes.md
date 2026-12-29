# Troubleshooting Notes – Windows Scheduled Task Investigation

## 1. Task Scheduler Operational Channel Disabled

### Observation

The Task Scheduler Operational channel was disabled during the investigation.

Queries for relevant task lifecycle and execution events returned no matching records.

### Impact

The investigation could not use this channel to reconstruct task registration, triggering, action execution, or completion events.

### Interpretation

An empty event export from a disabled channel is not evidence that no scheduled task activity occurred.

### Recommended approach

For a future authorized controlled test:

1. Record the current channel state.
2. Obtain authorization to change logging configuration.
3. Enable the channel.
4. Verify that it is enabled.
5. Conduct a new controlled task test.
6. Collect the resulting events.
7. Document the configuration change.

Do not retroactively change the original Lab06 findings.

## 2. Security Task Events Not Returned

### Observation

Queries for Security event IDs 4698, 4699, 4700, 4701, and 4702 returned no matching records in the selected window.

### Possible contributing factors

- Relevant audit subcategories may not have been enabled.
- No matching activity may have occurred in the selected window.
- Relevant records may not have been retained.
- The query window may not cover the original task creation or modification.

### Recommended approach

For a future controlled test:

- Inspect the relevant audit policy.
- Record the existing configuration.
- Confirm Security log availability.
- Create a new controlled task after authorization.
- Query the relevant event IDs.
- Preserve the exact query window and results.

An empty query is not proof that task creation or modification did not occur.

## 3. Scheduled Task Executable Field Was Blank

### Observation

The generated task-action CSV contained blank executable fields.

The extraction logic attempted to access:

```powershell
$Action.Execute
```

### Cause

The executable is represented by the `<Command>` element in the scheduled task XML.

### Impact

The initial review filter did not identify `CompromiseLab-Persistence`.

### Recommended correction

Inspect the original task XML and extract the command and arguments separately.

Example XML structure:

```xml
<Exec>
  <Command>C:\Windows\System32\notepad.exe</Command>
  <Arguments></Arguments>
</Exec>
```

Example XML extraction:

```powershell
[xml]$TaskXml = Export-ScheduledTask -TaskName "LAB06_ScheduledTask_Test"

$Namespace = New-Object System.Xml.XmlNamespaceManager($TaskXml.NameTable)

$Namespace.AddNamespace(
    "t",
    "http://schemas.microsoft.com/windows/2004/02/mit/task"
)

$TaskXml.SelectNodes("//t:Actions/t:Exec", $Namespace) |
    ForEach-Object {
        $CommandNode = $_.SelectSingleNode("t:Command", $Namespace)
        $ArgumentsNode = $_.SelectSingleNode("t:Arguments", $Namespace)

        [PSCustomObject]@{
            Command = if ($CommandNode) {
                $CommandNode.InnerText
            }
            else {
                ""
            }

            Arguments = if ($ArgumentsNode) {
                $ArgumentsNode.InnerText
            }
            else {
                ""
            }
        }
    }
```

Validate the extracted values against the original XML before using them for detection or filtering.

## 4. Review Filter Missed CompromiseLab-Persistence

### Observation

The initial review filter identified `CleanupTemporaryState`, but did not identify `CompromiseLab-Persistence`.

### Cause

The executable field was blank because of the extraction defect.

The task arguments contained:

```text
-NoProfile -File C:\CompromisedWorkstationLab\payload.ps1
```

The filter relied partly on executable-name matching.

### Lesson

Detection logic should not depend on a single extracted field.

Review should correlate:

- Command.
- Arguments.
- Task name.
- Task description.
- Trigger.
- Principal.
- Task path.
- Referenced file.
- Execution history.

A blank executable field should be treated as incomplete collection, not evidence of benign behavior.

## 5. Controlled Task Scheduler Export Was Empty

### Observation

The controlled Task Scheduler event export contained no matching records.

### Context

The Task Scheduler Operational channel was disabled.

### Interpretation

The empty export is consistent with the channel's disabled state.

It does not establish that the controlled task failed to execute.

### Independent validation

The controlled task's execution information was collected, and Sysmon Event ID 1 captured the resulting Notepad process.

The correlation is supported by the controlled execution window and parent-process context.

## 6. Security Controlled-Test Export Was Empty

### Observation

The Security controlled-test export contained no matching task-related events.

### Interpretation

The relevant audit policy and event-generation conditions were not fully established.

The absence of matching records should be documented as a telemetry limitation.

## 7. Sysmon Process Event Did Not Contain Task Name

### Observation

Sysmon Event ID 1 captured the controlled Notepad process.

The event did not directly contain the scheduled task name.

### Interpretation

Sysmon process creation telemetry provides process-level evidence, not necessarily task identity.

Correlation relied on:

- Controlled task execution time.
- Notepad process creation timestamp.
- Parent process `svchost.exe`.
- Parent command associated with the Schedule service.
- User and integrity context.

This supports controlled-test correlation, but does not provide a direct task-name match.

## 8. Recurring WMI-Launched PowerShell Activity

### Observation

Sysmon process telemetry showed recurring PowerShell execution launched by `WmiPrvSE.exe`.

The command referenced:

```text
C:\WMIPermanentEventLab\Payload\wmi-payload.ps1
```

### Interpretation

This is a separate investigation lead.

It should not be attributed to scheduled task execution without additional evidence.

### Recommended follow-up

- Inspect the referenced script as a read-only artifact.
- Review WMI permanent event filters.
- Review WMI event consumers.
- Review filter-to-consumer bindings.
- Correlate timestamps and process ancestry.
- Establish the activity's authorization and purpose.

## 9. Evidence Export and Hash Considerations

### Observation

The investigation generated 23 evidence files and a SHA256 manifest.

Some event exports were empty.

### Interpretation

Empty files should be preserved when they represent actual query results.

Their hashes are valid integrity values.

An empty CSV should not be removed merely because it contains no records.

### Recommended practice

- Preserve original exports.
- Record query windows.
- Record channel status.
- Generate hashes after collection.
- Avoid modifying evidence after hashing.
- Recalculate hashes if an artifact is intentionally changed.
- Document why an export is empty.

## 10. Troubleshooting Summary

| Issue | Impact | Corrective action |
|---|---|---|
| Task Scheduler Operational disabled | No matching Task Scheduler events | Enable only for an authorized future test |
| Security task events empty | Lifecycle activity not established | Validate audit policy and retention |
| Incorrect executable extraction | Blank command fields | Extract `<Command>` from XML |
| Review filter false negative | Relevant task not flagged | Re-run after validated extraction |
| Controlled Task Scheduler export empty | No task-channel validation | Use a channel-enabled future test |
| Security controlled-test export empty | No Security event validation | Verify audit configuration |
| Sysmon event lacks task name | Indirect task correlation | Correlate time, process, and parent |
| WMI-launched PowerShell visible | Separate investigation lead | Investigate WMI persistence independently |

## Conclusion

The most significant troubleshooting finding was the task-action extraction defect.

A scheduled task investigation can produce a large inventory while still missing relevant activity if extraction and filtering logic are incorrect.

Validation against original task XML, documentation of logging limitations, and process-level correlation are essential for reliable findings.
