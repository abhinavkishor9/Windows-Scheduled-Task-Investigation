# Investigation Timeline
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
