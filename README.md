# Case 04 — Token Impersonation

## Objective
Investigate suspicious Privilege Escalation activity using Splunk within a Windows Lab VM environment.

## Environment
* Windows 10 Lab VM (VirtualBox)
* Splunk Enterprise for log analysis
* EVTX-ATTACK-SAMPLES dataset used to simulate real-world attack log data

## Hypothesis
**IF**: Account Name shows `IEWIN7$`, Security ID shows `NT AUTHORITY\SYSTEM`, and a process such as `cmd.exe` is created with Token Elevation Type `TokenElevationTypeDefault (1)`.
**THEN**: The command line is empty and the process originates from a SYSTEM-level account rather than a human user, suggesting that a process may have impersonated SYSTEM privileges to execute a command indirectly, without leaving a clear trace of its origin.
**SO**: Search Splunk using `index=main source="*token_manip*" EventCode=4688 | table _time host Message`.

## Timeline
* Uploaded the EVTX file to Splunk
* Queried `index=main source="*token_manip*" | stats count by EventCode`
* Queried EventCode=4673, which showed no strong indicator of token misuse
* Queried EventCode=4688 instead
* Built the hypothesis based on the identified evidence (Account Name, Token Elevation Type, cmd.exe process creation)

## MITRE ATT&CK Mapping
| Technique | ID | Tactic |
|---|---|---|
| Make and Impersonate Token | T1134.003 | Privilege Escalation / Defense Evasion |

## Findings
* Account Name: `IEWIN7$`
* Security ID: `NT AUTHORITY\SYSTEM`
* Token Elevation Type: `TokenElevationTypeDefault (1)`
* The process ran with the highest level of privileges without restriction.
* The SYSTEM account requested the execution of `cmd.exe`.
* There is a possibility that a process is impersonating SYSTEM by stealing its access token.

## Evidence
**Search Query**
```spl
index=main source="*token_manip*" EventCode=4688
| table _time host Message
```

**Evidence 1**
* Account Name: `IEWIN7$`

**Evidence 2**
* Security ID: `NT AUTHORITY\SYSTEM`

**Evidence 3**
* Token Elevation Type: `TokenElevationTypeDefault (1)`

**Evidence 4**
* New Process Name: `cmd.exe`

*(Screenshots supporting this evidence are available in the `screenshots/` folder.)*

## IOC (Indicators of Compromise)
* Account Name: `IEWIN7$`
* Source Account Type: SYSTEM (machine account)
* Token Elevation Type: `TokenElevationTypeDefault (1)`
* Security ID: `NT AUTHORITY\SYSTEM`

## Detection Logic

```yaml
title: Case 4 - Token Impersonation
id: c3312c69-7e7e-402e-8dc6-0021268b195c
status: experimental
description: Detects process creation from a SYSTEM account with a default (unrestricted) token elevation type, indicating potential token impersonation.
author: MIRGANI AMMAR
date: 2026/08/14
logsource:
  product: windows
  service: security
detection:
  selection:
    EventID: 4688
    New Process Name: C:\Windows\System32\cmd.exe
    Token Elevation Type: TokenElevationTypeDefault (1)
  condition: selection
falsepositives:
  - Process creation from cmd.exe is common and may not indicate malicious activity. Further investigation is required to determine the context of the event.
level: high
tags:
  - attack.privilege_escalation
  - attack.t1134.003
```

## Recommendations
* Pay attention to Token Elevation Type `1` (unrestricted/full token) when combined with SYSTEM-originated processes.
* Monitor processes launched by SYSTEM-level accounts, especially machine accounts.
* Watch for Event 4688 where the process is `cmd.exe` running with Token Elevation Type `1`, while tuning to reduce false positives from legitimate system automation.

## Conclusion
A process impersonating SYSTEM privileges (T1134.003) was identified, where `cmd.exe` was launched by the machine account `IEWIN7$` with Token Elevation Type `TokenElevationTypeDefault (1)`, indicating unrestricted access without a legitimate human logon. This activity was classified as **High** severity due to the direct use of SYSTEM-level privileges. No evidence of further malicious action beyond the token impersonation itself was observed at this stage; continuous monitoring using the deployed Sigma rule is recommended.
