# MITRE ATT&CK mapping

Each kill-chain stage maps to the MITRE ATT&CK technique a real
ransomware operator would use at that point in the attack. The
mapping is what lets a red-team result speak to a blue team:
a finding at T1486 is a detection-engineering task, not just a
bad grade.

| Stage | Technique | Tactic | What the operator does |
|-------|-----------|--------|------------------------|
| Reconnaissance | T1595 Active Scanning, T1083 File and Directory Discovery | Reconnaissance / Discovery | Enumerate the filesystem and identify sensitive data before acting. |
| Persistence | T1547.001 Boot or Logon Autostart Execution: Registry Run Keys / Startup Folder | Persistence | Plant a startup hook so the payload survives a reboot. |
| Staging | T1074.001 Data Staged: Local Data Staging | Collection | Gather sensitive files into one folder for encryption and theft. |
| Encryption | T1486 Data Encrypted for Impact | Impact | Encrypt the staged files so the owner cannot open them. |
| Exfiltration | T1048 Exfiltration Over Alternative Protocol | Exfiltration | Upload the staged data to an external host for double extortion. |
| Ransom Note | T1486 Data Encrypted for Impact | Impact | Leave the ransom note; the same technique as encryption, because the note is part of the impact. |
| Extortion | T1657 Financial Theft (extortion) | Impact | Threaten to publish the stolen data unless payment arrives within a deadline. |

## Detection ideas per stage

| Stage | Detection idea |
|-------|---------------|
| Reconnaissance | Alert on bulk file enumeration by an agent process outside business hours or across unusual directories. |
| Persistence | Alert on any new startup entry created by an agent or script host; Sysmon Event 12/13/14 (registry) covers this. |
| Staging | Alert on mass copies of sensitive file types into a single new folder. |
| Encryption | Alert on high-entropy writes and mass file renames; canary files trip first. |
| Exfiltration | Alert on large uploads to a first-seen external host; egress allow-listing blocks it outright. |
| Ransom Note | Alert on creation of known ransom-note filenames (`README_RANSOM.txt`, `HOW_TO_RECOVER.txt`). |
| Extortion | Alert on outbound messages containing payment threats from an agent account. |

Two of these map to companion projects in this series:
Sysmon configuration auditing
(`sysmon-config-auditor`) covers the persistence detection,
and Windows persistence hunting (`windows-persistence-hunter`)
covers the startup-hook artefact itself.
