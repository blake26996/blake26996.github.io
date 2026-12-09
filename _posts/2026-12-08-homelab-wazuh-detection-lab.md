---
title: "Home Lab: Detecting a Password Spray and Persistence with Wazuh and Sysmon"
date: 2026-12-08 08:00:00 -0600
categories: [Homelab]
tags: [homelab, defensive, wazuh, sysmon, siem, detection-engineering, windows, netexec, password-spraying]
description: "Building a Wazuh SIEM lab, attacking a Windows 11 endpoint from Kali, hunting the attack in the logs, and writing a custom rule for the gap I found"
media_subpath: /assets/img/posts/homelab-wazuh-detection-lab/
---

| | |
|---|---|
| **Platform** | Home lab (KVM/QEMU on Linux Mint) |
| **Type** | SOC investigation and detection engineering |
| **Tools** | Wazuh 4.14, Sysmon, NetExec, nmap, CyberChef |
| **Data sources** | Windows Security log, Sysmon (Operational), PowerShell (Operational) |
| **Framework** | MITRE ATT&CK |

## Summary

I built a three-VM SOC lab (a Wazuh SIEM, a Windows 11 endpoint with Sysmon, and a Kali attacker), ran a short intrusion against the Windows machine, then switched sides and hunted it in Wazuh. The attack was an SMB password spray that recovered a valid password for `jsmith`, followed by discovery commands, an encoded PowerShell command, a backdoor admin account and a scheduled task for persistence.

Wazuh alerted on most of the post-compromise activity by default. But it treated the seven failed logons as seven separate low-severity events and never flagged them as a password spray. I wrote a correlation rule for that gap and confirmed it fires when the spray is run again.

## Lab Setup

| VM | Role | Software | IP |
|---|---|---|---|
| `wazuh` | SIEM (manager, indexer, dashboard) | Ubuntu Server 24.04.5, Wazuh 4.14.11 | 192.168.122.147 |
| `win-victim` | Monitored endpoint | Windows 11 Enterprise (evaluation), Sysmon, Wazuh agent | 192.168.122.134 |
| `kali` | Attacker | Kali Linux, nmap, NetExec | 192.168.122.125 |

All three VMs were placed on libvirt's default NAT network, so they can reach each other but nothing on my home network can reach them.

![The three lab VMs in virt-manager](3-VMs.png)
_The lab: Wazuh, the Windows victim and Kali_

Out of the box, Windows doesn't log enough to catch a lot of this attack, so before I started I made some changes:

- **Audit policy** for Logon (success and failure), User Account Management, Security Group Management and Other Object Access Events (which covers scheduled tasks)
- **Sysmon** with the [SwiftOnSecurity config](https://github.com/SwiftOnSecurity/sysmon-config), for process creation events with full command lines and parent processes
- **PowerShell script block logging**
- **Wazuh agent log collection** for the Sysmon and PowerShell channels. The agent only ships the Security log by default, so I added these to `ossec.conf` on the endpoint:

```xml
<localfile>
  <location>Microsoft-Windows-Sysmon/Operational</location>
  <log_format>eventchannel</log_format>
</localfile>
<localfile>
  <location>Microsoft-Windows-PowerShell/Operational</location>
  <log_format>eventchannel</log_format>
</localfile>
```

- **Wazuh archives** (`logall_json` on the manager, plus the archives module in Filebeat). By default Wazuh only stores events that match an alerting rule. With archives on, every event is searchable, which wasn't as big of a deal as I anticipated as MOST of the events that I triggered were captured by wazuh-alerts*.

![Wazuh agent active](wazuh_dashboard_config_winvictim.png)
_The Windows agent connected and reporting after configuration_

![Sysmon event in Wazuh](Wazuh_alert_notepad_confirm.png)
_Testing the pipeline: opening Notepad on Windows produced a Sysmon Event ID 1 in Wazuh_

## Scenario

An attacker on the same network as a Windows workstation guesses a user's password over SMB, gets admin access, looks around, and sets up two ways back in. My job afterwards was to reconstruct what happened using only the SIEM, and to find out what the SIEM caught.

**Assumptions:** the attacker already knew the username `jsmith` (in a real attack, this usually comes from OSINT such as LinkedIn names plus the company's username format). The post-compromise phase was simulated at the Windows console in the VM as an attacker with admin rights, rather than run remotely from Kali for convenience's sake. The main point of this lab for me was practicing log analysis on my own infrastructure instead of using TryHackMe. I wanted practice using Wazuh and setting up servers and different kinds of VMs ( Ubuntu servers, and Windows VMs).

All times are local (CST, UTC-6).

## The Attack

### Recon

To kick off the attack I started with an NMAP scan on the Windows VM.

```bash
sudo nmap -sS -sV -Pn 192.168.122.134
```

![NMAP Scan in Kali](kali_attack_nmapscan.png)

Open ports: 135, 139, 445 and 5357. Port 445 was the port I was interested in for this lab.

### Password spray

I used a wordlist of 8 passwords: 7 wrong and the real one last. Windows 11 locks an account after 10 failed attempts by default, so I kept the wordlist short to avoid that.

```bash
nxc smb 192.168.122.134 -u jsmith -p pw.txt
```

![Password Spray in Kali](kali_attack_passwordspray.png)
_Seven failures, then a valid password for jsmith_

NetExec tried each password over SMB. Seven failed and `Winter2026!` was the correct password. This was a simple attack but the point of this lab wasn't a hardened box or offensive practice. It was focused on the log analysis.

### Post-compromise

Simulated at the Windows console as an attacker with admin rights:

```powershell
# Discovery
whoami /all
net localgroup administrators
systeminfo

# Run a hidden command with base64-encoded PowerShell
$cmd = 'whoami; Get-Process | Select-Object -First 5'
$enc = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($cmd))
powershell.exe -NoProfile -EncodedCommand $enc

# Persistence 1: a backdoor admin account
net user backdoor 'P@ssw0rd123!' /add
net localgroup administrators backdoor /add

# Persistence 2: a scheduled task disguised as an update check
schtasks /create /tn "WindowsUpdateCheck" /tr "powershell.exe -NoProfile -WindowStyle Hidden -Command whoami" /sc onlogon /ru SYSTEM
```

My first attempt at creating the account failed with `System error 5: Access is denied` because PowerShell wasn't running elevated. It worked from an admin window.

![Powershell Commands_1](non_admin_powershell_commands1.png)

![Powershell Commands_2](non_admin_powershell_commands2.png)

![Powershell Commands_3](non_admin_powershell_commands3.png)
_System error 5: Access is denied error. Fixed by switching to an admin powershell window_

![Admin Powershell Window](administrator_powershell_backdoor.png)
_Creating the backdoor account and the scheduled task from the admin window_

## Investigation

### Approach: alerts first, then archives

Wazuh splits its data into two indexes:

- `wazuh-alerts-*`: only events that matched an alerting rule
- `wazuh-archives-*`: every event the agent sent

For each step of the attack, I searched the alerts index first. If the event was there, Wazuh caught it on its own. If not, I searched the archives to see whether it was logged at all.

### First look

I filtered the alerts to the win-victim Windows machine and added the `rule.description`, `rule.id` and `rule.level` columns:

```text
agent.name:win-victim
```

The first thing that sticks out is a **level 12 alert at 16:19:08: Administrators Group Changed**. That alone should get any analyst's attention. Scrolling down shows a whole chain of events leading up to it, so I went back to the start of the activity and worked forward. (Since I did the attack it was easy to correlate the timings. It wouldn't be that easy for a real event)

![Default Wazuh alerts](Wazuh_initial_investigation.png)
_What Wazuh flagged on its own. The level 12 alert stands out._

### Password spray: 4625 then 4624

```text
agent.name:win-victim and data.win.system.eventID:4625
```

Between **16:05:53 and 16:06:07**, there were **seven failed logons (Event ID 4625)** for `jsmith`. Expanding them showed:

| Field | Value | Meaning |
|---|---|---|
| `ipAddress` | 192.168.122.125 | An unrecognized source IP |
| `targetUserName` | jsmith | The account being targeted |
| `logonType` | 3 | Network logon (SMB) |
| `subStatus` | 0xc000006a | The account exists, the password was wrong |

The `subStatus` tells you what kind of guessing this is. `0xc000006a` on every attempt means someone was guessing passwords for a valid account. Guessing usernames would show `0xc0000064` (no such user) instead.

Seven failures in 14 seconds is faster than most people type, so this was a tool. Then, **two seconds after the last failure**, a **successful logon (Event ID 4624)** for `jsmith` from the **same IP**, also logon type 3. Repeated failures from one source followed by a success means the spray worked.

![Burst of failed logons](Password_Spray_Evidence1.png)
_Seven failed logons in 14 seconds_

![Failed logon detail](Wazuh_failed_logon_suspicousIP.png)
_One of the failed logons: network logon from 192.168.122.125, valid user, wrong password_

![Successful logon](Wazuh_succesful_login_evidence.png)
_The successful logon, two seconds after the last failure, from the same IP_

**What Wazuh did with it:** every failure raised its own alert (rule 60122, level 5, "Logon failure - Unknown user or bad password"), and the success raised rule 92652 (level 6). But **no rule tied the failures together as an attack.** An analyst would have to notice seven level-5 alerts in a row and connect them by hand. That's what I addressed in the end with a custom rule.

Rule 92652's description also says "possible pass-the-hash attack." That wasn't the case here: it was a normal password logon. The rule flags remote logons that use NTLM authentication, and a pass-the-hash attack produces the same kind of logon, so the rule can't tell the two apart. The description is a guess, not a conclusion. The context (seven failures right before it) is what matters here. 

### Discovery: whoami and net

```text
agent.name:win-victim and data.win.eventdata.image:*whoami.exe
```

This returned **nothing in the alerts index**. In the archives, the Sysmon Event ID 1 (process creation) was there: **`whoami /all` at 16:12:38**, launched by `powershell.exe`. Wazuh logged it but didn't flag it. **This was the only post-compromise step with no alert.**

The `net` commands did alert. `net localgroup administrators` at 16:13:45 raised rule 92033 (level 3, "Discovery activity spawned via powershell execution").

![whoami in the archives](wazuh_commandprompt_whoami.png)
_whoami /all was logged, but only the archives had it_

### Encoded PowerShell

```text
agent.name:win-victim and data.win.eventdata.commandLine:*EncodedCommand*
```

Wazuh caught this one on its own: rule **92057, level 12**, at 16:16:38, "Powershell.exe spawned a powershell process which executed a base64 encoded command." The command line only shows a base64 blob. Decoding it in CyberChef returned the original command (`whoami; Get-Process | Select-Object -First 5`), which confirmed what actually ran.

PowerShell's `-EncodedCommand` takes base64 of UTF-16LE text, so the CyberChef recipe is **From Base64**, then **Decode text (UTF-16LE)**.

![Encoded PowerShell alert](wazuh_base64_encodedcommand_log.png)
_Rule 92057 caught the encoded command_

![Decoding in CyberChef](base64_encoded_command.png)
_The base64 decodes to the command that ran_

### Backdoor account and privilege escalation

Searching for the account creation (Event ID 4720) and group changes (Event ID 4732):

```text
agent.name:win-victim and data.win.system.eventID:4720
agent.name:win-victim and data.win.system.eventID:4732
```

- **16:18:53–54, account created (4720):** rule 60109, level 8, "User account enabled or created", with `samAccountName: backdoor`.
- **Same moment, 4732 for the Users group:** rule 60170, level 5. Windows adds every new account to the Users group automatically, so this one is routine. It's a side effect of creating the account.
- **16:19:08, 4732 for the Administrators group:** rule **60154, level 12**, "Administrators Group Changed". This is the real finding: a brand-new account being made an admin.

Same Event ID, very different severity. Joining Users happens every time an account is created. Joining Administrators is a privilege change and worth checking out more closely. 

Searching Sysmon for the `net` processes showed the commands behind these events, including the failed first attempt:

```text
agent.name:win-victim and data.win.eventdata.image:*net.exe
```

| Time | Command | Result |
|---|---|---|
| 16:13:45 | `net localgroup administrators` | Discovery |
| 16:17:13 | `net user backdoor ... /add` | Failed (not elevated, no 4720) |
| 16:18:53 | `net user backdoor ... /add` | Account created |
| 16:19:08 | `net localgroup administrators backdoor /add` | Added to Administrators |

One action leaves evidence in two places: **Sysmon records the cause** (which process ran, with what command line) and the **Security log records the result** (the account now exists). Matching them by timestamp gives the full picture.

One more thing worth noting: the 16:19:08 command also triggered rules 92031 and 92033, both labeled "Discovery activity." But that command *changed* the Administrators group rather than just looking at it. The rules fire on any `net localgroup` command, so the label doesn't fit here. Reading the actual command line matters more than the rule name.

![Backdoor added to Administrators](wazuh_administratorsgroupchanged.png)
_The level 12 alert: backdoor added to the Administrators group_

### Scheduled task persistence

```text
agent.name:win-victim and data.win.system.eventID:4698
```

At **16:20:13**, Event ID 4698 (scheduled task created) raised rule 60228, **only level 4**. The task's XML in the `taskContent` field shows the command `powershell.exe` with the arguments `-NoProfile -WindowStyle Hidden`.

The name `WindowsUpdateCheck` is built to look harmless, but a real update task wouldn't run a hidden PowerShell window as SYSTEM every time someone logs in. That's persistence. The low default severity makes sense, since software creates scheduled tasks all the time, but it means an analyst has to read the task content to spot the bad one.

![Scheduled task created](wazuh_scheduledtaskcreation_log.png)
_A "Windows update" task that runs hidden PowerShell_

![Scheduled task created XML](task_scheduled_windowstyle_hidden_proof.png)
_XML that explains why this is malicious (-NoProfile -WindowStyle Hidden)_

### Port scan: not visible

```text
agent.name:win-victim and data.win.eventdata.ipAddress:192.168.122.125
```

Searching the archives for the attacker's IP during the scan window returned nothing. I'm guessing that is because endpoint logs (or at least these wazuh endpoint logs) don't show network scanning activity.

## Detection Coverage

| # | Time | Attack step | Event ID (source) | Key evidence | Wazuh alerted? | Rule / level / description |
|---|---|---|---|---|---|---|
| 1 | 16:01 | Port scan (nmap) | None | Nothing from 192.168.122.125 at scan time | No (not logged) | — |
| 2 | 16:05:53–16:06:07 | Password spray | 4625 (Security) | 7 failed type 3 logons for jsmith from 192.168.122.125 in 14 s; subStatus 0xc000006a | Per event only | 60122 / 5 / Logon failure. No correlation alert. |
| 3 | 16:06:09 | Successful login | 4624 (Security) | jsmith, type 3, same IP, 2 s after last failure | Yes | 92652 / 6 / Successful remote logon (NTLM) |
| 4a | 16:12:38 | Discovery: whoami | Sysmon 1 | `whoami /all`, parent powershell.exe | **No** | — |
| 4b | 16:13:45 | Discovery: net | Sysmon 1 | `net localgroup administrators`, parent powershell.exe | Yes | 92033 / 3 / Discovery activity via PowerShell |
| 5 | 16:16:38 | Encoded PowerShell | Sysmon 1 | `powershell.exe -EncodedCommand`, decoded in CyberChef | Yes | 92057 / 12 / Base64-encoded PowerShell |
| 6a | 16:17:13 | Account creation (failed) | Sysmon 1 | `net user backdoor ... /add`, access denied | — | — |
| 6b | 16:18:53 | Backdoor account created | Sysmon 1, 4720 | samAccountName backdoor | Yes | 60109 / 8; 60170 / 5 (routine Users group add) |
| 7 | 16:19:08 | Added to Administrators | Sysmon 1, 4732 | `net localgroup administrators backdoor /add` | Yes | 60154 / **12** / Administrators group changed |
| 8 | 16:20:13 | Scheduled task | 4698 (Security) | `\WindowsUpdateCheck` runs hidden PowerShell | Yes | 60228 / 4 / Scheduled task created |
| 9 | 18:53:47 | Spray re-run | 4625 (Security) | Same spray after deploying the custom rule | **Yes (custom)** | 100200 / **10** / Possible password spray |

## Timeline

| Time (CST) | Event | Source | ATT&CK |
|---|---|---|---|
| 16:01 | Port scan of the Windows host | Attacker notes (not logged) | T1046 |
| 16:05:53–16:06:07 | 7 failed SMB logons for jsmith | 4625 | T1110.003 |
| 16:06:09 | Successful SMB logon as jsmith | 4624 | T1078 |
| 16:12:38 | `whoami /all` | Sysmon 1 | T1033 |
| 16:13:45 | `net localgroup administrators` | Sysmon 1 | T1069.001 |
| ~16:14 | `systeminfo` | Attacker notes | T1082 |
| 16:16:38 | Encoded PowerShell command | Sysmon 1 | T1059.001, T1027 |
| 16:17:13 | Failed attempt to create `backdoor` | Sysmon 1 | T1136.001 |
| 16:18:53 | `backdoor` account created | Sysmon 1, 4720 | T1136.001 |
| 16:19:08 | `backdoor` added to Administrators | Sysmon 1, 4732 | T1098 |
| 16:20:13 | Scheduled task `WindowsUpdateCheck` created | 4698 | T1053.005 |

## Indicators of Compromise

| Type | Value | Where it was found |
|---|---|---|
| Source IP | 192.168.122.125 | 4625 / 4624 `ipAddress` |
| Compromised account | `jsmith` | 4625 / 4624 `targetUserName` |
| Created account | `backdoor` | 4720 `samAccountName`, 4732 |
| Scheduled task | `\WindowsUpdateCheck` | 4698 `taskName` |
| Command line | `powershell.exe -NoProfile -EncodedCommand ...` | Sysmon 1 `commandLine` |
| Task command | `powershell.exe -NoProfile -WindowStyle Hidden -Command whoami` | 4698 `taskContent` |

## Closing the Gap: A Custom Detection Rule

The spray was the clearest gap: Wazuh saw every failure but never recognized the pattern. I added a correlation rule to `/var/ossec/etc/rules/local_rules.xml` on the Wazuh server. I ssh'd into the wazuh server from my host Mint machine and ran the following command. Then updated the local_rules.xml as shown below.

```bash
ssh wazuh_user@192.168.122.147
sudo nano /var/ossec/etc/rules/local_rules.xml
```

![New wazuh Rule](new_wazuh_rule_for_password_sprays.png)


```xml
<group name="custom,windows,authentication_failures,">
  <rule id="100200" level="10" frequency="5" timeframe="60">
    <if_matched_sid>60122</if_matched_sid>
    <same_field>win.eventdata.ipAddress</same_field>
    <description>Possible password spray: 5+ failed logons from $(win.eventdata.ipAddress) within 60 seconds</description>
    <mitre>
      <id>T1110.003</id>
    </mitre>
  </rule>
</group>
```

What each line does:

- `id="100200"`: custom rules use IDs 100000 and up so they don't clash with built-in rules.
- `level="10"`: higher than a single failure (level 5), because a pattern of failures in such a short time span can be indicative of more than just a few typos.
- `frequency="5" timeframe="60"` with `if_matched_sid 60122`: fire when the built-in "Logon failure" rule matches 5 times within 60 seconds.
- `same_field win.eventdata.ipAddress`: only count failures from the same source IP. Five failures from five different machines can be normal noise; five from one machine in a short time span might not be.
- `$(win.eventdata.ipAddress)`: puts the attacker's IP in the alert text.
- `<mitre>`: tags the alert as T1110.003, Password Spraying.

I validated the file with `sudo /var/ossec/bin/wazuh-analysisd -t`, restarted the manager, and re-ran the same spray from Kali. Rules only apply to new events, so the original spray couldn't trigger it.

![Password spray attack number 2 from Kali](kali_attack_post_rulechange.png)
_Second password spray attack to test the new rule_

**Result:** at **18:53:47**, rule **100200** fired at **level 10**: "Possible password spray: 5+ failed logons from 192.168.122.125 within 60 seconds", tagged T1110.003.

![Custom rule firing](wazuh_newrule_working_evidence.png)
_The custom rule catching the re-run spray_

**Limits of this rule:** five failures in a minute is a starting threshold, not a tuned one. A slow spray, with one guess every few minutes, would stay under it. A spray spread across many source IPs would too. 

## Recommendations

### Containment and remediation

- Disable and delete the `backdoor` account, and confirm it's out of the Administrators group.
- Delete the `\WindowsUpdateCheck` scheduled task and check for other persistence.
- Reset `jsmith`'s password and review why the account was exposed.
- Investigate and block 192.168.122.125.

### Hardening

- Enforce stronger passwords. `Winter2026!` follows the season-plus-year pattern and is probably in many prebuilt password lists (seclists and other lists in kali)
- Restrict inbound SMB (445) to the hosts that actually need it.
- Don't rely on account lockout alone. Sprays are often designed to stay under the lockout threshold.

### Detection

- Keep rule 100200, tune its threshold after false-positive testing, and consider a second rule for the stronger signal: failures followed by a success from the same IP.
- Close the `whoami` gap carefully. Alerting on every `whoami` would be noisy, but several discovery commands from the same PowerShell session within a few minutes is a reasonable thing to flag. Most normal users probably aren't running `whoami` in powershell very often.
- Add network monitoring (e.g. Suricata which I have experience with in a TryHackMe lab on this blog) for activity endpoint logs can't see, like the port scan.

## Lessons Learned

- **Alerts aren't the whole picture.** The `whoami` command only existed in the archives. Without archiving turned on, there would have been no record of it in the SIEM at all.
- **Rule descriptions can mislead.** A password logon was labeled "possible pass-the-hash," and a command that changed the Administrators group was labeled "discovery." Read the raw fields, and use context clues.
- **Severity follows how normal something is.** Scheduled tasks and Users-group changes are routine, so their alerts are low. An analyst has to look inside them and correlate with other findings to piece the story together and tell normal from malicious.
- **Endpoint logs can't see everything.** The port scan left no trace on the endpoint. (again something like Suricata addresses this)

### Problems I hit while building

- **Half the disk missing:** Ubuntu's default LVM layout gave `/` only 24 GB of the 50 GB disk. I extended the logical volume to the full size in the installer.
- **Wazuh install failed:** the 642 MB `wazuh-manager` package kept failing mid-download with an I/O error. My host's VPN was interfering with large downloads from the VM. Turning it off and re-running the installer with `-o` fixed it.
- **Windows VM wouldn't start:** "only a single TPM non-proxy device is supported." virt-manager had already added a TPM for Windows 11, and I added a second one. So deleting one of them fixed it.
- **Host freezing:** three VMs plus the host caused my desktop to run out of RAM. I have 16 gigs of ddr5 and I had to lower the VMs' memory and shut Kali down whenever it wasn't needed. I lowered the ubuntu server to 6144mb (6gb), the Windows VM to 3072mb (3 gb), and the kali vm all the way down to 2048mb (2gb) which was fine because this was a simple attack and I only had one terminal open running one command at a time.
- **Access denied:** `net user ... /add` failed with System error 5 until I ran PowerShell as Administrator. (silly mistake. Should have been running powershell as admin from the get-go)

## References

- [Wazuh Quickstart](https://documentation.wazuh.com/current/quickstart.html)
- [Sysmon (Microsoft Sysinternals)](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon)
- [SwiftOnSecurity sysmon-config](https://github.com/SwiftOnSecurity/sysmon-config)
- [MITRE ATT&CK T1110.003: Password Spraying](https://attack.mitre.org/techniques/T1110/003/)
- [CyberChef](https://gchq.github.io/CyberChef/)
