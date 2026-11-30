---
title: "THM: Incident Handling with Splunk"
date: 2026-11-30 08:00:00 -0600
categories: [Blue Team, TryHackMe]
tags: [splunk, siem, incident-response, cyber-kill-chain, threat-intel, sysmon, suricata]
description: "Investigating a website defacement in Splunk, from the first scan to the attacker's infrastructure, mapped to the Cyber Kill Chain"
media_subpath: /assets/img/posts/thm-incident-handling-splunk/
---

| | |
|---|---|
| **Platform** | TryHackMe ([Incident Handling with Splunk](https://tryhackme.com/room/splunk201)) |
| **Type** | SOC investigation (SIEM) |
| **Tools** | Splunk, VirusTotal, Robtex, ThreatMiner, Hybrid Analysis |
| **Data sources** | `stream:http`, `suricata`, `fortigate_utm`, `iis`, Sysmon (`XmlWinEventLog`) |
| **Framework** | Cyber Kill Chain |

## Summary

The public website `imreallynotbatman.com`, hosted on a Joomla server at `192.168.250.70`, was defaced. The attacker scanned the site with Acunetix, brute-forced the Joomla admin login, then logged in with the recovered password from a second IP. They uploaded and ran a malicious executable (`3791.exe`) on the server, and the server then pulled a defacement image from attacker-controlled infrastructure. Threat intel tied the attacker IPs to a group using the `po1s0n1vy` name, with lookalike domains and malware staged for further attacks.

## Scenario

Wayne Enterprises' website was defaced, and the investigation had to find out who did it, how they got in, what they put on the server, and what infrastructure they used. All logs were in Splunk under `index=botsv1`. The web server under attack was `192.168.250.70`.

## Investigation

The sections below follow the order I investigated in. The Timeline section puts everything back in the order the attack actually happened.

### Reconnaissance: who was scanning the site?

I started broad to see which log sources had anything about the domain.

```spl
index=botsv1 imreallynotbatman.com
```

Four sources had events: `suricata`, `stream:http`, `fortigate_utm` and `iis`. HTTP traffic is the obvious place to look for whoever was hitting the site, so I narrowed to `stream:http`:

```spl
index=botsv1 imreallynotbatman.com sourcetype=stream:http
```

![Attacker IP addresses shown in the src_ip field](SuspectIpAddresses.png)
_40.80.148.42 accounts for about 93% of the traffic to the web server_

Two source IPs stood out: **40.80.148.42**, with about 93% of the traffic (17,483 events), and **23.22.63.114**. The 40.80.148.42 events included strings like "vulnerability scanner" and "third party scanning prohibited," which looks like a scanner. To confirm, I checked what the IDS saw from that IP:

```spl
index=botsv1 imreallynotbatman.com src=40.80.148.42 sourcetype=suricata
```

![alert.signature field](alert_signature_field_CVEs.png)
_Alert signature field showing an attempt to exploit a CVE_

![http user agent field](http_user_agent_acunetix.png)
_Checking out the http user agent field identified the scanner used as Acunetix_

![Fortigate firewall logs](fortigate_sqlinjection_logs.png)
_Fortigate logs showing what appears to be an automated scanner probing for SQL injection_

The `alert.signature` field showed an attempt to exploit **CVE-2014-6271 (Shellshock)**. That's a scanner throwing exploits at the server to see what sticks, not proof that it worked. The URLs in the Suricata logs showed the site runs **Joomla**. The `http_user_agent` field identified the scanner as **Acunetix**, a common commercial web vulnerability scanner. The FortiGate firewall also logged an `HTTP.URI.SQL.INJECTION` alert for traffic from 40.80.148.42, which fits an automated scanner probing for SQL injection.

**Conclusion:** 40.80.148.42 ran an Acunetix scan against the Joomla site, including exploit attempts.

### Exploitation: how did the attacker get in?

First I counted requests to the site by source IP:

```spl
index=botsv1 imreallynotbatman.com sourcetype=stream*
| stats count(src_ip) as Requests by src_ip
| sort - Requests
```

![Request count](request_counts.png)

This matched what recon showed: 40.80.148.42 sent most of the traffic, and most of it was POST requests. POSTs send data to the server, so I looked at what was being sent:

```spl
index=botsv1 sourcetype=stream:http dest_ip="192.168.250.70" http_method=POST
```

![Top url values for POST requests to the web server](UrlLogsJoomla.png)
_/joomla/administrator/index.php is the Joomla admin login page, a common brute-force target_

The top URIs were `/joomla/index.php/component/search`, `/joomla/index.php` and **`/joomla/administrator/index.php`**. The last one is the Joomla admin login page, a classic brute-force target, so I focused on it:

```spl
index=botsv1 imreallynotbatman.com sourcetype=stream:http dest_ip="192.168.250.70" uri="/joomla/administrator/index.php"
```

Then I laid out the submitted form data in a table to see the login attempts directly:

```spl
index=botsv1 sourcetype=stream:http dest_ip="192.168.250.70" http_method=POST uri="/joomla/administrator/index.php"
| table _time uri src_ip dest_ip form_data
```

![Brute Force Evidence](Brute_force_evidence.png)
_Evidence of a brute force attack. Note same username with different passwd values_

![http_user_agent field added](http_user_agent_creds.png)
_You can see that 23.22.63.114 was used to do the bruteforcing and then the 40.80.148.42 IP was used to actually submit a password attempt to the server._

Request after request used `username=admin` with a different `passwd` value each time: a brute-force attack. To pull out just the passwords, I used `rex`, which extracts part of a field with a regular expression and is built into Splunk:

```spl
index=botsv1 sourcetype=stream:http dest_ip="192.168.250.70" http_method=POST form_data=*username*passwd*
| rex field=form_data "passwd=(?<creds>\w+)"
| table src_ip creds
```

The regex captures the text after `passwd=` into a new field called `creds`. Adding `http_user_agent` to the table showed the split clearly:

![http_user_agent with creds field](Rex_password_extraction.png)

- **23.22.63.114** sent **142** password attempts using a **Python script** user agent: the automated brute force.
- **40.80.148.42** sent a **single** request from a normal Mozilla browser, using the one password that worked (redacted here).

**Conclusion:** the attacker brute-forced the admin login from 23.22.63.114, then switched to 40.80.148.42 and logged in by hand with the recovered credentials.

### Installation: what did they put on the server?

With admin access, the next question was whether the attacker uploaded anything. I searched for executables in HTTP traffic to the server:

```spl
index=botsv1 sourcetype=stream:http dest_ip="192.168.250.70" *.exe
```

![Files uploaded to the server](part_filename.png)


The `part_filename{}` field showed two uploaded files: **`3791.exe`** and **`agent.php`**. The `c_ip` field for `3791.exe` showed it came from **40.80.148.42**, the attacker's login IP.

![source for 3791.exe](c_ip.png)

An upload doesn't mean it ran, so I searched for the filename across all sources, including host logs:

```spl
index=botsv1 "3791.exe"
```

Several host-based sources mentioned it. Sysmon Event ID 1 records every process that starts, so it's the clearest proof of execution:

```spl
index=botsv1 "3791.exe" sourcetype="XmlWinEventLog" EventCode=1
```

![Command line logs providing evidence of execution of 3791.exe](Command_line.png)
_Evidence of execution provided by the CommandLine logs_

The `CommandLine` field confirmed `3791.exe` **ran on the server**. The same events gave:

- **MD5:** `AAE3F5A29935E6ABCC2C2754D12A9AF0`
- **User:** `NT AUTHORITY\IUSR`, the built-in account IIS uses for anonymous web requests. So the file was launched through the web server, not by someone logged in to Windows.

![MD5 Hash](md5_hash.png)

![User](User_ID.png)

VirusTotal flags the hash as malicious. One of its known names is `ab.exe`, the same name as the ApacheBench tool, probably to blend in.

![Virus Total on Hash](virus_total_results.png)

**Conclusion:** the attacker uploaded `3791.exe` (and `agent.php`) through their admin access and ran it on the server.

### Actions on Objectives: how was the site defaced?

I went back to Suricata, looking for external IPs talking to the server:

```spl
index=botsv1 dest=192.168.250.70 sourcetype=suricata
```

Nothing stood out, so I flipped the direction and looked at traffic **from** the server:

```spl
index=botsv1 src=192.168.250.70 sourcetype=suricata
```

![Destination IPs](dest_ip.png)

Both attacker IPs showed up as destinations. That's a red flag on its own: a web server answers requests, it normally doesn't start connections to random internet hosts. I checked what was going to each:

```spl
index=botsv1 src=192.168.250.70 sourcetype=suricata dest_ip=23.22.63.114
```

```spl
index=botsv1 src=192.168.250.70 sourcetype=suricata dest_ip=40.80.148.42
```

Traffic to 40.80.148.42 was heavy but nothing in the URLs stood out. Traffic to 23.22.63.114 included two PHP files and an image: **`poisonivy-is-coming-for-you-batman.jpeg`**. To find where it came from:

```spl
index=botsv1 url="/poisonivy-is-coming-for-you-batman.jpeg" dest_ip="192.168.250.70"
| table _time src dest_ip http.hostname url
```

![Table showing source of poisonivy jpeg](poison-ivy_origin.png)

The server downloaded the image from **`prankglassinebracket.jumpingcrab.com`**.

**Conclusion:** after compromising the server, the attacker had it fetch the defacement image from their own host.

### Command and Control: what infrastructure did they use?

`jumpingcrab.com` is a dynamic DNS provider, which attackers use so they can change which IP a hostname points to without changing their malware or scripts. FortiGate logs show what the domain resolved to:

```spl
index=botsv1 sourcetype=fortigate_utm "poisonivy-is-coming-for-you-batman.jpeg"
```

![Fortigate DNS](fortigate_utm_DNS.png)

This tied `prankglassinebracket.jumpingcrab.com` to **23.22.63.114**, confirming it as the attacker's command-and-control host.

### Weaponization: what else had the attacker prepared? (OSINT)

This phase happens before an attack, so it's not in our logs. I used threat intel sites to look up the attacker's infrastructure.

- **Robtex** on `23.22.63.114`: the IP belongs to an Amazon EC2 instance and is linked to several domains that look like Wayne Enterprises' own domains. Lookalike domains are typically set up for phishing or redirects.
- **VirusTotal** on the same IP showed the same lookalike domains.
- One domain in the Robtex results stood out: **`www.po1s0n1vy.com`**. VirusTotal's passive DNS for it lists **23.22.63.114**, linking the IP to a group operating under the `po1s0n1vy` name. Both Robtex and VirusTotal corroborate this

![Virus Total](VirusTotalcorrob.png)
_Virus Total_

![Robtex](Robtex_attacker_IP.png)
_Robtex_

### Delivery: what malware is linked to the attacker? (OSINT)

- **ThreatMiner** on `23.22.63.114` listed three files tied to the IP, including MD5 **`c99131e0169171935c5ac32615ed6261`**. (ThreatMiner was down when I did this, so I used the room's example data.)
- **VirusTotal** identifies that hash as **`MirandaTateScreensaver.scr.exe`**, a backdoor/RAT that uses UDP for command and control. Its Relations tab lists 23.22.63.114.
- **Hybrid Analysis** linked the same hash to the same IP and listed more malicious indicators.

![Virus Total results for the MD5 Hash](Threatminer_hash_virustotal_results.png)

![Hybrid analysis](Hybrid_analysis_chart.png)

![Hybrid analysis](hybrid_analysis_indicators2.png)

![Hybrid analysis](Hybrid_analysis_indicators.png)

This malware wasn't seen on the server. The likely reading is that it was a backup delivery method (for example, sent through phishing from the lookalike domains) in case the website attack failed.

## Timeline

The attack in kill chain order:

| Phase | What happened | Evidence |
|---|---|---|
| Weaponization | Attacker set up lookalike domains and dynamic DNS on 23.22.63.114 | Robtex, VirusTotal |
| Delivery | Backup malware (`MirandaTateScreensaver.scr.exe`) staged on attacker infrastructure | ThreatMiner, VirusTotal, Hybrid Analysis |
| Reconnaissance | Acunetix scan of the Joomla site from 40.80.148.42, incl. Shellshock and SQL injection probes | `stream:http`, `suricata`, `fortigate_utm` |
| Exploitation | 142-attempt brute force of the Joomla admin login from 23.22.63.114 (Python script) | `stream:http` form_data |
| Exploitation | Successful admin login from 40.80.148.42 (browser) | `stream:http` |
| Installation | `3791.exe` and `agent.php` uploaded from 40.80.148.42 | `stream:http` part_filename |
| Installation | `3791.exe` executed as `NT AUTHORITY\IUSR` | Sysmon Event ID 1 |
| Command & Control | Server connects out to `prankglassinebracket.jumpingcrab.com` (23.22.63.114) | `suricata`, `fortigate_utm` |
| Actions on Objectives | Server downloads `poisonivy-is-coming-for-you-batman.jpeg`; site defaced | `stream:http` |

## Indicators of Compromise

| Type | Value | Where it was found |
|---|---|---|
| IP | `40.80.148.42` | Scanning, admin login, file upload (`stream:http`, `suricata`) |
| IP | `23.22.63.114` | Brute force; C2 and defacement image host (`stream:http`, `fortigate_utm`) |
| Domain | `prankglassinebracket.jumpingcrab.com` | Defacement image source (`stream:http`, `fortigate_utm`) |
| Domain | `po1s0n1vy.com` | Linked to 23.22.63.114 (Robtex, VirusTotal) |
| File | `3791.exe`, MD5 `AAE3F5A29935E6ABCC2C2754D12A9AF0` | Uploaded and executed on the server (Sysmon) |
| File | `agent.php` | Uploaded to the server (`stream:http`) |
| File | `poisonivy-is-coming-for-you-batman.jpeg` | Defacement image (`stream:http`) |
| File | `MirandaTateScreensaver.scr.exe`, MD5 `c99131e0169171935c5ac32615ed6261` | Associated malware (ThreatMiner, VirusTotal) |
| User agent | Acunetix | Scanner traffic from 40.80.148.42 |

## Recommendations

### Containment and remediation

- **Take the server offline and rebuild it from a clean image.** Code ran on it as the web server account, so cleaning up the known files isn't enough to trust it again.
- **Reset the Joomla admin password** and any other credentials stored on the server, and rename or remove the default `admin` account.
- **Block the IOCs** above at the firewall and DNS: both IPs and both domains.
- **Lock down the admin panel:** account lockout after a few failed logins, MFA, and access only from internal or VPN IPs. Any of these would have stopped this attack.
- **Restrict outbound traffic from the web server.** It had no reason to connect to the internet on its own; egress filtering would have blocked both the C2 traffic and the image download.
- **Patch Joomla and its extensions,** and consider a WAF in front of the site to block scanners like Acunetix.
- **Watch for phishing** from the lookalike domains, since the attacker had backup malware ready.

### Detection

Starting points for alerts that would have caught this earlier. Thresholds would need tuning against normal traffic.

**Brute force against the admin login:** many POSTs to the login page from one IP in a short window.

```spl
index=botsv1 sourcetype=stream:http http_method=POST uri="/joomla/administrator/index.php"
| bin _time span=5m
| stats count by _time src_ip
| where count > 20
```

**Web server starting outbound connections:** the server should almost never be the source of connections to the internet.

```spl
index=botsv1 sourcetype=suricata src=192.168.250.70 NOT dest=192.168.0.0/16
| stats count by dest_ip
```

**Processes launched by the web server account:** IIS's anonymous account running an `.exe` is a strong sign of a web shell or uploaded malware.

```spl
index=botsv1 sourcetype="XmlWinEventLog" EventCode=1 User="NT AUTHORITY\\IUSR"
| table _time Image CommandLine ParentImage
```

## Lessons Learned

- **Follow traffic in both directions.** Looking only at what came into the server showed nothing for the defacement. Flipping to traffic leaving the server is what found the image and the C2 domain.
- **An upload isn't execution.** The HTTP logs showed the file arrived; only Sysmon Event ID 1 proved it ran, and also gave the hash and the user.
- **Logs only cover part of the kill chain.** Weaponization and Delivery happened before the attacker touched the network, so they could only be investigated through threat intel.


## References

- [TryHackMe: Incident Handling with Splunk](https://tryhackme.com/room/splunk201)
- [VirusTotal](https://www.virustotal.com), [Robtex](https://www.robtex.com), [ThreatMiner](https://www.threatminer.org), [Hybrid Analysis](https://www.hybrid-analysis.com)
