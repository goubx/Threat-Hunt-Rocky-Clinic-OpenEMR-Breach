# 🛡️ Threat Hunt Report // Rocky Clinic OpenEMR Breach

### Quiet Compromise of a Cloud Hosted EHR Platform

---

## 📌 Executive Summary

*Pre-hunt framing (to be finalized post-hunt):*

Rocky Clinic runs OpenEMR, a cloud hosted electronic health record platform on Docker, handling patient data and clinical workflow. Earlier in February 2026 they identified a security incident. The initial access path is unknown at the start of this hunt. This one began quietly, no ransomware, no alerts, no outage. Early activity inside the application looked like ordinary administration, but the pattern was deliberate reconnaissance of identities, data, and workflows before a pivot to the underlying host. This is the reconstruction of the whole arc: what the attacker learned, how they expanded access, how a low noise look around turned into full operational compromise, and how data left the environment.

---

## 🗂️ Environment

**Organization:** Rocky Clinic
**Platform:** OpenEMR (Electronic Health Records) on Docker
**Telemetry:** Microsoft Sentinel
**Investigation Window:** 2026-02-04 00:00 UTC to 2026-02-14 00:00 UTC
**Profile:** No ransomware, no alerts, no outage
**Initial Access:** Unknown at start
**Difficulty:** Intermediate

*Note: Schema is not pre disclosed. Table discovery via `take 1` and `getschema` is part of the work. Some answers live in process telemetry, others in alert and other tables. Every query bounded to the 04 to 14 February 2026 window.*

---

## 🎯 Hunt Stages

*[ gate + 8 phases, 29 flags total ]*

| Stage | Focus |
|---|---|
| 00 | Mission Brief (gate) |
| 01 | Asset Validation |
| 02 | Discovery |
| 03 | Privilege Escalation |
| 04 | Staging |
| 05 | Persistence |
| 06 | Command and Control |
| 07 | Exfiltration |
| 08 | Defense Evasion |

---

## 🚩 Flag by Flag Findings

### Stage 01 // Asset Validation

*Anchor the host and confirm what is running.*

**Flag 1:Initial Asset Anchor**

I must begin by investigating the path of initial access. To be able to determine how this was done, I will first need to discover the compromised host. I will look over the logs and security alerts to determine the device's Fully Qualified Doamin Name (FQDN)

```kql
search "OpenEMR"
| take 20
```
[flag1]

**rocky83.zi5bvzlx0idetcyt0okhu05hda.cx.internal.cloudapp.net**

**Flag 2:Hosting Model Confirmation**

After confirmation of the compromised host, I must enumerate further to see which container the device is running on. I already know the cloud environment is run on Azure, but I need the infrastructure layer that runs OpenEMR's code.

```kql
DeviceProcessEvents
| where DeviceName startswith "rocky83"
| where ProcessCommandLine has_any ("Docker", "kube", "Podman")
| take 20
| project TimeGenerated, AccountDomain, AccountName, ProcessCommandLine
```

[flag2]


**Docker**

---

### Stage 02 // Discovery

*The operator's quiet reconnaissance of the environment.*


**Flag 3:First Behavioural Tell**

I need to identify the first successful remote login and the initial commands the attacker entered.

```kql
DeviceLogonEvents
| where DeviceName startswith "rocky83"
| where AccountName contains "it.admin"
```

In the operator's re-entry session on 2026-02-08 16:25:30 UTC, the first interactive command was w, a native Linux binary that lists currently logged-in users and what each one is running. The command ran as ProcessId 17507 under the login shell (InitiatingProcessParentId 17364), a classic pre-action check to make sure no legitimate administrators were watching before proceeding. Bare w with no arguments, the smallest possible footprint for the enumeration. Maps to MITRE T1033 System Owner/User Discovery.

**17507**

[flag3]

**Flag 4:Session Boundary Fingerprint**

```kql
DeviceProcessEvents
| where DeviceName startswith "rocky83"
| where AccountName == "it.admin"
| where InitiatingProcessParentId == 17364 or InitiatingProcessId == 17364
| where FileName !in ("systemd", "sshd", "bash")
| project TimeGenerated, FileName, ProcessCommandLine, ProcessId, SHA256
| order by TimeGenerated desc
| take 10
```
[flag4]

The operator's final interactive command in the suspicious session was docker ps at 2026-02-08 16:34:52 UTC, followed one second later by a sudo docker ps retry (same command, elevated). This bookends the session that Q3's w opened, a classic operator pattern: check who else is on the box on the way in, verify state on the way out. The bare docker ps was the operator's actual intent, checking which containers were currently running before dropping the connection. Everything after these two calls is systemd and sshd teardown, not operator driven. The focus on Docker container state matters given the runtime hosts the entire OpenEMR application stack.

**a7b78ff3f501951cd8455697ef1b6dc1832ae42a9433926a8504d6ad719d729d**

**Flag 5:Account Name Attribution**

Anomalous remote logons appear in the window. Identify the account name behind the suspicious remote sessions.

```kql
DeviceLogonEvents
| where DeviceName startswith "rocky83"
| where AccountName == "it.admin"
| where LogonType == "Network"
| project TimeGenerated, AccountDomain, AccountName, ActionType
```
[flag5] 

**it.admin**

**Flag 6:Environment Confirmation**

In the first session the operator fingerprinted the host by reading release files under /etc. How many distinct /etc release files did they read in that single fingerprinting action?

```kql
DeviceProcessEvents
| where DeviceName == "rocky83"
| where AccountName == "it.admin"
| where InitiatingProcessCommandLine has "/etc" or ProcessCommandLine has "release"
| project TimeGenerated, AccountDomain, AccountName, ActionType, InitiatingProcessAccountDomain, ProcessCommandLine
| distinct InitiatingProcessAccountDomain, ProcessCommandLine
```

[flag6]

**cat /etc/os-release /etc/redhat-release /etc/rocky-release /etc/system-release**
**ANSWER: 4**


**Flag 7:Platform Reality Check**

What operating system distribution hosts the platform, as recorded by the EDR?

```kql
DeviceInfo
| where DeviceName contains "rocky"
| project OSDistribution
| distinct OSDistribution
```

[flag7]

To figure out the Operating system that hosts the platform, I needed to get information on the device itself by looking at the DeviceInfo table. Already having confirmed that 'rocky38' was the corrupt device, that was all that was needed to discover the information on the device.

**RockyLinux**

---

### Stage 03 // Privilege Escalation

*How the operator expanded access.*

**Flag 8:Crossing the Trust Line**

The attacker drops the guardrails, moving from constrained admin into a fully privileged interactive shell. What input made that transition?

```kql
DeviceProcessEvents
| where DeviceName contains "rocky"
| where AccountName == "it.admin"
| where ProcessCommandLine has_any ("sudo", "root", "su")
| project TimeGenerated, AccountDomain, AccountName, ProcessCommandLine, FileName
| order by TimeGenerated asc
```

[flag8]

The command that dropped the guardrails was 'sudo -i'. Once this command is executed, it enables persistent root shell access, no longer requiring the user to log in as root for every command as long as they don't exit or close the terminal window.

**sudo -i**

**Flag 9:Runtime Layer Interrogation**

Straight after escalating, the operator checks control over the application's execution layer before touching data. What command interrogated the database container under full privilege?

```kql
DeviceProcessEvents
| where DeviceName contains "rocky"
| where AccountName == "root"
| where ProcessCommandLine has_any ("docker inspect")
| project TimeGenerated, AccountDomain, AccountName, ProcessCommandLine, FileName
| order by TimeGenerated asc
```

[flag9]

Immediately after escalating to root, the operator ran docker inspect openemr-mariadb at 2026-02-06 20:28:29 UTC. This is the bare form of the command, no --format filter, no field extraction, meaning the operator dumped the entire container configuration in one call: environment variables (potentially including DB credentials), mount points (revealing where the patient data volume lives on the host filesystem), network settings, and secrets. This came at the tail end of a broader reconnaissance arc that also inspected the nginx web tier (openemr-nginx) and the application container (openemr-app), building a full map of the OpenEMR container stack before touching any data. Maps to MITRE T1613 Container and Resource Discovery.

**docker inspect openemr-mariadb**

**Flag 10:The Single File That Explains Everything**








**Flag 11:**

---

### Stage 04 // Staging

*How and where data was prepared for movement.*

**Flag 12:**

**Flag 13:**

**Flag 14:**

**Flag 15:**

---

### Stage 05 // Persistence

*What the operator left behind to stay resident.*

**Flag 16:**

**Flag 17:**

**Flag 18:**

**Flag 19:**

---

### Stage 06 // Command and Control

*How outbound control was established.*

**Flag 20:**

**Flag 21:**

**Flag 22:**

**Flag 23:**

---

### Stage 07 // Exfiltration

*How the staged data left the environment.*

**Flag 24:**

**Flag 25:**

**Flag 26:**

---

### Stage 08 // Defense Evasion

*How the operator covered the trail.*

**Flag 27:**

**Flag 28:**

**Flag 29:**

*(Each flag: screenshot, KQL used, finding. Flag distribution above is an estimate, adjust as the hunt reveals actual stage counts.)*

---

## 🕒 Timeline

| Time (UTC) | Host | Event |
|---|---|---|
|            |      |       |

---

## 🧭 MITRE ATT&CK Mapping

| Flag | Tactic | Technique |
|---|---|---|
| 1  |  |  |
| 2  |  |  |
| 3  |  |  |
| 4  |  |  |
| 5  |  |  |
| 6  |  |  |
| 7  |  |  |
| 8  |  |  |
| 9  |  |  |
| 10 |  |  |
| 11 |  |  |
| 12 |  |  |
| 13 |  |  |
| 14 |  |  |
| 15 |  |  |
| 16 |  |  |
| 17 |  |  |
| 18 |  |  |
| 19 |  |  |
| 20 |  |  |
| 21 |  |  |
| 22 |  |  |
| 23 |  |  |
| 24 |  |  |
| 25 |  |  |
| 26 |  |  |
| 27 |  |  |
| 28 |  |  |
| 29 |  |  |

---

## 🔑 Indicators of Compromise

| Type | Value | Notes |
|---|---|---|
|      |       |       |

---

## ⚖️ Judgement & Response

**Attack chain:**

**What really happened:**

**How it was hidden:**

**Response actions (NIST SP 800-61):**

*Containment:*

*Eradication:*

*Recovery:*

*Lessons Learned:*
