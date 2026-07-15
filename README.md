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

[flag3-1]

An external SSH session onto 'rocky83' was identified as the operator's foothold in the investigation window. The 'it.admin' account authenticated over LogonType: Network from public RemoteIP 68.53.47.150, which deviates from the routine local logons that occur. The initiating process command line on the logon event showed /usr/sbin/sshd -D -R, meaning the SSH daemon was launched with reverse dynamic port forwarding, a signature move for establishing a tunnel back through an inbound session to maintain outbound reachability without opening additional firewall paths.





**Flag 4:**

**Flag 5:**

**Flag 6:**

**Flag 7:**

---

### Stage 03 // Privilege Escalation

*How the operator expanded access.*

**Flag 8:**

**Flag 9:**

**Flag 10:**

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
