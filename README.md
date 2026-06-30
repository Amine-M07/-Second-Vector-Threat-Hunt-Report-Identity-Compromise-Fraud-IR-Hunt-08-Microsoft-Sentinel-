# 🏦 Second Vector — Threat Hunt Report: Identity Compromise & Fraud
### IR Hunt 08 · Microsoft Sentinel
**Microsoft Sentinel · KQL · Microsoft Entra ID · MITRE ATT&CK**

![Severity](https://img.shields.io/badge/Severity-Critical-red?style=flat-square)
![Status](https://img.shields.io/badge/Status-Resolved-brightgreen?style=flat-square)
![Platform](https://img.shields.io/badge/Platform-Microsoft%20365%20%2F%20Entra%20ID-blue?style=flat-square)
![Questions](https://img.shields.io/badge/flags-37-orange?style=flat-square)
![Phases](https://img.shields.io/badge/Phases-7-purple?style=flat-square)

<img width="1672" height="941" alt="hunt8" src="https://github.com/user-attachments/assets/9f680499-77f3-493f-a261-f3171df93703" />


---

**Participant:** Amine Mouammine

**Date:** June 2026

## Platforms and Languages Leveraged

**Platforms:**

* Microsoft Sentinel
* Microsoft Defender XDR / Entra ID Protection
* Log Analytics Workspace

**Languages/Tools:**

* Kusto Query Language (KQL) across `SigninLogs`, `AADUserRiskEvents`, `IdentityInfo`, `MicrosoftGraphActivityLogs`, `EmailEvents`, `CloudAppEvents`, `OfficeActivity`

---

# 📖 **Scenario**

Overnight, Microsoft Entra ID Protection raised Incident 87241 against a finance user, `m.smith@lognpacific.org`, for a single anonymous-IP sign-in. The night shift rated it **Low**, found nothing actionable, and left it in the queue.

This one was cloud-only. No malware to reverse, no endpoint to image. Everything the attacker did, they did through identity, mail, files, and cloud services — every action leaving a trace in a different table.

**What we did not yet know:**

* Whether the Low rating was right, or whether the machine dismissed a full compromise
* What the operator did once inside, and what they took
* What persisted, and whether it still acts with nobody signed in
* Who else was drawn into the fraud, and how

Evidence sits across the Sentinel workspace. The investigation window is **11 June 2026, 03:00–13:00 UTC**, widened to **10 June 2026, 20:00 UTC** where the evidence demanded it.

🎯 Your job is simple: Prove what really happened.

🧭 Follow the signs. Trust the data. Question everything.

---

## 📋 Summary of Findings

| Flag | Objective | Finding |
| :--- | :--- | :--- |
| **01** | The Compromised Principal | `m.smith@lognpacific.org` |
| **02** | The Flagged Source | `103.69.224.136` |
| **03** | The Client OS | `Linux` |
| **04** | The Stored Detection Type | `anonymizedIPAddress` |
| **05** | Audit the Verdict | `dismissed` (7 of 8 risk events) |
| **06** | Live Exposure | `enabled` |
| **07** | How the Session Beat MFA | `singleFactorAuthentication` |
| **08** | The Control Surface That Let Them In | `One Outlook Web` |
| **09** | Failed Attempts Before Entry | `2` |
| **10** | Blast Radius of One Token | `7` |
| **11** | One Continuous Session | `005d431a-380b-1f5e-e554-16d5010dc28e` |
| **12** | MFA-Posture Profiling | `userRegistrationDetails` |
| **13** | Group Enumeration | `/v1.0/me/memberOf` |
| **14** | The Fraudulent Request | `Updated Banking Details - Pacific IT Monthly` |
| **15** | The Thread They Mined | `Re: Q1 Vendor Payment Schedule - Review Required` |
| **16** | The Fraud Target | `j.reynolds@lognpacific.org` |
| **17** | Second Channel Reinforcement | `Microsoft Teams` |
| **18** | The Concealment Rule | `Invoice Processing` |
| **19** | Where the Hidden Mail Goes | `MoveToFolder: Archive` — evade detection, maintain access |
| **20** | The Exfiltration Rule | `merovingian1337@proton.me` |
| **21** | Who Both Rules Target | `j.reynolds@lognpacific.org` — suppress invoice verification alerts |
| **22** | The Exfil Operation | `FileDownloaded`, filtered against `FileAccessed` |
| **23** | Volume Taken | `3` — deliberate pull of specific items |
| **24** | The Credential Document | `VPN-Access-Credentials.txt` |
| **25** | The Vault Pointer | `yomark.pdf` |
| **26** | Disprove the Innocent Explanation | `0` MFA-satisfied events |
| **27** | Catch the Plant | `Microsoft Flow Portal` |
| **28** | The Cause Behind the Forward | `MicrosoftGraphActivityLogs` |
| **29** | Prove It With the Sequence | Graph call recorded first |
| **30** | The Automation Source IP | `20.150.129.194` |
| **31** | The Automation Identity | `7ab7862c-4c57-491e-8a45-d52a7e023983` |
| **32** | Name the Abused Service | `Power Automate` |
| **33** | One Actor, Every Source | `7` distinct log sources |
| **34** | Containment Ordering | Revoke the session |
| **35** | Where the Flow Is Removed | `Power Platform admin center` |
| **36** | The Control That Never Fired | `notApplied` — policy was never triggered |
| **37** | Why Revoke Before Reset | Active sessions survive a reset; revoke first |

---

## 🟦 Flag 01 – The Compromised Principal

**Objective:** Open the incident and identify the full UPN of the account it fired on.

🕵️ **Query used:**
```kql
SigninLogs
| where TimeGenerated between (datetime(2026-06-11T03:00:00Z) .. datetime(2026-06-11T13:00:00Z))
| where UserPrincipalName startswith "m.smith"
| project TimeGenerated, UserPrincipalName
| take 1
```

🧠 **Thought process:** Scoping `SigninLogs` to the intrusion window and the finance principal named in Incident 87241's Evidence and Response pane confirmed the account immediately.

<img width="1161" height="155" alt="Q01 - The Compromised Principal" src="https://github.com/user-attachments/assets/9fe207da-4b82-42e7-b0af-1b111559376e" />


**Finding: `m.smith@lognpacific.org`**

---

## 🟦 Flag 02 – The Flagged Source

**Objective:** Identify the IP address the flagged sign-in came from.

🕵️ **Query used:**
```kql
SigninLogs
| where TimeGenerated between (datetime(2026-06-11T03:00:00Z) .. datetime(2026-06-11T13:00:00Z))
| where UserPrincipalName startswith "m.smith"
| project TimeGenerated, UserPrincipalName, IPAddress
```

🧠 **Thought process:** Projecting `IPAddress` across all sign-ins from the principal in-window surfaced a single repeating source address tied to every event.

<img width="923" height="270" alt="Q02 - The Flagged Source" src="https://github.com/user-attachments/assets/2e1e5f24-63e4-4ea9-a140-d80e8eb324cb" />


**Finding: `103.69.224.136`**

---

## 🟦 Flag 03 – The Client OS

**Objective:** Read the user-agent on the flagged sign-in and identify the client OS.

🕵️ **Query used:**
```kql
SigninLogs
| where TimeGenerated between (datetime(2026-06-11T03:00:00Z) .. datetime(2026-06-11T13:00:00Z))
| where UserPrincipalName startswith "m.smith"
| where RiskLevelDuringSignIn == "low" or RiskEventTypes contains "anonymous"
| project TimeGenerated, UserAgent, DeviceDetail.operatingSystem, DeviceDetail.browser
```

🧠 **Thought process:** The `DeviceDetail.operatingSystem` field paired with the raw user-agent string confirmed the client consistently reported as Linux running Chrome — not the user's normal endpoint profile.

<img width="880" height="267" alt="03----Q03 - The Client OS" src="https://github.com/user-attachments/assets/481757c0-abe4-4619-9f15-6ef3fd906c40" />


**Finding: `Linux`**

---

## 🟦 Flag 04 – The Stored Detection Type

**Objective:** Pull the risk telemetry and give the detection type as stored, not the friendly incident title.

🕵️ **Query used:**
```kql
AADUserRiskEvents
| where TimeGenerated between (datetime(2026-06-11T03:00:00Z) .. datetime(2026-06-11T13:00:00Z))
| where UserPrincipalName startswith "m.smith"
| project TimeGenerated, UserPrincipalName, RiskEventType, DetectionTimingType, RiskLevel
```

🧠 **Thought process:** `AADUserRiskEvents` stores the raw machine-readable detection type independent of the incident's display name, returning the token used internally by Entra ID Protection.

<img width="944" height="239" alt="Q04 - The Stored Detection Type" src="https://github.com/user-attachments/assets/e1ff6726-c979-44cc-b2bb-a683fa9b4490" />


**Finding: `anonymizedIPAddress`**

---

## 🟦 Flag 05 – Audit the Verdict

**Objective:** Aggregate all risk detections on this user by state and identify where most of them ended up.

🕵️ **Query used:**
```kql
AADUserRiskEvents
| where UserPrincipalName startswith "m.smith"
| summarize EventCount = count() by RiskState
| sort by EventCount desc
```

🧠 **Thought process:** Aggregating by `RiskState` across all of this user's history, not just the flagged window, showed 7 prior detections dismissed against only 1 left atRisk — a pattern of risk fatigue that let this account's alerts get waved through repeatedly before this incident.

<img width="1171" height="178" alt="Q05 - Audit the Verdict" src="https://github.com/user-attachments/assets/0ed84f3a-6e84-4f6f-bf27-50c79c67dacb" />


**Finding: `dismissed` (7 of 8)**

---

## 🟦 Flag 06 – Live Exposure

**Objective:** Check the asset record on the incident and report the account's current status.

🕵️ **Query used:**
```kql
IdentityInfo
| where TimeGenerated between (datetime(2026-06-11T03:00:00Z) .. datetime(2026-06-11T13:00:00Z))
| where AccountUpn startswith "m.smith"
| summarize arg_max(TimeGenerated, *) by AccountUpn
| project TimeGenerated, AccountUpn, IsAccountEnabled
```

🧠 **Thought process:** `IdentityInfo` confirmed the account was still fully active and enabled at the time of the hunt — no automated containment had been applied despite the prior risk history.

<img width="1223" height="198" alt="Q06 - Live Exposure" src="https://github.com/user-attachments/assets/ea5e6e9e-abf2-4fe0-a1e0-e93e67186bbe" />


**Finding: `enabled`**

---

## 🟦 Flag 07 – How the Session Beat MFA

**Objective:** Pull the successful sign-ins from the flagged address and identify the field that explains how MFA was bypassed.

🕵️ **Query used:**
```kql
IdentityInfo
SigninLogs
| where TimeGenerated between (datetime(2026-06-11T03:00:00Z) .. datetime(2026-06-11T13:00:00Z))
| where UserPrincipalName startswith "m.smith"
| project TimeGenerated, AuthenticationRequirement
```

🧠 **Thought process:** Every successful sign-in from this address carried `AuthenticationRequirement = singleFactorAuthentication` — meaning the session rode in on a prior MFA claim rather than completing a fresh challenge, the exact mechanism that let a foreign session through a tenant that enforces MFA.

<img width="1188" height="194" alt="Q07 - How the Session Beat MFA" src="https://github.com/user-attachments/assets/3a1a64f2-f4f0-4402-abee-7dbe44ada3a9" />


**Finding: `singleFactorAuthentication`**

---

## 🟦 Flag 08 – The Control Surface That Let Them In

**Objective:** Order the sign-ins from the flagged address and name the app on the first successful one.

🕵️ **Query used:**
```kql
SigninLogs
| where TimeGenerated between (datetime(2026-06-11T03:00:00Z) .. datetime(2026-06-11T13:00:00Z))
| where UserPrincipalName startswith "m.smith"
| project TimeGenerated, AuthenticationRequirement, AuthenticationDetails, AppDisplayName
| take 1
```

🧠 **Thought process:** Ordering chronologically and inspecting `AuthenticationDetails`, the first successful sign-in landed through **One Outlook Web**, with `authenticationMethod: "Previously satisfied"` — the application that actually let the attacker establish a foothold.

<img width="1182" height="244" alt="Q08 - The Control Surface That Let Them In" src="https://github.com/user-attachments/assets/b24dc9c7-fdd3-47d4-96a9-e4beab4821e8" />


**Finding: `One Outlook Web`**

---

## 🟦 Flag 09 – Failed Attempts Before Entry

**Objective:** Count bad-password failures from the same address before the session took.

🕵️ **Query used:**
```kql
let FlaggedIP = toscalar(
    SigninLogs
    | where TimeGenerated between (datetime(2026-06-11T03:00:00Z) .. datetime(2026-06-11T13:00:00Z))
    | where UserPrincipalName startswith "m.smith"
    | where RiskLevelDuringSignIn == "low" or RiskEventTypes contains "anonymous"
    | take 1
    | project IPAddress
);
SigninLogs
| where TimeGenerated between (datetime(2026-06-10T20:00:00Z) .. datetime(2026-06-11T13:00:00Z))
| where IPAddress == FlaggedIP
| where ResultType == "50126"
| count
```

🧠 **Thought process:** Widening the window to catch activity the evening before and filtering on `ResultType == "50126"` (invalid username/password) isolated exactly two failed credential attempts from the flagged IP before the successful logon.

<img width="1207" height="132" alt="Q09 - Failed Attempts Before Entry" src="https://github.com/user-attachments/assets/5efc90c2-e840-4f5d-96b0-5e4b6bd3abc1" />


**Finding: `2`**

---

## 🟦 Flag 10 – Blast Radius of One Token

**Objective:** Count the distinct applications the session reached with no re-prompt.

🕵️ **Query used:**
```kql
SigninLogs
| where TimeGenerated between (datetime(2026-06-11T03:00:00Z) .. datetime(2026-06-11T13:00:00Z))
| where UserPrincipalName startswith "m.smith"
| where IPAddress == "103.69.224.136"
| where ResultType == "0"
| summarize DistinctApps = dcount(AppDisplayName)
```

🧠 **Thought process:** Counting distinct `AppDisplayName` values across successful sign-ins from the attacker's IP showed the single-factor session reached 7 separate applications without a fresh authentication prompt — a wide blast radius from one compromised token.

<img width="1224" height="156" alt="Q10 - Blast Radius of One Token" src="https://github.com/user-attachments/assets/99d0b07f-0c6f-4acb-95d8-5f010294df57" />


**Finding: `7`**

---

## 🟦 Flag 11 – One Continuous Session

**Objective:** Find the identifier shared between the sign-in record and later activity, tying it all to one session.

🕵️ **Query used:**
```kql
SigninLogs
| where TimeGenerated between (datetime(2026-06-11T03:00:00Z) .. datetime(2026-06-11T13:00:00Z))
| where UserPrincipalName startswith "m.smith"
| where IPAddress == "103.69.224.136"
| where ResultType == "0"
| project SessionId
```

🧠 **Thought process:** `SessionId` repeated identically across every successful sign-in from this IP, giving a single GUID to pivot the entire downstream investigation against.

<img width="1217" height="170" alt="Q11 - One Continuous Session" src="https://github.com/user-attachments/assets/99d73177-afc6-4944-a5b8-f1f4bdb25126" />


**Finding: `005d431a-380b-1f5e-e554-16d5010dc28e`**

---

## 🟦 Flag 12 – MFA-Posture Profiling

**Objective:** Identify the Graph reports resource the attacker queried early in the session to profile the account's auth posture.

🕵️ **Query used:**
```kql
MicrosoftGraphActivityLogs
| where TimeGenerated between (datetime(2026-06-10T20:00:00Z) .. datetime(2026-06-11T13:00:00Z))
| where RequestUri has "userRegistrationDetails"
| project TimeGenerated, RequestMethod, RequestUri, ServicePrincipalId, UserId, IPAddress
```

🧠 **Thought process:** A Graph beta-endpoint `GET` against `userRegistrationDetails`, made from the attacker's IP minutes into the session, confirmed deliberate recon into the victim's own MFA registration state — mapping weak points before doing anything else.

<img width="1201" height="235" alt="Q12 - MFA-Posture Profiling" src="https://github.com/user-attachments/assets/58080b7f-b7cd-431c-b0a7-a46d80d1c9ef" />


**Finding: `userRegistrationDetails`**

---

## 🟦 Flag 13 – Group Enumeration

**Objective:** Identify the Graph call enumerating the victim's own group membership.

🕵️ **Query used:**
```kql
MicrosoftGraphActivityLogs
| where TimeGenerated between (datetime(2026-06-10T20:00:00Z) .. datetime(2026-06-11T13:00:00Z))
| where RequestUri has "memberOf" or RequestUri has "groups" or RequestUri has "getMemberGroups"
| where IPAddress contains "103.69.224.136"
| project TimeGenerated, RequestMethod, RequestUri, UserId
```

🧠 **Thought process:** The session made repeated calls against `memberOf` and group-search endpoints — standard reconnaissance to confirm what access and approval rights the compromised identity actually carried before the fraud was staged.

<img width="1199" height="271" alt="Q13 - Group Enumeration" src="https://github.com/user-attachments/assets/dc944681-4bec-4ad6-a1c0-e03e018bf813" />


**Finding: `/v1.0/me/memberOf`**

---

## 🟦 Flag 14 – The Fraudulent Request

**Objective:** Find the internal email sent from the mailbox to redirect a payment.

🕵️ **Query used:**
```kql
EmailEvents
| where SenderIPv4 == "103.69.224.136"
| project TimeGenerated, Subject, SenderIPv4, SenderDisplayName, SenderMailFromAddress
```

🧠 **Thought process:** Filtering `EmailEvents` directly on the attacker's source IP, rather than the sender address alone, surfaced the single fraudulent email sent from inside the compromised mailbox.

<img width="1215" height="209" alt="Q14 - The Fraudulent Request" src="https://github.com/user-attachments/assets/ba463885-4105-427d-a259-a1b6c0b2c222" />


**Finding: `Updated Banking Details - Pacific IT Monthly`**

---

## 🟦 Flag 15 – The Thread They Mined

**Objective:** Find the older internal thread on the payment-approval process the attacker read to price the fraud.

🕵️ **Query used:**
```kql
EmailEvents
| where TimeGenerated < datetime(2026-05-01)
| where Subject has_any ("approval", "process", "payment", "procedure", "wire", "invoice")
| summarize MinTime=min(TimeGenerated), MaxTime=max(TimeGenerated), Count=count() by Subject
| order by Count desc
```

🧠 **Thought process:** Widening outside the intrusion window to catch the recon-only reads, and filtering on payment-process keywords, surfaced a thread dating back to February 2026 that had been re-read repeatedly — the operational playbook the attacker used to time and price the fraud realistically.

<img width="1172" height="269" alt="Q15 - The Thread They Mined" src="https://github.com/user-attachments/assets/106e34e7-1e70-40ba-9de2-bfaed4920bad" />


**Finding: `Re: Q1 Vendor Payment Schedule - Review Required`**

---

## 🟦 Flag 16 – The Fraud Target

**Objective:** Identify who received the fraudulent request.

🕵️ **Query used:**
```kql
EmailEvents
| where TimeGenerated < datetime(2026-05-01)
| where Subject has_any ("approval", "process", "payment", "procedure", "wire", "invoice")
| where SenderDisplayName == "Mark Smith"
| where Subject contains "Fw: Q1 Vendor Payment Schedule - Review Required"
| project TimeGenerated, SenderDisplayName, RecipientEmailAddress, Subject
```

🧠 **Thought process:** Tracing the forwarded copy of the mined thread to its recipient identified the same individual the fraudulent banking-details email was later sent to — confirming a single, specifically chosen fraud target rather than a mass-blast attempt.

<img width="1198" height="210" alt="Q16 - The Fraud Target" src="https://github.com/user-attachments/assets/a46f229f-0d29-46fa-a214-f2164e7bd12c" />


**Finding: `j.reynolds@lognpacific.org`**

---

## 🟦 Flag 17 – Second Channel Reinforcement

**Objective:** Identify the second M365 service used to push the same fraudulent request beyond mail.

🕵️ **Query used:**
```kql
CloudAppEvents
| where TimeGenerated between (datetime(2026-06-11T03:50:00Z) .. datetime(2026-06-11T04:30:00Z))
| where AccountDisplayName == "Mark Smith" or IPAddress == "103.69.224.136"
| where ActionType contains "Message"
| project TimeGenerated, ActionType, Application, AccountDisplayName
```

🧠 **Thought process:** A `MessageSent` event in `CloudAppEvents`, attributed to the same display name shortly after the fraudulent email, confirmed Microsoft Teams was used as a second channel to reinforce the same social-engineering push to the same target.

<img width="1193" height="180" alt="Q17 - Second Channel Reinforcement" src="https://github.com/user-attachments/assets/61b37d77-01ff-40c1-b9e9-fbd70dd28d25" />


**Finding: `Microsoft Teams`**

---

## 🟦 Flag 18 – The Concealment Rule

**Objective:** Find the mailbox rule the attacker created to hide a conversation, and name it.

🕵️ **Query used:**
```kql
CloudAppEvents
| where TimeGenerated between (datetime(2026-06-10T20:00:00Z) .. datetime(2026-06-11T13:00:00Z))
| where ActionType in~ ("New-InboxRule", "Set-InboxRule")
| project TimeGenerated, ActionType, AccountDisplayName, RawEventData
| take 1
```

🧠 **Thought process:** A `New-InboxRule` event raised by the compromised account carried a `RawEventData.Parameters` block naming the rule `Invoice Processing` — an innocuous label designed to blend into routine finance mailbox housekeeping.

<img width="1212" height="283" alt="Q18 - The Concealment Rule" src="https://github.com/user-attachments/assets/70feafb3-52d4-4b5b-b273-0b7c58f486f2" />


**Finding: `Invoice Processing`**

---

## 🟦 Flag 19 – Where the Hidden Mail Goes

**Objective:** Explain why the rule moves mail instead of deleting it, and what the choice of an ordinary folder buys the attacker.

🕵️ **Query used:**
```kql
CloudAppEvents
| where ActionType == "New-InboxRule"
| project TimeGenerated, AccountDisplayName, RawEventData.Parameters
| where TimeGenerated == datetime(2026-06-11T03:32:31Z)
```

🧠 **Thought process:** The rule's parameters showed `MoveToFolder: Archive` — not deletion. Moving instead of deleting evades the obvious anomaly a missing email would create, while keeping the conversation retrievable by the attacker and out of the victim's normal inbox view.

<img width="1172" height="299" alt="Q19 - Where the Hidden Mail Goes" src="https://github.com/user-attachments/assets/9cabd5c0-0ebd-41e8-b0d6-a53b9dff5d28" />

**Finding: `Evade detection and maintain access`**

---

## 🟦 Flag 20 – The Exfiltration Rule

**Objective:** Find the second rule that sends mail outside the org, and identify the destination address.

🕵️ **Query used:**
```kql
CloudAppEvents
| where ActionType == "New-InboxRule"
| project TimeGenerated, AccountDisplayName, RawEventData.Parameters
```

🧠 **Thought process:** A second `New-InboxRule` event in the same window carried a `ForwardTo` parameter pointed at an external, non-corporate address — a separate persistence mechanism from the concealment rule, purpose-built to exfiltrate matching mail in real time.

<img width="1177" height="219" alt="Q20 - The Exfiltration Rule" src="https://github.com/user-attachments/assets/74da3bd2-3d7e-45be-bcd2-b361a0413492" />


**Finding: `merovingian1337@proton.me`**

---

## 🟦 Flag 21 – Who Both Rules Target

**Objective:** Explain why both mailbox rules act on inbound mail from one specific person.

🕵️ **Query used:**
```kql
CloudAppEvents
| where ActionType == "New-InboxRule"
| project TimeGenerated, AccountDisplayName, RawEventData.Parameters
```

🧠 **Thought process:** Both rules' `From` parameter was set to `j.reynolds@lognpacific.org` — the same individual targeted by the fraudulent banking-details request. The rules existed specifically to intercept and suppress any reply or verification check from the fraud target before the victim ever saw it.

<img width="1218" height="212" alt="Q21 - Who Both Rules Target" src="https://github.com/user-attachments/assets/122ebd06-fb0b-4c77-9601-9da694b1ccd8" />


**Finding: `Suppress invoice verification alerts`**

---

## 🟦 Flag 22 – The Exfil Operation

**Objective:** Identify the operation representing files taken out, and explain how it was distinguished from ordinary file access.

🕵️ **Query used:**
```kql
OfficeActivity
| where Operation == "FileDownloaded"
| where UserAgent has "ODMTADemand-Transform_Zip"
| project TimeGenerated, Operation, OfficeObjectId, UserAgent, ClientIP
```

🧠 **Thought process:** The user opens files constantly as part of routine work, which shows up as `FileAccessed` — noise. Filtering specifically for `FileDownloaded` instead isolates the much smaller set of events where content actually left SharePoint/OneDrive as a copy, separating ordinary access from real exfiltration.

<img width="1146" height="221" alt="Q22 - The Exfil Operation" src="https://github.com/user-attachments/assets/c3d5b907-91a4-4cc0-8af0-b692ba3da533" />


**Finding: `FileDownloaded, filtered for FileDownloaded instead of FileAccessed`**

---

## 🟦 Flag 23 – Volume Taken

**Objective:** Count the files pulled in the session and assess what the volume says about the theft.

🕵️ **Query used:**
```kql
OfficeActivity
| where TimeGenerated between (datetime(2026-06-10T20:00:00Z) .. datetime(2026-06-11T13:00:00Z))
| where Operation == "FileDownloaded"
| where ClientIP == "103.69.224.136"
| summarize FileCount = count() by Operation, ClientIP, OfficeObjectId
```

🧠 **Thought process:** Exactly 3 distinct files were downloaded — `Book.xlsx`, `Vendor-Banking-Details.txt`, and `VPN-Access-Credentials.txt`. A small, specifically named set like this reflects a targeted pull of high-value financial and credential material, not indiscriminate harvesting of whatever was reachable.

<img width="1140" height="212" alt="Q23 - Volume Taken" src="https://github.com/user-attachments/assets/63896255-4642-4ab5-9f45-02600b6addd7" />


**Finding: `3, a deliberate pull of specific things`**

---

## 🟦 Flag 24 – The Credential Document

**Objective:** Name the downloaded file that widens the case past the mailbox.

🕵️ **Query used:**
```kql
OfficeActivity
| where TimeGenerated between (datetime(2026-06-10T20:00:00Z) .. datetime(2026-06-11T13:00:00Z))
| where Operation == "FileDownloaded"
| where ClientIP == "103.69.224.136"
| project OfficeObjectId
```

🧠 **Thought process:** Among the three downloads, `IT-Credentials/VPN-Access-Credentials.txt` stood apart — a plaintext file of VPN access credentials extends the compromise beyond the mailbox toward network-level access.

<img width="1181" height="202" alt="Q24 - The Credential Document" src="https://github.com/user-attachments/assets/ed6d514b-8895-4b6e-b397-968a6747c866" />


**Finding: `VPN-Access-Credentials.txt`**

---

## 🟦 Flag 25 – The Vault Pointer

**Objective:** Identify the file the attacker opened (not downloaded) that points to a credential store.

🕵️ **Query used:**
```kql
OfficeActivity
| where TimeGenerated between (datetime(2026-06-10T20:00:00Z) .. datetime(2026-06-11T13:00:00Z))
| where Operation == "FileAccessed"
| where ClientIP == "103.69.224.136"
| project TimeGenerated, Operation, OfficeObjectId
```

🧠 **Thought process:** Among the `FileAccessed` events, `yomark.pdf` stood out as an access without a corresponding download — consistent with the attacker reading a pointer into a credential vault rather than pulling a copy out directly.

<img width="1180" height="255" alt="Q25 - The Vault Pointer" src="https://github.com/user-attachments/assets/01b33809-709b-4efb-ae07-101eb1ccc6f4" />


**Finding: `yomark.pdf`**

---

## 🟦 Flag 26 – Disprove the Innocent Explanation

**Objective:** Count how many times MFA was actually satisfied across the session, to test the "user on VPN" theory.

🕵️ **Query used:**
```kql
SigninLogs
| where TimeGenerated between (datetime(2026-06-10T20:00:00Z) .. datetime(2026-06-11T13:00:00Z))
| where IPAddress == "103.69.224.136"
| where UserPrincipalName == "m.smith@lognpacific.org"
| where ResultType == 0
| summarize MfaSatisfiedCount = countif(AuthenticationRequirement == "multiFactorAuthentication")
```

🧠 **Thought process:** Zero MFA-satisfied events across the entire successful sign-in history of the session directly disproves the bridge-call theory that this was simply the legitimate user connecting over VPN — a genuine user on a tenant enforcing MFA would show fresh MFA completions, not single-factor reuse throughout.

<img width="1211" height="164" alt="Q26 - Disprove the Innocent Explanation" src="https://github.com/user-attachments/assets/272a33fd-4afe-408d-8994-6bb7e6b9a59d" />


**Finding: `0`**

---

## 🟦 Flag 27 – Catch the Plant

**Objective:** Walk the apps the session touched and identify the one used for building automation, not finance work.

🕵️ **Query used:**
```kql
SigninLogs
| where TimeGenerated between (datetime(2026-06-10T20:00:00Z) .. datetime(2026-06-11T13:00:00Z))
| where IPAddress == "103.69.224.136"
| where UserPrincipalName == "m.smith@lognpacific.org"
| where ResultType == 0
| summarize by AppDisplayName
```

🧠 **Thought process:** Among the 7 apps reached in the session, **Microsoft Flow Portal** stood out immediately — a finance user has no operational reason to be in the automation-building console, and this access laid the groundwork for the unattended persistence found next.

<img width="1202" height="169" alt="Q27 - Catch the Plant" src="https://github.com/user-attachments/assets/c5f2e9ef-9b12-4f1f-baf9-fa68a7569b37" />


**Finding: `Microsoft Flow Portal`**

---

## 🟦 Flag 28 – The Cause Behind the Forward

**Objective:** Find the table that records what actually fired the unattended mail forward, with nobody signed in and no rule responsible.

🕵️ **Query used:**
```kql
MicrosoftGraphActivityLogs
| where TimeGenerated between (datetime(2026-06-10T20:00:00Z) .. datetime(2026-06-11T13:00:00Z))
| where RequestMethod in ("POST", "PATCH", "PUT")
| where RequestUri has "mail" or RequestUri has "messages"
| project TimeGenerated, RequestMethod, RequestUri, ServicePrincipalId, ResponseStatusCode, Roles
| order by TimeGenerated asc
```

🧠 **Thought process:** `MicrosoftGraphActivityLogs` was the only table that captured the API-level action driving the unattended forward — confirming the cause sat at the application/automation layer, not in a user-created mailbox rule or interactive session.

<img width="811" height="215" alt="Q28 - The Cause Behind the Forward" src="https://github.com/user-attachments/assets/70ac12eb-b33a-4438-99d9-51414c4ed126" />


**Finding: `MicrosoftGraphActivityLogs`**

---

## 🟦 Flag 29 – Prove It With the Sequence

**Objective:** Order the Graph API call and the corresponding mail event, and determine which fired first.

🕵️ **Query used:**
```kql
search in (MicrosoftGraphActivityLogs, EmailEvents)
    TimeGenerated between (datetime(2026-06-10T20:00:00Z) .. datetime(2026-06-11T13:00:00Z))
| project TimeGenerated, RecordType = $table
| order by TimeGenerated asc
| take 5
```

🧠 **Thought process:** A cross-table `search` ordered chronologically confirmed the Graph API call timestamp preceded the resulting mail-event record — proving causality: the automation's API call drove the forward, which the mail system then logged downstream.

<img width="1224" height="190" alt="Q29 - Prove It With the Sequenc" src="https://github.com/user-attachments/assets/9d3dca6b-6dbd-4a03-81e7-48d62547a19a" />


**Finding: `the Graph call`**

---

## 🟦 Flag 30 – The Automation Source IP

**Objective:** Identify the source IP of the call that fired the forward — not the attacker's address, not the user's machine.

🕵️ **Query used:**
```kql
MicrosoftGraphActivityLogs
| where TimeGenerated between (datetime(2026-06-10T20:00:00Z) .. datetime(2026-06-11T13:00:00Z))
| where RequestMethod in ("PATCH", "POST")
| where RequestUri has "messages" or RequestUri has "mail"
| project TimeGenerated, AppId, IPAddress, RequestUri, UserAgent, IdentityProvider
```

🧠 **Thought process:** The forward-triggering call originated from `20.150.129.194`, with a `microsoft-flow/1.0` / `azure-logic-apps/1.0` user agent — a Microsoft-hosted automation IP entirely distinct from both the attacker's `103.69.224.136` and any address tied to the victim's normal workstation.

<img width="1221" height="200" alt="Q30 - The Automation Source IP" src="https://github.com/user-attachments/assets/dbd58ba8-dff8-4dd5-9538-cd49dd1f1139" />


**Finding: `20.150.129.194`**

---

## 🟦 Flag 31 – The Automation Identity

**Objective:** Identify the app ID signing the forward call.

🕵️ **Query used:**
```kql
MicrosoftGraphActivityLogs
| where TimeGenerated between (datetime(2026-06-10T20:00:00Z) .. datetime(2026-06-11T13:00:00Z))
| where RequestMethod in ("PATCH", "POST")
| where AppId == "7ab7862c-4c57-491e-8a45-d52a7e023983"
| where RequestUri has "messages" or RequestUri has "mail"
| project TimeGenerated, AppId, IPAddress, RequestUri, UserAgent, IdentityProvider
```

🧠 **Thought process:** The `AppId` field on the forward-triggering Graph call resolved to a single, consistent application identity — the registered app behind the automation that was abused to keep exfiltrating mail after the interactive session ended.

<img width="1247" height="128" alt="Q31 - The Automation Identity" src="https://github.com/user-attachments/assets/79084576-7e51-4f41-bf75-22e73b63b247" />


**Finding: `7ab7862c-4c57-491e-8a45-d52a7e023983`**

---

## 🟦 Flag 32 – Name the Abused Service

**Objective:** Identify the M365 service behind the app and the call that fired the forward.

🧠 **Thought process:** The user agent (`azure-logic-apps/1.0`, `microsoft-flow/1.0`) combined with the app ID and the IP found in Flags 30–31 all converge on one product: **Power Automate**, abused to forward mail externally without any interactive session running.

![Uploading Q32 - Name the Abused Service==Power Automate..png…]()


**Finding: `Power Automate`**

---

## 🟦 Flag 33 – One Actor, Every Source

**Objective:** Count how many distinct log sources the attacker's IP appears in, across the wider window.

**Scope:** 10–20 June 2026 UTC, in-scope tables only, IP must literally appear in a field.

🕵️ **Query used:**
```kql
search "103.69.224.136"
| where TimeGenerated between (datetime(2026-06-10 00:00:00) .. datetime(2026-06-20 23:59:59))
| where $table in ("SigninLogs", "AADUserRiskEvents", "SecurityAlert", "OfficeActivity",
    "EmailEvents", "CloudAppEvents", "MicrosoftGraphActivityLogs", "AuditLogs")
| summarize by $table
| count
```

🧠 **Thought process:** A cross-table `search` for the literal IP string, restricted to the data-dictionary-approved tables, confirmed `103.69.224.136` appears in 7 distinct log sources — tying the sign-in, the recon, the fraud, the rule creation, and the exfiltration to one single actor across the entire case.

<img width="1206" height="175" alt="Q33 - One Actor, Every Source" src="https://github.com/user-attachments/assets/4cd21b54-913d-4e54-a034-13b496bc43de" />


**Finding: `7`**

---

## 🟦 Flag 34 – Containment Ordering

**Objective:** Identify the one action that must happen before deleting any rule or flow.

🧠 **Thought process:** Deleting a malicious mailbox rule or Power Automate flow without first cutting off the live, still-valid session leaves the attacker with an active token that can simply recreate the persistence the moment it's removed. The session has to be killed first.

**Finding: `Revoke the session`**

---

## 🟦 Flag 35 – Where the Flow Is Removed

**Objective:** Identify where the abusive Power Automate flow actually has to be deleted from.

🧠 **Thought process:** Sentinel surfaces the evidence, and Exchange admin tooling handles mailbox rules — but neither has visibility into or control over a Power Automate flow. That requires going directly into the **Power Platform admin center**, where flows live independently of the mailbox and the SIEM.

**Finding: `Power Platform admin center`**

---

## 🟦 Flag 36 – The Control That Never Fired

**Objective:** Check what Conditional Access actually did on these sign-ins, and explain why that let the session through.

🕵️ **Query used:**
```kql
SigninLogs
| where TimeGenerated between (datetime(2026-06-10) .. datetime(2026-06-20))
| where IPAddress == "103.69.224.136"
| project TimeGenerated, UserPrincipalName, IPAddress, ConditionalAccessStatus, ConditionalAccessPolicies
```

🧠 **Thought process:** Every sign-in from the attacker's IP showed `ConditionalAccessStatus = notApplied` — the policy existed in the tenant but was never actually triggered against this sign-in pattern, which is exactly why a foreign, anonymized, single-factor sign-in sailed through a tenant that supposedly enforces MFA.

<img width="919" height="263" alt="Q36 - The Control That Never Fired" src="https://github.com/user-attachments/assets/ccd76027-3b5a-47c0-86a4-227a70045819" />


**Finding: `notApplied because the policy was not triggered`**

---

## 🟦 Flag 37 – Why Revoke Before Reset

**Objective:** Explain why a password reset alone doesn't lock the attacker out, and what has to happen first.

🧠 **Thought process:** A password reset changes the credential going forward, but any session token already issued to the attacker remains valid until it is explicitly revoked or expires on its own. Resetting the password without revoking sessions leaves the attacker's existing access completely untouched.

**Finding: `Active sessions survive the reset; revoke sessions to kill them`**

---

## ✅ Conclusion

The night shift's Low rating reflected one risk detection scored in isolation — it never asked what happened after the sign-in. The actual picture is a single compromised session, riding on a stale single-factor MFA claim, that Entra ID's own Conditional Access policy never evaluated (`notApplied`).

From that one session, the attacker profiled the victim's MFA registration and group memberships, mined a months-old internal thread to price a believable fraud, sent a banking-redirection email and reinforced it over Teams to a specifically chosen target, planted two mailbox rules — one to quietly archive the target's replies, one to forward them externally — pulled three high-value files including VPN credentials, and stood up an unattended Power Automate flow that kept forwarding mail hours after the interactive session ended. One IP address, `103.69.224.136`, and one automation identity, app ID `7ab7862c-4c57-491e-8a45-d52a7e023983`, tie every stage of the case together.

🛡️ **Recommendations**

* Revoke all active sessions for `m.smith@lognpacific.org` before any other remediation step
* Reset the account password only after session revocation is confirmed
* Remove the `Invoice Processing` concealment rule and the external auto-forward rule from the mailbox
* Locate and delete the abusive Power Automate flow (App ID `7ab7862c-4c57-491e-8a45-d52a7e023983`) in the Power Platform admin center
* Verify with `j.reynolds@lognpacific.org` out-of-band — do not trust mailbox-routed confirmation given the concealment rule in place
* Review and correct the Conditional Access policy that returned `notApplied` on a foreign, anonymized, single-factor sign-in against a finance principal
* Block IOC addresses `103.69.224.136` and `20.150.129.194` at the tenant/network level
* Audit other finance-tier accounts for the same dismissed-risk-history and single-factor bypass pattern

---

## 🧾 Indicators of Compromise

| Type | Value |
|---|---|
| Attacker IP | `103.69.224.136` |
| Automation/relay IP | `20.150.129.194` |
| Exfil destination | `merovingian1337@proton.me` |
| Malicious Power Automate App ID | `7ab7862c-4c57-491e-8a45-d52a7e023983` |
| Session ID | `005d431a-380b-1f5e-e554-16d5010dc28e` |
| Malicious inbox rules | `Invoice Processing` (concealment), unnamed auto-forward rule (exfiltration) |
| Files exfiltrated | `Book.xlsx`, `Vendor-Banking-Details.txt`, `VPN-Access-Credentials.txt` |
| File accessed (not downloaded) | `yomark.pdf` |

---

<div align="center">

**Amine Mouammine** · Cybersecurity Analyst & Threat Hunter · New York, NY

CompTIA Security+ · Microsoft SC-200 · TryHackMe Top 2–5% · Microsoft Sentinel · KQL · MITRE ATT&CK

## 👤 Analyst

**Amine Mouammine** — Cybersecurity Analyst & Threat Hunter · New York, NY

---

<sub>LOG(N) Pacific · IR Hunt 08 · 37 Questions · 7 Phases · Microsoft Sentinel · 2026</sub>

</div>
