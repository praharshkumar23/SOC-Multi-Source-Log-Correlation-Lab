<p align="center">
  <img src="https://readme-typing-svg.demolab.com?font=Fira+Code&weight=600&size=20&duration=3200&pause=900&color=2563EB&center=true&vCenter=true&width=780&lines=Multi-Source+Log+Correlation;Timeline+Reconstruction;SOC+Investigation+Lab" alt="Animated project tagline" />
</p>

<h1 align="center">🔍 SOC Multi-Source Log Correlation Lab</h1>

<p align="center">
  Hands-on SOC lab correlating Apache Access, SSH Auth, Firewall UFW, and Application logs to detect brute force + reconnaissance attacks
</p>

<p align="center">
  <img src="https://img.shields.io/badge/SIEM-Splunk%2FQRadar-blue" />
  <img src="https://img.shields.io/badge/Logs-Apache%2C%20SSH%2C%20UFW-green" />
  <img src="https://img.shields.io/badge/ATT%26CK-TA0007%2CT1110-red" />
  <img src="https://img.shields.io/badge/Language-SPL-orange" />
</p>

***

## Quick Navigation

- [Project Overview](#project-overview)
- [Learning Objectives](#learning-objectives)
- [Tools & Technologies](#tools-technologies)
- [Dataset Details](#dataset-details)
- [Lab Setup & Data Ingestion](#lab-setup-data-ingestion)
- [Analysis Tasks & SPL Queries](#analysis-tasks-spl-queries)
- [Attack Timeline Visualization](#attack-timeline-visualization)
- [Scenario Indicators (Lab Data)](#scenario-indicators-lab-data)
- [SOC Action Items](#soc-action-items)
- [Key Findings](#key-findings)
- [Skills Demonstrated](#skills-demonstrated)
- [Future Enhancements](#future-enhancements)
- [Beginner-Friendly Terms & Investigation Guide](#beginner-friendly-terms-investigation-guide)
- [Related SOC Projects](#related-soc-projects)
- [Maintainer & Learning Notes](#maintainer-learning-notes)

## 📌 Project Overview

This project demonstrates **multi-source log correlation** across **4 log types** (Apache Access, SSH Authentication, UFW Firewall, Java Application) to build **attack timelines** and extract **actionable IOCs** for SOC triage.

**Simulated SOC Scenario:** Detect multi-vector attacks combining web reconnaissance → SSH brute force → automated firewall blocking (fail2ban).

**Key Attackers Identified:**
```
10.0.0.5 → Admin dashboard scan + SSH block (TA0007 Discovery)
10.0.0.6 → wp-login.php recon → SSH brute force ×12 → fail2ban BLOCK (T1110)
```

***

## 🎯 Learning Objectives

Master SOC skills including:

- Multi-source log correlation (web + auth + firewall + app)
- Attack timeline reconstruction across disparate formats
- False positive filtering (app errors vs security incidents)
- IOC extraction with MITRE ATT&CK mapping
- SIEM correlation rule development

***

## 🛠️ Tools & Technologies

```
📊 SIEM:     Splunk, QRadar, ELK
📜 Logs:     Apache Access, SSHD Auth, UFW Firewall, Java App
🔍 Language: SPL (Splunk), KQL (Sentinel)
🛡️ Framework: MITRE ATT&CK (TA0007, T1110)
```

***

## 📂 Dataset Details

**4 Raw Log Files** (`raw_logs/` folder):

| Log File | Source | Key Fields | Security Value |
|----------|--------|------------|---------------|
| `access.log` | Apache | IP, timestamp, method, path, status | Web recon, errors  [ppl-ai-file-upload.s3.amazonaws](https://ppl-ai-file-upload.s3.amazonaws.com/web/direct-files/attachments/82549711/b2b83360-fbbb-4189-9b20-7a92c96fa09b/access.log) |
| `auth.log` | SSHD | timestamp, user, IP, success/fail | Brute force detection  [ppl-ai-file-upload.s3.amazonaws](https://ppl-ai-file-upload.s3.amazonaws.com/web/direct-files/attachments/82549711/f0ca9fc8-4208-4d4e-a87a-1ee0b2c302f0/auth.log) |
| `firewall.log` | UFW | timestamp, IP, port, ALLOW/BLOCK | Fail2ban auto-blocks  [ppl-ai-file-upload.s3.amazonaws](https://ppl-ai-file-upload.s3.amazonaws.com/web/direct-files/attachments/82549711/d6ad936d-9845-4761-a840-c0b00b9f4014/firewall.log) |
| `app_error.log` | Java | timestamp, stack trace, endpoint | False positive filtering  [ppl-ai-file-upload.s3.amazonaws](https://ppl-ai-file-upload.s3.amazonaws.com/web/direct-files/attachments/82549711/5a6bf875-2dcf-47df-b2b2-8ad6832406cd/app_error.log) |

***

> **Dataset scope:** The four committed sample files contain 127 non-empty log lines: 29 Apache access, 34 Linux authentication, 16 UFW firewall and 48 application-log lines. The IP addresses and attack sequence are simulated scenario data, not observed activity from a production network. Source formats also differ, so field extraction must be validated before relying on normalised field names.

## ⚙️ Lab Setup & Data Ingestion

### Step 1: Upload All 4 Logs

```
Splunk → Settings → Add Data → Upload
Indexes: soc_lab (recommended)
Source Types: 
  - access_log → apache:access_combined
  - auth_log → linux:syslog  
  - firewall_log → linux:ufw
  - app_error → java:app_error
```

### Step 2: Verify Ingestion
```spl
index=soc_lab | stats count by source,sourcetype | sort -count
```

***

## 🔍 Analysis Tasks & SPL Queries

### 🔹 Task 1: Multi-Vector Attack Correlation
**Find scenario IPs with related evidence across web and SSH logs**

```spl
index=soc_lab ("10.0.0.5" OR "10.0.0.6")
| eval event_type=case(
    match(_raw,"wp-login|/admin"),"WEB_RECON",
    match(_raw,"Failed password"),"SSH_BRUTE",
    match(_raw,"UFW.*(REJECT|BLOCK)"),"FIREWALL_BLOCK",
    true(),"OTHER"
)
| timechart span=1m count by event_type
```

### 🔹 Task 2: Attack Timeline (10:00-10:41)
```spl
index=soc_lab ("10.0.0.5" OR "10.0.0.6")
| eval time_str=strftime(_time,"%H:%M:%S")
| table _time time_str source sourcetype host _raw
| sort 0 _time
```

### 🔹 Task 3: False Positive Filtering
```spl
index=soc_lab ("192.168.1.1" OR "NullPointerException")
| sort 0 _time
| table _time source sourcetype host _raw
```

Review the HTTP 500 response and the application exception in the same time window. An exact `join` on a timestamp string is brittle here because the source logs use different timestamp formats and resolutions; inspect the adjacent events and confirm the host/request context.

***

## 📈 Attack Timeline Visualization

```
10:03:30 → 10.0.0.5 → /admin/dashboard [403] + SSH BLOCK (port 22)
10:08:00 → 10.0.0.6 → Recon: /wp-login.php → 404s (TA0007)
10:15:10 → 10.0.0.6 → SSH brute force: admin ×12 failures (T1110)  
10:15:27 → fail2ban → UFW REJECT port 22 → BLOCKED
```

## 📊 Scenario Indicators (Lab Data)

| Scenario source | IP | ATT&CK reference | Observed lab activity | Scenario outcome |
|--------------|----|--------------|------|--------|
| Scenario source 1 | 10.0.0.5 | **TA0007 — Discovery tactic** | Admin-path reconnaissance and SSH activity | UFW block appears in scenario logs |
| Scenario source 2 | 10.0.0.6 | **T1110 — Brute Force technique** | Web reconnaissance and repeated SSH failures | UFW block appears in scenario logs |

***

## 🚨 SOC Action Items

```
✅ HIGH: Preserve the relevant events and validate the source/host context before recommending a block.
✅ MED: Review the scanner-like activity and check whether it is authorised.
✅ LOW: Route the `/api/v1/user/123` application exception to the development owner.
✅ INFO: Retain the normal `192.168.1.4` user workflow as a benign comparison.
```

***

## ✅ Key Findings

* **Identified two scenario source IPs** with activity spanning web and SSH logs.
* **Correlated four log sources** to reconstruct a timeline and distinguish an application error from suspicious activity.
* **Filtered false positives** (app errors vs security)
* **Mapped scenario activity** to relevant ATT&CK tactic and technique references
* **Built lab correlation searches** for investigation practice

***

## 💼 Skills Demonstrated

- **Multi-source log correlation** (Apache + Syslog + UFW + Java)
- **Attack timeline reconstruction** (12-min attack chain)
- **IOC extraction** + threat classification
- **False positive analysis** + prioritization
- **SIEM query development** (SPL, KQL)

**Relevant practice for SOC L1, threat hunting and SIEM investigation workflows**

***

## 🚀 Future Enhancements

* Python log parser for automated correlation
* Jupyter notebook with attack timeline visualization
* GeoIP enrichment for attacker IPs
* Automated alerting workflow
* Sigma rule conversion

***

⭐ *If you found this SOC lab useful, consider starring the repository!*

***

**Praharsh Kumar** | Cybersecurity Analyst | Lucknow, UP  
[LinkedIn](https://linkedin.com/in/praharshkumar23) | CTIGA Certified


## Beginner-Friendly Terms & Investigation Guide

| Term | Plain-English meaning |
|---|---|
| **Log source** | A system or application that records activity, such as a web server, Linux host, firewall, or application. |
| **Apache access log** | A web server record that commonly includes the client IP, request path, time, HTTP method, and response status. |
| **SSH authentication log** | A record of attempts to sign in to a Linux system through SSH. |
| **UFW** | Uncomplicated Firewall — a Linux firewall tool that records or controls allowed and blocked network traffic. |
| **Log correlation** | Connecting related events from different systems using common details such as IP address, account, timestamp, or host. |
| **Reconnaissance** | Activity where someone gathers information about a target, for example by checking web pages or scanning ports. |
| **Brute force** | Repeated password or credential attempts intended to gain access. |
| **Fail2ban** | A defensive tool that can temporarily block an IP after repeated suspicious authentication failures. |
| **Attack timeline** | Events placed in time order so an analyst can understand what happened first and what followed. |
| **IOC** | An Indicator of Compromise, such as a suspicious IP or domain that may help identify related activity. |
| **MITRE ATT&CK tactic** | The attacker's goal, such as Discovery. |
| **MITRE ATT&CK technique** | The method used to achieve a goal, such as Brute Force (T1110). |
| **False positive** | A suspicious-looking event that is actually benign or unrelated to an attack. |

### How to investigate the correlated events

1. Check that all log sources use compatible timestamps and that the Splunk time range is correct.
2. Identify the same source IP, account, or host across the different logs.
3. Put the related events in chronological order.
4. Confirm whether firewall blocks or application errors occurred before or after the suspicious activity.
5. Document the evidence and uncertainty. Do not treat a shared IP address alone as proof that all events belong to the same attacker.

**Lab note:** The IPs and attack sequence in this project are scenario data. They demonstrate a correlation method, not activity from a real production network. The 10.x addresses are private lab addresses, not public threat-intelligence indicators.


---

## Related SOC Projects

- [SSH Log Analysis with Splunk](https://github.com/praharshkumar23/SSH-Log-Analysis-using-Splunk) — focused authentication searches and brute-force triage.
- [HTTP Log Analysis with Splunk](https://github.com/praharshkumar23/SSH-HTTP-Log-Analysis-using-Splunk) — web request, user-agent and URI investigation.
- [DNS Threat Detection with Splunk](https://github.com/praharshkumar23/SOC-DNS-Threat-Detection-Splunk) — DNS query and response-code analysis.
- [SOC Analyst Playbooks](https://github.com/praharshkumar23/soc-analyst-playbooks) — playbooks and documentation templates for writing up findings.

## Maintainer & Learning Notes

Official references: [Splunk Search Reference](https://help.splunk.com/en/splunk-enterprise/search/spl-search-reference) · [MITRE ATT&CK](https://attack.mitre.org/).

Maintained by **Praharsh Kumar** as part of an entry-level cybersecurity and technical learning portfolio. This README is written to help beginners understand the purpose of the project and the terms used in it.

When reusing any dataset, screenshot, sample log, code, or other third-party material, keep the original author's credit and follow the source project's license. Existing source references in this README are retained.

[GitHub](https://github.com/praharshkumar23) · [LinkedIn](https://www.linkedin.com/in/praharshkumar23)
