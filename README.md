# SOC Multi-Source Log Correlation Lab

<p align="center">
  <img src="https://readme-typing-svg.demolab.com?font=Fira+Code&weight=600&size=20&duration=3200&pause=900&color=2563EB&center=true&vCenter=true&width=780&lines=Correlate+Across+Log+Sources;Reconstruct+Investigation+Timelines;Document+Evidence+and+Decisions" alt="Animated project tagline" />
</p>

<p align="center">
  <img alt="SIEM" src="https://img.shields.io/badge/SIEM-Splunk-000000?logo=splunk" />
  <img alt="Sources" src="https://img.shields.io/badge/Sources-4-blue" />
  <img alt="Records" src="https://img.shields.io/badge/Sample-127%20log%20lines-2F855A" />
</p>

A small SOC investigation lab for pivoting across Apache access, Linux authentication, UFW firewall and application-error logs. The aim is to practise timeline reconstruction and distinguish security-relevant activity from routine application faults.

This repository contains four sample log files and a scenario analysis document. It is a controlled learning exercise, not evidence from a production incident.

## Repository contents

| File | Source | Sample lines |
|---|---|---:|
| [access.log](access.log) | Apache access | 29 |
| [auth.log](auth.log) | Linux SSH authentication | 34 |
| [firewall.log](firewall.log) | UFW firewall | 16 |
| [app_error.log](app_error.log) | Application logs | 48 |
| [Lab-Scenario-Analysis.md](Lab-Scenario-Analysis.md) | Scenario notes and investigation conclusions | — |

The four log files contain 127 non-empty lines in total.

## Investigation scenarios

The scenario document walks through four cases:

1. A normal user session observed across firewall, web and SSH logs.
2. An HTTP 500 response traced to an application exception — a benign explanation rather than automatically a security incident.
3. Web reconnaissance followed by SSH authentication attempts and firewall blocking.
4. An unauthorised administrative-access attempt requiring cross-source review.

See [Lab Scenario Analysis](Lab-Scenario-Analysis.md) for the event-by-event notes.

## Quick start in Splunk

1. Open **Settings → Add Data → Upload**.
2. Upload each of the four files into a test index named `soc_lab`.
3. Keep the file source names distinct. Use appropriate sourcetypes for Apache access, Linux authentication, UFW and application logs.
4. Confirm that events are arriving and inspect field extraction before running correlation searches.

First-pass ingestion check:

```spl
index=soc_lab
| stats count by source sourcetype
| sort - count
```

## Investigation searches

### 1. Search for one indicator across sources

```spl
index=soc_lab "<IP_ADDRESS>"
| sort 0 _time
| table _time source sourcetype host _raw
```

Replace `<IP_ADDRESS>` with an address found in the sample. This raw-event pivot avoids assuming that all four source formats use the same field name.

### 2. Review the timeline

```spl
index=soc_lab earliest="12/30/2025:10:00:00" latest="12/30/2025:10:45:00"
| sort 0 _time
| table _time source sourcetype _raw
```

Use the actual event timezone and the time picker in your environment. The example window is based on the timestamps in the included scenario notes.

## Analyst workflow

1. Confirm that all four sources are indexed separately.
2. Identify the time window and relevant client or source address.
3. Pivot across the raw events and check whether the sequence is consistent between sources.
4. Distinguish a firewall block from a successful authentication or application action.
5. Investigate benign explanations such as an application exception or normal user workflow.
6. Write the timeline, supporting and contradictory evidence, conclusion and next action.

## Scope and limitations

- The included data is a small scenario dataset, not continuous telemetry.
- Field extraction depends on the sourcetype and parsing configuration used during ingestion.
- IP and timestamp correlation is a starting point. Shared gateways, NAT, proxies and clock differences can create misleading associations.
- The scenario notes are illustrative findings for this dataset; do not describe them as production incident results.
- No saved dashboard XML, automated alert configuration or live Splunk deployment is included in this repository.

## References

- [Splunk Search Reference](https://docs.splunk.com/Documentation/Splunk/latest/SearchReference/WhatsInThisManual)
- [MITRE ATT&CK](https://attack.mitre.org/)

Maintained by [Praharsh Kumar](https://github.com/praharshkumar23) as a multi-source SOC investigation exercise.
