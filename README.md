# Kubernetes Threat Detection Lab

A self-built detection-engineering lab that stands up a Kubernetes cluster, generates attacker activity inside it, and detects that activity by correlating **two independent telemetry sources** — the Kubernetes API audit log and Falco runtime security alerts — inside Splunk.

The goal of this project was to get hands-on Kubernetes experience from a blue-team perspective: build the cluster, instrument it, run a real attack technique against it, and prove the attack could be detected and correlated end to end.

---

## Architecture

```
┌─────────────────────────────────────────────────┐
│                 kind cluster "seclab"            │
│   ┌──────────────────┐   ┌───────────────────┐   │
│   │  control-plane    │   │      worker       │   │
│   │                   │   │                   │   │
│   │  K8s API server   │   │   Falco (DaemonSet)│  │
│   │  + audit logging  │   │   runtime alerts  │   │
│   └────────┬─────────┘   └─────────┬─────────┘   │
│            │  audit log             │ Falco JSON  │
│            └──────────┬─────────────┘             │
│                       ▼                           │
│              Fluent Bit (DaemonSet)               │
└───────────────────────┬──────────────────────────┘
                        │  HTTP Event Collector (HEC)
                        ▼
              ┌────────────────────┐
              │  Splunk Enterprise  │
              │  index = k8s        │
              │  k8s:audit          │
              │  k8s:container      │
              └────────────────────┘
```

**Components**
- **kind** — a two-node Kubernetes cluster (1 control-plane, 1 worker) running locally.
- **Kubernetes API audit logging** — captures every API request to the cluster (who did what, when), including `pods/exec`.
- **Falco** (`modern_ebpf`, JSON output) — runtime security tool that watches syscalls and fires rules on suspicious behavior (e.g. reading a sensitive file).
- **Fluent Bit** — log shipper that forwards both the audit log and Falco alerts to Splunk.
- **Splunk Enterprise** — receives the logs via HTTP Event Collector (HEC) into index `k8s`, split into two sourcetypes: `k8s:audit` and `k8s:container`.

<!-- SCREENSHOT 1 -->

---

## Why two sources?

A single log source can miss or be evaded. Correlating **two independent sources** that observe the same event from different layers is far stronger:

- The **Kubernetes audit log** sees the attack at the **API layer** — it records the `kubectl exec` call itself.
- **Falco** sees the attack at the **host/syscall layer** — it records the actual sensitive-file read happening inside the container.

When both fire for the same event, you have high-confidence detection with far fewer false positives.

---

## The Pipeline Setup

### Kubernetes audit policy
The cluster is configured with an audit policy so the API server logs requests. Exec into a pod (`pods/exec`) is captured at the `RequestResponse` level.

<!-- SCREENSHOT 2 -->

### Falco
Falco runs as a DaemonSet using the modern eBPF probe and outputs JSON so Splunk can parse the fields cleanly.

<!-- SCREENSHOT 3 -->

### Fluent Bit → Splunk HEC
Fluent Bit tails the audit log and Falco output and ships both to Splunk's HEC endpoint, tagging them into index `k8s` with the appropriate sourcetypes.

<!-- SCREENSHOT 4 -->

### Splunk receiving data
Both sourcetypes land in Splunk and are searchable.

<!-- SCREENSHOT 5 -->

---

## Attack 1 — Reading `/etc/shadow` via `kubectl exec`

**Technique:** An attacker with cluster access execs into a running pod and reads `/etc/shadow`, the file containing password hashes. This maps to **MITRE ATT&CK T1555 (Credentials from Password Stores)** / credential access.

**Command run:**
```bash
kubectl exec attacker -- cat /etc/shadow
```

### How it was detected

**1. Kubernetes audit log (`k8s:audit`)** recorded the API call:
```
requestURI: /api/v1/namespaces/default/pods/attacker/exec?command=cat&command=%2Fetc%2Fshadow&container=attacker
userAgent: kubectl/v1.37.3
```

<!-- SCREENSHOT 6 -->

**2. Falco (`k8s:container`)** fired its **"Read sensitive file untrusted"** rule at the syscall layer:
```
Warning Sensitive file opened for reading by non-trusted program |
file=/etc/shadow process=cat container_name=attacker
k8s_pod_name=attacker k8s_ns_name=default
rule: Read sensitive file untrusted
```

<!-- SCREENSHOT 7 -->

---

## Correlation

The core of the project: a Splunk search that proves **both** sources detected the same attack. Each source is matched on its own signature (the audit log on the `exec` call, Falco on the sensitive-file read), then correlated:

```spl
index=k8s (sourcetype=k8s:audit "exec") OR (sourcetype=k8s:container "Read sensitive file")
| stats dc(sourcetype) as source_count values(sourcetype) as sources by host
| where source_count=2
```

A result means the same attack was independently confirmed by two layers of telemetry — a high-confidence detection.

<!-- SCREENSHOT 8 -->

This correlation is saved in Splunk as a reusable detection.

<!-- SCREENSHOT 9 -->

---

## What this project demonstrates

- Standing up and configuring a Kubernetes cluster from scratch (kind)
- Enabling and tuning Kubernetes **API audit logging**
- Deploying **Falco** for runtime threat detection
- Building a log pipeline with **Fluent Bit → Splunk HEC**
- Executing a real credential-access technique against the cluster
- Writing a **multi-source correlation detection** in Splunk SPL
- Thinking like a defender: layered telemetry, high-confidence detection, MITRE mapping

---

## Roadmap

Planned additions to extend the lab:

- **Attack 2 — Service account token theft:** read a mounted SA token from a pod and detect the access.
- **Attack 3 — Privileged pod:** deploy a privileged/host-mounting pod and detect it via the audit log and Falco.
- Convert the correlation into a scheduled, firing Splunk alert.
- Build a small dashboard summarizing detections across attacks.

---

## Repo structure

```
k8s-threat-detection-lab/
├── README.md
├── configs/
│   ├── audit-policy.yaml
│   ├── kind-config.yaml
│   └── fluent-bit-values.yaml   # HEC token redacted
└── screenshots/
```

> **Note:** All credentials (Splunk HEC token, etc.) have been redacted from committed config files.
