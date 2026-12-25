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

<img width="1352" height="73" alt="Screenshot 2026-12-25 at 1 48 21 PM" src="https://github.com/user-attachments/assets/4ef435c7-4c7e-44f7-9a54-2403d6366900" /><img width="790" height="362" alt="Screenshot 2026-12-25 at 1 49 13 PM" src="https://github.com/user-attachments/assets/32b537e1-bbf5-4f02-a2e4-10316a8ad113" />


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

<img width="881" height="367" alt="Screenshot 2026-12-25 at 1 50 56 PM" src="https://github.com/user-attachments/assets/361eb8d6-84b8-46a6-af9b-e978c1be77a7" />


### Falco
Falco runs as a DaemonSet using the modern eBPF probe and outputs JSON so Splunk can parse the fields cleanly.

<img width="715" height="54" alt="Screenshot 2026-12-25 at 1 51 15 PM" src="https://github.com/user-attachments/assets/c7fbfc9a-799f-49b7-a4be-48b7e094ca4e" />

### Fluent Bit → Splunk HEC
Fluent Bit tails the audit log and Falco output and ships both to Splunk's HEC endpoint, tagging them into index `k8s` with the appropriate sourcetypes.

<img width="867" height="772" alt="Screenshot 2026-12-25 at 1 51 57 PM" src="https://github.com/user-attachments/assets/953be667-3e41-4fce-bc73-cf0e0d7b8b2d" />


### Splunk receiving data
Both sourcetypes land in Splunk and are searchable.

<img width="1343" height="726" alt="Screenshot 2026-12-25 at 1 57 31 PM" src="https://github.com/user-attachments/assets/4c3d3b9b-4b6c-4926-aeca-b219a9bf6de1" />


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

<img width="1352" height="701" alt="Screenshot 2026-12-25 at 1 59 43 PM" src="https://github.com/user-attachments/assets/3bbb2bc0-cba4-47d8-819e-d6335845dc2a" />


**2. Falco (`k8s:container`)** fired its **"Read sensitive file untrusted"** rule at the syscall layer:
```
Warning Sensitive file opened for reading by non-trusted program |
file=/etc/shadow process=cat container_name=attacker
k8s_pod_name=attacker k8s_ns_name=default
rule: Read sensitive file untrusted
```

<img width="1352" height="699" alt="Screenshot 2026-12-25 at 2 01 22 PM" src="https://github.com/user-attachments/assets/17168df4-3c6f-4bcc-9ad9-8127a46e18e7" />


---

## Correlation

The core of the project: a Splunk search that proves **both** sources detected the same attack. Each source is matched on its own signature (the audit log on the `exec` call, Falco on the sensitive-file read), then correlated:

```spl
index=k8s (sourcetype=k8s:audit "exec") OR (sourcetype=k8s:container "Read sensitive file")
| stats dc(sourcetype) as source_count values(sourcetype) as sources by host
| where source_count=2
```

A result means the same attack was independently confirmed by two layers of telemetry — a high-confidence detection.

<img width="1352" height="683" alt="Screenshot 2026-12-25 at 2 02 36 PM" src="https://github.com/user-attachments/assets/47533848-0f95-4eab-affa-6d05a8be9664" />


This correlation is saved in Splunk as a reusable detection.

<img width="1351" height="683" alt="Screenshot 2026-12-25 at 2 04 50 PM" src="https://github.com/user-attachments/assets/e015ab62-ed95-4d09-a28e-a1ee81d32237" />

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
