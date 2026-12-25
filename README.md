# Kubernetes Threat Detection Lab

I built this lab to gain practical Kubernetes experience from a blue team perspective and to extend my existing Splunk home lab. I set up a small cluster, ran a real attack technique against it, and worked through how to detect that attack in Splunk.

I began this project with a question about clusters and what could occur if a malicious actor gained access and was able to view sensitive contents. Would I be able to detect and notice this behavior?

From there I set myself on a path utilizing audit logs from Kubernetes and Falco alerts to create detection logic firing on a Splunk search that correlates the two sources. Below are the details of the process that led to the completion of this project.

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
**kind:** Runs the Kubernetes cluster locally. This lab uses two nodes, one control plane and one worker.

**Kubernetes API audit logging:** Records every request made to the cluster, including who made it and when. This includes `pods/exec`, the request type most relevant to this attack.

**Falco** (`modern_ebpf`, JSON output): Monitors syscalls and triggers a rule when it sees suspicious behavior, such as a process reading a sensitive file.

**Fluent Bit:** Forwards the audit log and the Falco alerts to Splunk.

**Splunk Enterprise:** Receives the logs through the HTTP Event Collector (HEC) and stores them in the `k8s` index under two sourcetypes, `k8s:audit` and `k8s:container`.


<img width="1352" height="73" alt="Screenshot 2026-12-25 at 1 48 21 PM" src="https://github.com/user-attachments/assets/4ef435c7-4c7e-44f7-9a54-2403d6366900" /><img width="790" height="362" alt="Screenshot 2026-12-25 at 1 49 13 PM" src="https://github.com/user-attachments/assets/32b537e1-bbf5-4f02-a2e4-10316a8ad113" />


---

## Why two sources?

A singular log source is prone to missing malicious behavior, so the usage of two log sources protects against the scenario that something may be missed, as these two sources support each other.

The Kubernetes audit log covers the API layer. It records the `kubectl exec` call itself and shows that someone ran a command inside a pod.

Falco covers the host layer. It records the sensitive file being read inside the container and shows what that command actually did.

If both sources were to report that a singular event occurred, it gives us much higher confidence that it is a true positive, which we can then build the remainder of our project off of.

---

## The Pipeline Setup

### Kubernetes audit policy
I configured the cluster with an audit policy so the API server logs requests. Any exec into a pod (`pods/exec`) is captured at the `RequestResponse` level.

<img width="881" height="367" alt="Screenshot 2026-12-25 at 1 50 56 PM" src="https://github.com/user-attachments/assets/361eb8d6-84b8-46a6-af9b-e978c1be77a7" />


### Falco
I deployed Falco as a DaemonSet using the modern eBPF probe. I set the output format to JSON so Splunk could parse the fields cleanly.

<img width="715" height="54" alt="Screenshot 2026-12-25 at 1 51 15 PM" src="https://github.com/user-attachments/assets/c7fbfc9a-799f-49b7-a4be-48b7e094ca4e" />

### Fluent Bit → Splunk HEC
Fluent Bit tails the audit log and the Falco output, then sends both to Splunk's HEC endpoint. All events go into the `k8s` index, and each source is assigned its own sourcetype.

<img width="867" height="772" alt="Screenshot 2026-12-25 at 1 51 57 PM" src="https://github.com/user-attachments/assets/953be667-3e41-4fce-bc73-cf0e0d7b8b2d" />


### Splunk receiving data
With both sourcetypes landing inside of Splunk successfully, we can progress further into the project.

<img width="1343" height="726" alt="Screenshot 2026-12-25 at 1 57 31 PM" src="https://github.com/user-attachments/assets/4c3d3b9b-4b6c-4926-aeca-b219a9bf6de1" />


---

## Attack 1 — Reading `/etc/shadow` via `kubectl exec`

This attack scenario keeps in mind the idea that an attacker has already maneuvered to gain access to our cluster.

The attacker execs into a running pod and reads `/etc/shadow`, the file where Linux stores password hashes. In MITRE ATT&CK, this maps to T1003.008 (OS Credential Dumping: /etc/passwd and /etc/shadow) under the Credential Access tactic.

I ran the following command to simulate it:

```bash
kubectl exec attacker -- cat /etc/shadow
```

### How it was detected

**Kubernetes audit log (`k8s:audit`):** Recorded the API call. The event shows the `pods/exec` request with `cat /etc/shadow` in the `requestURI` and `kubectl` as the `userAgent`.

**Falco (`k8s:container`):** Recorded the file read. The "Read sensitive file untrusted" rule fired and identified the `cat` process opening `/etc/shadow` inside the attacker pod.


<img width="1352" height="701" alt="Screenshot 2026-12-25 at 1 59 43 PM" src="https://github.com/user-attachments/assets/3bbb2bc0-cba4-47d8-819e-d6335845dc2a" />


**Falco (`k8s:container`):** Recorded the file read. The "Read sensitive file untrusted" rule fired and identified the `cat` process opening `/etc/shadow` inside the attacker pod.


<img width="1352" height="699" alt="Screenshot 2026-12-25 at 2 01 22 PM" src="https://github.com/user-attachments/assets/17168df4-3c6f-4bcc-9ad9-8127a46e18e7" />


---

## Correlation

The correlation search is the core of this project. It matches each source on its own signature, the exec call in the audit log and the sensitive file read in Falco, and then correlates the two. A result means that both layers independently recorded the same attack.

This answered my original question. The attack was visible, and I could confirm it from two separate sources. I saved the search in Splunk as a reusable detection.


<img width="1352" height="683" alt="Screenshot 2026-12-25 at 2 02 36 PM" src="https://github.com/user-attachments/assets/47533848-0f95-4eab-affa-6d05a8be9664" />


This correlation is saved in Splunk as a reusable detection.

<img width="1351" height="683" alt="Screenshot 2026-12-25 at 2 04 50 PM" src="https://github.com/user-attachments/assets/e015ab62-ed95-4d09-a28e-a1ee81d32237" />

---

## What this project demonstrates

* Building and configuring a Kubernetes cluster from scratch with kind
* Enabling and tuning Kubernetes API audit logging
* Deploying Falco for runtime threat detection
* Building a log pipeline from Fluent Bit to Splunk HEC
* Executing a real credential access technique in a controlled lab
* Writing an SPL detection that correlates multiple log sources
* Mapping attacker activity to MITRE ATT&CK and analyzing it as a defender

---

## Roadmap

I have mapped out future Kubernetes attack patterns that I would be interested in following, such as service account token theft and privileged pod abuse. The first focuses on reading a mounted service account token from inside of a pod, while the second project focuses on deploying a privileged pod that mounts the host. Both have the same goal as this project, which was to detect any potential activity that may occur with the IDS pipeline I have installed.

---

## Repo structure

```
k8s-threat-detection-lab/
├── README.md
├── configs/
│   ├── audit-policy.yaml
│   ├── kind-config.yaml
│   └── fluent-bit-values.yaml   # HEC token redacted

```

> **Note:** All credentials (Splunk HEC token, etc.) have been redacted from committed config files.
