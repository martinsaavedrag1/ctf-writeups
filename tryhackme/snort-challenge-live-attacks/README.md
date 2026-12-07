# TryHackMe — Snort Challenge: Live Attacks

- **Platform:** TryHackMe
- **Category:** Blue Team / Network Intrusion Detection & Prevention (NIDS/IPS)
- **Difficulty:** Medium
- **Tools & Technologies:** Snort 2.9.7 (IDS/IPS Inline Mode), `afpacket` DAQ, `tcpdump`, `u2spewfoo`, Bash (`grep`, `sed`, `tee`), Linux

> **Compliance & OPSEC Notice:** All flags (`THM{REDACTED}`), internal lab IP addresses, and direct task answers have been redacted or generalized in accordance with platform rules. This write-up focuses strictly on traffic triage methodology, Snort rule engineering, and inline containment.

---

## Executive Summary
This investigation documents the detection and active inline mitigation of two live network attack scenarios using **Snort 2.9** deployed in both passive sniffer/IDS mode and inline IPS mode (`-Q` with `afpacket` DAQ):
1. **Scenario 1 (Inbound Brute-Force Defense):** Identified high-frequency TCP connection bursts targeting **SSH (`TCP/22`)**, engineered a custom `drop` signature in `/etc/snort/rules/local.rules`, validated configuration syntax, and blocked the inbound attack inline.
2. **Scenario 2 (Outbound Reverse Shell Containment):** Investigated persistent egress traffic indicative of a reverse shell over **`TCP/4444`** (associated with **Metasploit**) and enforced an inline Snort IPS `drop` rule to terminate the unauthorized outbound session.

---

## Scenario 1: Inbound SSH Brute-Force Mitigation

### 1. Traffic Triage & Service Identification
Before deploying any blocking rule, live and captured traffic on the primary network interface (`eth0`) was inspected using `tcpdump` and Snort's `unified2` binary logs (decoded via `u2spewfoo`):

    # Monitor TCP SYN connection attempts on the interface
    sudo tcpdump -nn -i eth0 'tcp[tcpflags] & tcp-syn != 0' -c 50

    # Decode Snort unified2 event logs
    sudo u2spewfoo /var/log/snort/snort.log | head -n 40

**Investigation Findings:**
- **Attack Pattern:** Repeated inbound TCP SYN bursts and rapid session teardowns consistent with automated credential brute-forcing.
- **Targeted Service & Port:** `SSH` (`TCP/22`).
- **Noise Filtering:** Legitimate local VNC/Websockify management traffic (`TCP/80` -> `localhost:5901`) and cloud instance metadata queries (`169.254.169.254:80`) were isolated and excluded to prevent administrative lockout.

---

### 2. Rule Engineering & Inline Enforcement
First, logging directory ownership (`/var/log/snort`) was verified for the `snort` service user, and a custom IPS rule was appended and verified via CLI (`echo` / `tee` and `grep`) in `/etc/snort/rules/local.rules`:

    echo 'drop tcp any any -> any 22 (msg:"SSH Brute-Force Blocked"; sid:1000003; rev:1;)' | sudo tee -a /etc/snort/rules/local.rules
    grep -n "sid:1000003" /etc/snort/rules/local.rules

*(Note: In production environments, the source network is scoped to `$EXTERNAL_NET` or specific offending hosts rather than `any` to preserve legitimate bastion/management SSH access).*

After validating the rule chain (`sudo snort -T -c /etc/snort/snort.conf`) and testing console alerts (`-A console`), Snort was run in inline IPS mode across the bridged interface pair (`eth0:eth1`) with full logging (`-A full`) for over 60 seconds:

    sudo snort -Q --daq afpacket --daq-mode inline -i eth0:eth1 -l /var/log/snort -c /etc/snort/snort.conf -A full

- **Outcome:** Inbound brute-force traffic on `TCP/22` was blocked inline, generating `flag.txt` (`THM{REDACTED}`) on the desktop.

---

## Scenario 2: Outbound Reverse Shell Investigation & Containment

### 1. Egress Traffic Analysis
To detect post-exploitation or insider command-and-control (C2) channels, outbound network flows were inspected using `tcpdump` and Snort sniffer mode:

    sudo tcpdump -nn -i eth0

**Investigation Findings:**
- **Anomalous Traffic:** Persistent outbound TCP connection attempts targeting destination port **`TCP/4444`**.
- **Associated Tooling:** Default listener port and session behavior correspond to **Metasploit** (`multi/handler`).

---

### 2. Outbound IPS Containment
Using CLI text processing (`echo` / `tee` and `grep`), a custom outbound `drop` signature was added and verified in `/etc/snort/rules/local.rules`:

    echo 'drop tcp any any -> any 4444 (msg:"Outbound Reverse Shell Blocked"; sid:1000004; rev:1;)' | sudo tee -a /etc/snort/rules/local.rules
    grep -n "sid:1000004" /etc/snort/rules/local.rules

After validating the configuration (`sudo snort -T -c /etc/snort/snort.conf`) and verifying alerts in `-A console` mode, Snort was enforced in inline IPS mode with `-A full` and default logging (`/var/log/snort`) for over 60 seconds:

    sudo snort -Q --daq afpacket --daq-mode inline -i eth0:eth1 -l /var/log/snort -c /etc/snort/snort.conf -A full

- **Outcome:** Outbound reverse shell traffic over `TCP/4444` was terminated inline, generating the second desktop flag (`THM{REDACTED}`).

---

## Defensive Takeaways & Hardening Recommendations
- **Scoped Network Variables:** Configure `HOME_NET` with the exact internal subnet CIDR in `snort.conf` rather than `any` so directional rules (`$EXTERNAL_NET -> $HOME_NET`) accurately distinguish external threats from internal traffic.
- **Defense-in-Depth for SSH:** Pair NIDS/IPS signatures with host-level controls (`ufw`, `fail2ban`, SSH key-based authentication, and `PermitRootLogin no`).
- **Strict Egress Filtering:** Enforce default-deny outbound firewall policies on servers so compromised hosts cannot establish reverse shells over non-standard ports such as `TCP/4444`.
