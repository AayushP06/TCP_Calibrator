# TCP Calibrator data plan (Phase 1)

Status: **draft for owner review; no data have been downloaded.** This plan is based on source pages checked on 2026-11-18. The current checkout is a legacy TCPTracker application and does not contain the `tcptracker/` packet-window pipeline described in the overhaul brief. Dataset selection therefore remains provisional until packet parsing and label compatibility are checked in Phase 2.

## Data grades

- **A:** Real packet captures from a public labeled dataset. These are testbed captures or heuristically labeled backbone traces, not “in the wild” model results.
- **B:** Captures generated between machines the owner controls over a real network path, with timestamps recorded by the generator.
- **C:** Unlabeled public-sensor background traffic. No recall will be reported for this grade.
- **Simulated:** Generated fixture traffic only; never used for a README headline.

Do not mix grades in one metric. Keep packet captures local under ignored `data/`; do not commit PCAPs, raw third-party addresses, or payloads. For public material, use short-lived, pseudonymized addresses and no payload bytes.

## Candidate assessment

| Dataset | Grade and capture point | Availability and size | Labels and fit | Terms / decision |
|---|---|---|---|---|
| [MAWILab v1.1 + MAWI archive](https://www.fukuda-lab.org/mawilab/index.html) / [WIDE archive](https://mawi.wide.ad.jp/mawi/) | A; backbone link, not a server-side capture. | MAWI provides daily samplepoint-F PCAP traces and linked MAWILab anomaly labels. Exact bytes for a chosen trace are not listed on the index and remain to be checked before any transfer. MAWILab stopped updating in Dec 2024. | Labels identify anomalous, suspicious, notice, and benign traffic using multiple detector families; taxonomy includes TCP scans and DoS. They are consensus/heuristic labels, not packet-level ground truth. Inspect a stratified sample manually; keep `notice` separate. Likely poor fit to a victim-specific supervised label because this is backbone traffic and attacks need not have one known victim. | WIDE permits research use only and prohibits privacy-invasive actions. IPs are anonymized; payload policy and WIDE privacy guidelines must be reviewed before use. Candidate for a carefully limited exploratory/shift evaluation, not initial supervised training. Do not redistribute captures. |
| [CIC-DDoS2019](https://www.unb.ca/cic/datasets/ddos-2019.html) | A; CIC testbed, with victim/server and attacker-network capture points. | Official page links to the CIC download portal. On 2026-11-18 the portal rendered a server error and a personal-information form; it did not expose a file inventory or exact byte sizes. A secondary dataset catalog reports about 24.4 GB packed; treat this as an estimate, not an official size. Must identify the server-side SYN and benign slices and verify sizes before download. | Official page documents SYN attack intervals on both days and per-machine PCAPs, plus benign traffic. Labels are testbed ground truth/timing metadata, not in-the-wild. Likely best initial Grade-A fit if the chosen victim/server PCAP covers attack and benign periods and traffic can be mapped to the app's windows. | Official page allows reuse/redistribution with required dataset and paper citation. Full files exceed 1 GB; owner approval required before download. Preferred A candidate after slice and size verification. |
| [CIC-IDS2017](https://www.unb.ca/cic/datasets/ids-2017.html) | A; multi-host enterprise-style testbed, mirror-port capture with attacker and victim networks. | Official page lists five PCAP days at 7.8, 8.3, 11, 11, and 13 GB (51.1 GB total by addition). Thursday and Friday contain several attacks; Wednesday includes DoS, but not an expressly listed SYN flood. Download requires the CIC portal. | Published attack times and host topology support time-based labels. Includes normal and attack intervals. Labels are testbed-generated and not proof of general internet performance. | CIC permits reuse and redistribution with citation. Even the smallest documented day is >1 GB; no download until explicit owner approval. Secondary candidate if CIC-DDoS cannot provide a practical, well-labeled server-side slice. |
| [UNSW-NB15](https://research.unsw.edu.au/projects/unsw-nb15-dataset) | A; IXIA-generated traffic captured in UNSW Cyber Range. | Official source page says 100 GB of raw PCAP traffic and links to a SharePoint download. Download availability is visible, but per-file size and access were not verified. | Nine attack categories plus normal, with ground-truth and event files. The attack taxonomy is broad, not a specific SYN-flood benchmark. | Official page grants free use for academic research and requires citations; commercial use must be agreed with authors. Not selected for initial acquisition due to large size and weaker SYN-specific fit. |
| [CTU-13](https://www.stratosphereips.org/datasets-ctu13/) | A; botnet activity captured in a university network. | Official page offers capture-by-capture files and a 1.9 GB tarball. Full pcap with benign/background traffic is withheld for privacy; only botnet PCAP and labeled flow records are public. | Labeled botnet, normal, and background flows. Not a SYN-flood corpus, and full captures needed to align labels to packet windows are unavailable. | Official overview says CC-BY; cite the dataset paper. Not selected for this TCP-flood experiment. |

### Proposed acquisition order

1. First inspect the CIC-DDoS2019 download portal and the file inventory without downloading. Identify only a victim/server-side capture slice that contains the documented SYN event plus adjacent benign traffic. Record exact URL, size, checksum, capture point, and terms before requesting approval.
2. If no small/partial server-side slice is offered, compare the CIC-IDS2017 Wednesday PCAP with the actual attack taxonomy and consider a partial-range download only if the provider supports it and labels remain valid. The full day is 13 GB and requires explicit approval.
3. Separately evaluate a small MAWI/MAWILab trace for anomaly-shift analysis after reviewing WIDE privacy guidelines and checking exact file size. Do not treat backbone labels as ground truth or mix them with testbed metrics.
4. Generate Grade-B captures only on a path between owner-controlled hosts after the owner confirms both endpoints and provider terms. Begin with benign capture verification; any attack generation must target only that approved victim.

No candidate is approved for download by this plan. Do not fetch datasets until the owner approves a named file/slice, its exact size, and storage location. For any selected file, record SHA-256 after transfer in a checked-in manifest; the checksum must be calculated from the exact acquired bytes, never copied from an unverified mirror.

## Grade-B capture design

Target at least 30 captures across at least two days, at least three generator implementations/tools, and leave one generator/tool out of training and validation for evaluation. Include benign web traffic, and label all windows from generator-emitted UTC start/stop events. Include fixed-source SYN, low-rate SYN, and benign load cases only on owner-controlled systems. Do not spoof source addresses unless the owner has verified provider permission and network safeguards. Keep tested PPS rates bounded to the explicitly approved plan. Capture with a short snap length (for example, `tcpdump -s 96`) to avoid storing payload content, and record sensor interface, capture point, clock synchronization, software versions, drop counters, and run ID.

**Not yet run:** no owned hosts, authorized network path, provider terms, or capture interface were supplied in this workspace. Therefore no Grade-B attack or load test was run.

## Approval gates and outstanding checks

- Owner approval needed before any dataset download exceeding 1 GB, VPS/cloud use, system package install, privileged capture, or internet exposure.
- Owner must identify the two controlled hosts and confirm provider AUP/anti-spoofing rules before any Grade-B traffic run. The harness does not support source spoofing.
- Verify exact file URLs and byte sizes after the CIC portal is available / a MAWI date page is inspected. The CIC-DDoS2019 portal was checked on 2026-11-18 and returned a server error with a personal-information form instead of a file inventory. Do not use a third-party mirror unless its provenance, hash, and terms are independently established.
- Review [WIDE privacy guidelines](https://mawi.wide.ad.jp/mawi/guideline.txt) before MAWI use; no sample manual review of raw packets was performed as part of this planning phase.
- Ensure labels, generator logs, and packet timestamps use UTC and distinguish capture start/stop from attack start/stop.

## Acquisition records still required after owner selection

- `data/labels.csv`: populated at capture time using [LABELS_SCHEMA.md](LABELS_SCHEMA.md); capture files remain ignored and uncommitted.
- A source manifest records dataset/version, grade, URL, retrieval date, exact bytes, SHA-256, license/citation, capture point, label source, and any anonymization/transform.

The exact hash and source manifest are intentionally deferred until one file is selected. Providing placeholder hashes or unverified mirror URLs would make acquisition instructions misleading. The parameterized downloader is `scripts/fetch_data.py`; it accepts only HTTPS URLs on named provider domains, requires exact size and SHA-256, refuses overwrite, writes under ignored `data/raw/`, and requires an explicit large-transfer flag for files over 1 GiB. It has not been run.

Example syntax only, with intentionally invalid placeholders:

```powershell
python scripts/fetch_data.py --url https://cicresearch.ca/approved-file.pcap --sha256 REPLACE_WITH_VERIFIED_HASH --expected-bytes REPLACE_WITH_VERIFIED_SIZE --output-name selected-slice.pcap
```

For a file larger than 1 GiB, append `--owner-approved-large-download` only after the owner approved that exact file and size.

The bounded capture harness is `scripts/capture_grade_b.py`. It supports Scapy, hping3, and nping SYN generators plus bounded Python HTTP benign requests; target ranges, rates, duration, and total packet count are capped. Non-loopback runs require a private RFC1918 target, explicit operator acknowledgement of ownership, and `--real-network-path`. Loopback captures must be marked `simulated`, never Grade B. TCP payload is stripped before PCAP writes. The harness has not been run and does not expose OS capture-drop counters (recorded as unavailable).

Example syntax only (do not run until the named hosts, interface, provider terms, and traffic window are approved):

```powershell
python scripts/capture_grade_b.py --target 192.168.1.25 --iface eth0 --capture-point victim_host --target-id victim-01 --event syn_flood --generator scapy --rate-pps 200 --duration 10 --i-control-target --real-network-path
```

## Source notes

- MAWI archive page: traces are tcpdump captures, IPs scrambled, and use limited to research; FAQ describes IP anonymization and capture loss/timestamp limits. The linked privacy guideline says remove TCP/UDP payloads, scramble addresses, and limits use to research.
- MAWILab home and documentation: operation stopped in Dec 2024; labels include anomalous, suspicious, notice, and benign, with detector-derived anomaly taxonomy.
- CIC-IDS2017 official page: testbed description, published capture point/attack windows, daily PCAP sizes, and citation requirements.
- CIC-DDoS2019 official page: testbed, labeled PCAP/flow data, SYN interval, and citation/reuse terms.
- UNSW-NB15 official page: 100 GB packet capture, attack classes, SharePoint availability, and academic/commercial use terms.
- CTU-13 official page and overview: capture-by-capture download, 1.9 GB archive, privacy limitations, labels, and CC-BY.
