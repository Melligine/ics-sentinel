# ICS Sentinel

A Python tool for reading, parsing, and analysing Modbus TCP industrial control traffic from PCAP captures.

## Overview
ICS Sentinel is a Python network traffic analysis project that is able to read, parse and analyse Modbus TCP communication in industrial environments. This tool is able to read PCAP captures (loopback and Ethernet), parse Modbus TCP frames and build a baseline of normal communication using the results. Using the baseline and detection rules, it is able to send alerts for requests that seem unusual and abnormal based on what normal communication looks like which is useful for both network monitoring and security analysis.

## Why Modbus TCP
Modbus TCP is the de facto protocol for industrial control communication and typically runs on port 502 using standard TCP/IP. It is also used in IIoT gateways and edge devices that bridge industrial equipment to IP networks. It has a fixed 7-byte header and a small set of function codes which makes it relatively straightforward to parse bytes - a core focus of this project. On top of this, it is widely used in real networks which makes it a useful and meaningful test case for network traffic analysis and detection.

## Features
- PCAP Processing: Able to read and process packets from PCAP captures.
- Byte-level protocol parsing: Able to read and parse Modbus TCP MBAP headers and PDU from raw bytes for supported function codes.
- Dynamic header parsing: Able to calculate IPv4 and TCP header lengths from packet data dynamically rather than assuming and relying on fixed offsets.
- Baseline: Saves each communication pair, observed function codes, known source IP addresses, and minimum and maximum starting register addresses.
- Detection rules: Identifies unauthorised sources, unexpected function codes and malformed frames.
- Alerts: Alerts are generated containing the detection rule that was triggered along with the parsed message that triggered it and a reason.
- Evaluation: outputs a final result based on the PCAP file used which is passed through the parser, baseline and detection rules.
- Timing analysis: inter-arrival times and round-trip times for each communication pair.

## What is parsed
- Link layer: loopback (link type 0), Ethernet (link type 1), and Ethernet with a single 802.1Q VLAN tag.
- IPv4: Source and destination address, header length.
- TCP: Source and destination port, data offset.
- Modbus MBAP: Transaction ID, Unit ID. Protocol ID and length are validated but not stored.
- Modbus PDU: Function code, register address, value.
- Timestamp: from the PCAP packet record header (seconds and microseconds).

## Installation and running
Clone the repository and navigate into the project directory:
```
git clone <repository-url>
cd ics-sentinel
```

Create and activate a virtual environment:
```
python -m venv venv
venv\Scripts\activate
```

Install dependencies:
```
pip install -r requirements.txt
```

Run the evaluation:
```
python evaluate.py
```

Run on the Ethernet capture:
```
python evaluate.py ethernet
```

## Creating the test capture

```
python tools/modbus_server.py     # terminal 1
python tools/modbus_client.py     # terminal 2, after starting a capture
```

Capture on the loopback adapter with the filter `tcp port 5020` and save as `data/evaluation.pcap`.

The client script can be edited in order to change the number and type of requests.


The Ethernet test capture `data/ethernet_test.pcap` is not included in the repository. It was converted from the Modbus/TCP PV Inverter Attack Dataset on Zenodo 
(https://zenodo.org/records/23321341), specifically `session2_injection_working.pcapng`. 

To recreate it, download the file and save it as `data/ethernet_test.pcap` in PCAP format (in Wireshark: File → Save As → "Wireshark/tcpdump - pcap").

## Project Structure
```
src/              parser, baseline, detection rules.
tests/            unit tests for each function.
docs/             references, file docs, rules, scope, ADRs.
experiments/      Scapy comparison probe.
tools/            traffic generator used to produce the test capture.
evaluate.py       parses the capture and prints alerts.
```

## Architecture
```
data/evaluation.pcap
    ↓
src/modbus_parser.py     → parse the capture into messages
    ↓
src/baseline.py          → profile normal communication
    ↓
src/detection.py         → compare messages to the baseline
    ↓
evaluate.py              → run the pipeline and print alerts
    ↓
alerts
```

## Testing
The parser (`modbus_parser.py`), baseline (`baseline.py`) and detection rules (`detection.py`) were tested in `tests/`. They can be run by using:
```
python -m pytest -v
```

## Limitations
- PCAP files: currently only supports PCAP captures with the link type 0 (loopback), link type 1 (Ethernet) and Ethernet with a single 802.1Q VLAN tag. Other link types and stacked VLAN tags (Q-in-Q) are not handled.
- Offline analysis: currently only supports reading of saved PCAP files rather than being able to capture live network traffic.
- Limited function codes: not all Modbus function codes are supported - only a select few which means not all requests are able to be validated.
- Baseline limits: the baseline is not able to represent all normal communication within a network  potentially leading to false positives.
- Limited detection: only 3 detection rules currently exist which do not cover all traffic reliably allowing things such as valid malicious messages to bypass them.
- No prevention: Alerts do not prevent any unusual or malicious traffic - they only display a message.
- IPv4 only: The parser assumes only IPv4 headers therefore IPv6 is not handled.

## Future implementations
- Support for other link types (Linux cooked capture, raw IP).
- Stacked VLAN tags (Q-in-Q).
- Live packet capture.
- Support for more Modbus function codes
- Larger baseline.
- More detection rules.

## Documentation
- [`docs/decisions.md`](docs/decisions.md) — architecture decision records
- [`docs/references.md`](docs/references.md) — sources
- [`docs/parsing.md`](docs/parsing.md) — protocol reference and known limitations
- [`docs/baseline.md`](docs/baseline.md) — baseline structure and how to regenerate it
- [`docs/detection_rules.md`](docs/detection_rules.md) — detection rules
- [`docs/observation_scope.md`](docs/observation_scope.md) — observation scope and limitations
- [`docs/results.md`](docs/results.md) — evaluation results
- [`docs/timing.md`](docs/timing.md) — timing analysis reference
- [`docs/evaluate.md`](docs/evaluate.md) — evaluation script reference

## AI Disclosure
Code implementation was assisted with the use of AI tools. Design decisions, choice of rules, and research are the author's own work. All documentation was written by the author with support from AI for basic structure, layout, grammar and spelling.

## References
Full list in `docs/references.md`.