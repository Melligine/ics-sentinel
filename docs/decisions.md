# Architecture Decision Records

## ADR-001: Custom Modbus TCP parser

**Date:** 2026-11-02
**Status:** Accepted

### Context
Initially the project development plan was to use Scapy's ModbusADURequest layer for parsing and then I would compare the results with my own parser. However, Scapy would work for frames that are already well-formed but would have struggled with detecting malformed-frames and would also create the problem of having to learn and understand the internals of the Scapy dissector along with its behaviour. On top of this, the length of code required to implement the Scapy parser would have been a lot more work in terms of being roughly double the size and needing more understanding. The main objective of the project is to create a parser that is able to be fully understood with no sole dependency on an external parser.

### Decision
Instead of using Scapy, I will be using the Python module `struct` which interprets bytes as packed binary data. The parser will read the raw bytes of the 7-byte MBAP header and slice it into the 4 separate fields(Transaction identifier(2), Protocol identifier(2), Length(2), Unit identifier(1)). After the header, the parser reads the one-byte function code and the remaining bytes differently based on the function code itself. Frames that fail validation for various reasons would get a malformed_reason field rather than being discarded.

### Scope
I will be using Modbus TCP communication on port 502 rather than Modbus RTU and Modbus over UDP since it is able to read network captures and uses a clean 7-byte header with an explicit length field. It parses function codes (1-6, 15, 16, and 43), whilst also logging other function codes without data extraction. It also processes both requests and responses, however, security detection rules only look at the requests. Broken and invalid frames are saved and marked rather than being discarded.

### Alternatives considered
Scapy rejected due to the fact that its dissector does not validate malformed frames and using it correctly requires deep understanding into the internals of the dissector and its behaviour. The probe (`experiments/scapy_malformed_probe.py`) shows that it accepts a frame with protocol ID 1, a frame in which the length field disagrees with the payload, and produces a truncated frame in which the function code cannot be read. Using Scapy would treat invalid frames as valid or fail.
Third-party Modbus parsers were also rejected due to the fact that they are unnecessary for this specific project since the parsing task doesn't require a library due to the small size of it.

### Consequences
The parser and overall code of the project is much more simplified and explainable as well as being dependency-free. The lack of the ability to compare results with Scapy is a limitation in terms of validation since if a frame is parsed incorrectly then it would be a detection failure. Implementing Scapy is a feature that could be added in the future purely for the purpose of comparing results with my own parser and would be recorded in a new ADR that supersedes this one. Scapy would be used only as a reference parser and not a production dependency.



## ADR-002: Parsed message structure

**Date:** 2026-11-07
**Status:** Accepted

### Context
The parser reads a Modbus frame from a PCAP file and the parsed message is a python object which will be used by the rest of the project.

A decision was required on how a parsed message should be stored in python.

Recorded retrospectively.

### Decision
A parsed message is a plain python dictionary in which every parsed message has the same set of field names making it easier for the rest of the project to access the information consistently. The Modbus fields (unit_id, function_code, register_address, value) are defined in the modbus specification [1]. The IP address fields (src_ip, dst_ip) are defined in [5]. The TCP ports (src_port, dst_port) are defined in [3]. Section 5 of the PCAP specification describes the packet record header in which it contains the timestamp [4]. Malformed_reason is part of the parser's output and is set by the parser when a frame fails validation. The transaction_id field is extracted from the MBAP header and can be used to match Modbus requests with their responses.

The full set of fields is: unit_id, function_code, register_address, value, src_ip, dst_ip, src_port, dst_port, timestamp, malformed_reason, and transaction_id

### Alternatives considered
Using python classes instead of dictionaries was considered. However, dictionaries were chosen due to the fact that they are simpler to understand and implement as well as the fact that it would've required an extra conversion step which would have been unnecessary.

### Consequences
Positively, using dictionaries makes parsed messages simple to access and use throughout the project and having the same set of field names for every message makes all data produced far easier to work with. 

Negatively, a mistyped dictionary key can lead to a runtime error, whereas a dataclass provides more structure.



## ADR-003: Function-code scope

**Date:** 2026-11-07
**Status:** Accepted

### Context
A decision needed to be made of which Modbus function codes the parser should fill with real data.

Recorded retrospectively.

### Decision
The parser supports and fills in values for:

1: Read Coils
2: Read Discrete Inputs
3: Read Holding Registers
4: Read Input Registers
5: Write Single Coil
6: Write Single Register
15: Write Multiple Coils
16: Write Multiple Registers
43: Read Device Identification

Any code that the parser does not understand is still recorded but doesn't have its address or value fields extracted.

### Alternatives considered
Supporting every single function code was considered but rejected due to the fact that it would require extra development time and code even though they would not provide any useful data and therefore was not implemented. On top of this, function codes 7, 8, 11, 12 and 17 are marked as "serial line only" in the Modbus specification and therefore do not appear on TCP networks. Function codes: 20 (Read File Record), 21 (Write File Record), 22 (Mask Write Register), 23 (Read/Write Multiple Registers), 24 (Read FIFO Queue) are not used in this project. This is due to the fact that in the Transnet Pipelines SCADA communication plan for the PLC/SCADA communication examined they are not used, unlike 1-6 and 15-16 [2]. This is a scope decision based on a verified SCADA configuration.

### Consequences
Positively, limiting the amount of function codes supported makes the parser much more simplified and reduces bloat.

Negatively, function codes that aren't supported will not have their data extracted which means that some information will not be available and on top of this, implementing any new function codes would require changes to the parser.



## ADR-004: Link-type detection

**Date:** 2026-11-07
**Status:** Accepted

### Context
PCAP files use different link-layer headers depending on what network interface is being used to capture packets such as Ethernet or loopback captures having different header lengths. The parser needs to identify the link type in order to determine the location of the IP header so that the parser doesn't read packet data from the wrong part and therefore causing it to not parse properly. Ethernet has a 14-byte header, whereas Windows loopback adapter used to create the `modbus_sample.pcap` test file through Npcap on Wireshark has a 4-byte header.

### Decision
The `read_pcap_packets()` function returns the link type along with the captured packets. The parser only supports loopback captures and uses a 4-byte offset in order to find where the header starts. 

### Alternatives considered
Supporting Ethernet was considered but rejected since I was not able to find an Ethernet Modbus capture in order to test it in the parser and update the code accordingly. On top of this, creating my own Ethernet Modbus capture was considered but also rejected due to the extra development time required which would have been better spent elsewhere. Supporting only Ethernet over loopback was rejected since loopback was the more logical and convenient method in terms of test capture. There are many other types of link-types, however, others were not considered due to the fact that attempting to implement everything would cause significant bloat and time.

### Consequences
The parser is able to parse loopback captures. However, Ethernet captures are not able to be parsed and would be rejected which is a deliberate limitation. Implementing Ethernet is a possibility for a future implementation. Captures with any other link type will return a 'None'.



## ADR-005: Handling Malformed Modbus Frames

**Date:** 2026-11-08
**Status:** Accepted

### Context
The parser needs to be able handle Modbus TCP frames that contain incomplete or malformed headers. If these frames were to be discarded then that would mean that malformed traffic that could have been important would be lost and therefore cannot be reported. The custom parser gives far more explicit control over malformed frame detections than Scapy which is a big reason why it was rejected in ADR-001

### Decision
The malformed frames will still be able to produce a parsed record by filling the fields that were able to be extracted and the `malformed_reason` would explain what the problem was. Fields that cannot be extracted will be set to `None`. 

### Alternatives considered
Discarding malformed frames was considered by returning `None` from `create_message()` but was rejected due to the fact that they can sometimes contain important information that would therefore be lost. Raising an exception for malformed frames was also considered and rejected due to the fact that it would require its own handling otherwise it would interrupt the parsing. Even if handled, it still provides the same information as `malformed_reason` but in a form that the rest of the pro ject cannot read.

### Consequences
Malformed Modbus frames are able to be seen in the parsed output along with an explanation of what the problem was, which therefore allows important traffic to be detected. However, this also leads to the problem of a parsed output containing missing fields as well as the fact that keeping malformed records might make the output bigger.



## ADR-006: Baseline

**Date:** 2026-11-10
**Status:** Accepted

### Context
The project needs to be able to learn what typical communication looks like with Modbus so that it is able to detect and identify unusual and potentially dangerous traffic. This would take place in the baseline. This meant that a decision needed to be made about what information should be stored as well as what messages the structure should be built upon. Srivastav et al (2015) demonstrate that SCADA network traffic has characteristics that can be used to build profiles of normal network behaviour which supports the use of baseline profiling in order to be able to detect and identify any unusual traffic and activity within ICS networks [7].

### Decision
The baseline will be built with Modbus traffic that was previously recorded and will create a profile for each communication pair which will be (src_ip, dst_ip, unit_id). Each profile will store the function codes that were within the packet along with the minimum and maximum register addresses that were extracted. On top of this, a separate set will store all known source IP addresses. The baseline will only use fully formed requests that were sent to the Modbus port and will exclude responses and malformed messages to ensure consistent behaviour: `dst_port == MODBUS_PORT` and `malformed_reason is None`. The baseline will store a JSON file in which it will save and access information for the detection engine. The baseline will only use the first normal phase of the evaluation pcap as training whilst the rest of the packet will then be evaluated against it.

### Alternatives considered
Including malformed messages in the baseline was considered but was rejected due to the fact that broken traffic isn't technically normal behaviour and therefore shouldn't be treated as such.
Responses were also considered but rejected due to the fact that they would cause duplicate information that is already represented from requests and therefore distort the overall record.
Storing extra information such as value ranges are not necessary since they aren't pivotal to the baseline due to the fact a single write in the Modbus capture would cause the range to just be a single value causing any other value to be flagged.
Storing timing could be added in the future but are not necessary since they aren't pivotal to the baseline and would also require changes to the parser in order to extract timestamps.

### Consequences
Positively, the baseline is small and every field provides genuine information and meaning rather than being bloated with unnecessary information.
The baseline will be trained using a single Modbus capture and the first phase of data will be normal which will be what the rest of the capture is evaluated against. However, the biggest concern with this is the fact that both the attacks and future detection rules would be produced by the same person therefore the evaluation may overstate the detection quality. Another limitation is that a real life setup would require much more Modbus capture over a long period in order to be fully trained relatively accurately. 


## ADR-007: Detection Rules.

**Date:** 2026-11-13
**Status:** Accepted

### Context
The Modbus baseline records and describes what normal Modbus communication should look like based on the training. In order to be able to actually decide what activity could potentially be malicious or unusual in any way, a set of detection rules are required in order to compare incoming Modbus requests to the baseline.

### Decision
The detector uses 3 different rules in which each take a parsed message and the baseline and returns an alert along with its rule name, severity, message and the reason based on the activity detected. Else, it returns `None`.

The three rules are:

- Unauthorised source - detects requests from source IP addresses (`src_ip`) and sends an alert if it is not in the baseline's `sources` list.
- Unexpected function code - detects requests that use function codes that are not in the baseline profile for that communication pair. If that pair is not in the baseline then the rule returns `None` since the unauthorised source rule already covers that and therefore it would cause a double alert.
- Malformed frame - detects requests that contain malformed Modbus frames.

### Alternatives considered
- Frequency and timing detection - This was rejected due to the fact that the parser does not currently extract timestamps which is required for timing detection. It could also lead to false positives when legitimate bursts of traffic change.
- Register range detection - Rejected due to the fact that the training capture for this project is too small and therefore legitimate requests that are outside of the observed range would trigger alerts even though the baseline records minimum and maximum starting registers.
- Value-based detection - Rejected due to the fact that a legitimate change in the register value could trigger an alert and be classed as unusual because the current training capture contains a small amount of write operations which aren't enough to establish reliable normal values.
- Machine learning/statistical detection - Rejected due to the training data for this project being too small for a proper model and also the fact that rule based detection is able to provide a more meaningful and clearer explanation.

### Consequences
The detector will use 3 different rules: unauthorised source, unexpected function code and malformed frame. Each alert will identify and state the rule that caused it to be triggered and will provide a reason. However, the detector will not be able to identify all malicious messages or attacks due to the fact that an attacker using an authorised source, supported function codes, and a well-formed frame could potentially avoid being detected due to the limitations of the project itself. This includes advanced attacks that behave like legitimate behaviour. The rules themselves are therefore essentially a basic detection layer rather than a complete and advanced detector.


## ADR-008: Timing Analysis.

**Date:** 2026-12-13
**Status:** Accepted

### Context
The parser extracts timestamps from a PCAP file but does not do anything with them. A decision was required on what needed to be measured, how to pair requests with responses, and how to summarise the results in order to fully implement timing analysis which would add further insight into the network analysis itself.

### Decision
The timing module will contain three different sections:
- Inter-arrival times: The time between each request that come from the same communication pair. It will be used to analyse the polling frequency. 
- Round-trip times (RTT): The time between a request and its response. Will be used to measure the response latency.
- Summary statistics: The count, minimum, maximum, mean and standard deviation for both measurements.

Inter-arrival times will be grouped by communication pair (source IP, destination IP and Unit ID) to avoid mixing devices polling at different rates since grouping by source IP alone would mix intervals.

Requests and responses will be matched together based on the connection identity (Source IP and source port) along with the transaction ID + Unit ID rather than just transaction ID alone since different TCP connections can use the same one.

### Alternatives considered
- Using transaction ID alone: Rejected because different clients can use the same ID at the same time which could pair the wrong requests and responses together.
- Using port pairs alone: Rejected because ports cannot distinguish between individual transactions since every Modbus transaction uses the same ports.
- Reporting only the mean: Rejected because it doesn't show how much timing varies between requests since a stable and erratic poller can both have the same mean.
- Grouping by Source IP only: Rejected because one source can communicate with multiple devices or Unit IDs that have different polling rates.

### Consequences
The timing module will be able to measure the time between requests and response times from captured traffic that include timestamps. The accuracy of the figures depends on the capture itself and how long it runs, how many devices it contains, and how the timestamps are recorded from it.


## ADR-009: Ethernet Capture Support

**Date:** 2026-12-18
**Status:** Accepted

### Context
Originally the parser was only able to parse loopback captures (link type 0) as stated in ADR-004 since at the time it was more useful than ethernet capture support as well as the fact that implementing it would have taken extra development time which wasn't available at the time. A loopback-only parser is unable to read captures from real networks which are typically Ethernet (link type 1) and therefore the tool was restricted with what traffic it could analyse. Ethernet frames use a 14-byte header structured with a 6-byte destination MAC, 6-byte source MAC, and a 2-byte EtherType [8]. Ethernet frames with the 802.1Q VLAN tag contain an extra 4 bytes before the 2-byte EtherType field which makes it 18 bytes [9].

### Decision
The parser will support Ethernet captures (link type 1) along with the initial loopback captures (link type 0).

The `parse_pcap` function will be updated to map the link type to a link-header length of 4 bytes for loopback and 14 bytes for Ethernet. It will then pass that to the `extract_ip_tcp_fields` function. Other link types are still rejected but could still be implemented in the future.

Ethernet frames that contain the 802.1Q VLAN tag will be detected by checking the EtherType field. If it is `0x8100` then the IP header will start at byte 18 instead of 14. `0x8100` is the Tag Protocol identifier [9].

### Alternatives considered
- Keeping only loopback: Rejected because the tool would be limited with the captures it can parse.
- Using only Ethernet: Rejected because it would break the current tool.
- Supporting more link types: Rejected because Ethernet and loopback cover most cases and each new link type would require its own test capture.
- Ignoring VLAN tags: Rejected because Modbus traffic with a VLAN tag is common in industrial networks and if the parser assumed every Ethernet frame is 14 bytes then it would misread frames with the tag.

### Consequences
The parser will be able to process both loopback and Ethernet PCAP captures. ADR-009 supersedes ADR-004 since Ethernet support was initially rejected. Other link types remain rejected but could be implemented in the future if required. Only single 802.1Q VLAN tags are detected which means that frames with stacked VLAN tags (Q-in-Q) are not handled and the frames may be misread.





## References

Claims about Modbus frame structure, function codes, and data encoding are based on [1].
The function code scope decision in ADR-003 is based on information found in the SCADA documentation in [2].
Full references are in `docs/references.md`