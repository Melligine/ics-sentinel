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
Discarding malformed frames was considered by returning `None` from `create_message()` but was rejected due to the fact that they can sometimes contain important information that would therefore be lost. Raising an exception for malformed frames was also considered and rejected due to the fact that it would require its own handling otherwise it would interrupt the parsing. Even if handled, it still provides the same information as `malformed_reason` but in a form that the rest of the project cannot read.

### Consequences
Malformed Modbus frames are able to be seen in the parsed output along with an explanation of what the problem was, which therefore allows important traffic to be detected. However, this also leads to the problem of a parsed output containing missing fields as well as the fact that keeping malformed records might make the output bigger.






## References

Claims about Modbus frame structure, function codes, and data encoding are based on [1].
The function code scope decision in ADR-003 is based on information found in the SCADA documentation in [2].
Full references are in `docs/references.md`