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