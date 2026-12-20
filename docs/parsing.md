# Modbus TCP Parser Documentation

This document provides technical documentation for the Modbus TCP Parser. 

### Malformed reasons

Malformed reason                        Meaning

`frame_too_short` - The received frame is too short to contain the MBAP header and function code.
`invalid_protocol_id` - The protocol ID is not 0.
`invalid_length` - The MBAP length is less than minimum 2 bytes. 
`length_mismatch` - The MBAP length does not match the frame length.

`truncated_read` - Read request has less than 4 bytes.
`invalid_read_length` - Read request has more than 4 bytes.
`truncated_write` - Single write has less than 4 bytes.
`invalid_write_length` - Single write has more than 4 bytes.
`truncated_write_multiple` - Multi-write has less than 5 bytes
`truncated_device_id` - RDI (Read Device Identification) request has less than the required 3 bytes.
`invalid_mei_type` - The MEI type is not the RDI required 0x0E.
`truncated_read_response` - Read response has no byte-count field.
`invalid_read_response_length` - The byte-count field does not match the actual number of data bytes received.

### Function codes

The parser reads the following codes:
- 1-4: Read operations (Read Coils, Read Discrete Inputs, Read Holding Registers, Read Input Registers).
- 5-6: Single-write operations (Write Single Coil and Write Single Register).
- 15-16: Multiple-write operations (Write Multiple Coils and Write Multiple Registers).
- 43: Read Device Identification.

Function codes 7, 8, 11, 12, 17, 20 - 24 are not parsed due to the fact that in the Modbus specification, 7, 8, 11, 12, 17 are marked "Serial Line Only" which means that they are not intended for standard Modbus TCP operations. 20 - 24 are: 20 (Read File Record), 21 (Write File Record), 22 (Mask Write Register), 23 (Read/Write Multiple Registers), 24 (Read FIFO Queue) are not used in this project due to the fact that in the Transnet Pipelines SCADA communication plan for the PLC/SCADA communication examined unlike 1-6 and 15-16 [2]. This is a scope decision based on a verified SCADA configuration.

For function codes 1-4, the parser takes the register address from the requests and validates the byte counts in its responses. It does not currently extract register values from read responses. Function codes that are not supported or are not known are still recorded but the parser does not extract their register address or value so the fields are returned as `None`

### Scope

The full scope decision is in ADR-001 (`docs/decisions.md`).

### Known limitations

The parser is limited in many ways such as:

- The parser is not able to validate all Modbus function codes or every single malformed request. Unknown function codes return `malformed_reason: None` since they are valid Modbus but outside of the parser's scope.
- 15 and 16 (Multiple-write requests) are not fully validated and the byte count is not checked against the data. The parser also only extracts their starting register address. It does not extract the written values or validate the byte count
- Exception responses are not identified or handled.
- RDI requests (43) only check the minimum data length and MEI type but not Read Device ID code or Object ID. The parser is also unable to distinguish between RDI requests and responses.
- The parser assumes that each TCP payload that is captured contains a complete Modbus TCP message. It is not able to reassemble TCP streams which means that if messages are split across multiple messages within a single TCP payload, it may not be parsed properly.




## Packet Header Extraction

### Loopback Header (link type 0)
The test capture was created using the Windows NPcap Loopback Adapter. The loopback header is 4 bytes long so therefore the IPv4 header begins at offset 4 in the captured packet.

The parser attempts to extract both the source and destination IP addresses and TCP ports from every captured Modbus packet and it uses a 4-byte loopback header in order to locate the start of the IPv4 header. It then calculates the IPv4 and TCP header lengths dynamically to find the TCP payload.

A standard version without options or padding would look like: Loopback header + IPv4 Header + TCP Header = 4 + 20 + 20 = 44 bytes.

### Ethernet Header (link type 1)
Ethernet headers are 14 bytes long structured with a 6-byte destination MAC, 6-byte source MAC, and a 2-byte EtherType [8]. The IPv4 header begins at offset 14 in the captured packet.

Ethernet frames with the 802.1Q VLAN tag contain an extra 4 bytes before the 2-byte EtherType field which makes it 18 bytes [9]. The parser detects this by checking if the EtherType is `0x8100`. If it is then the parser starts the IPv4 header at offset 18 instead of 14.

A standard version without options or padding would look like: Ethernet header + IPv4 Header + TCP Header = 14 + 20 + 20 = 54 bytes.


### IPv4 Header
The format for the IPv4 header is defined in section 3.1 in RFC 791[5]. The standard IPv4 header is 20 bytes long when no options or padding are added which means that the header could potentially be longer with optional fields.

The source and destination IP addresses are each 32 bits (4 bytes) long in which the source occupies bytes 12-15 and the destination occupies bytes 16-19 of the header. Even when optional fields are included, both of them are fixed at these bytes. However, the packet positions depend on the link header length in which for loopback, the source and destination IP shift to 16-19 and 20-23. For Ethernet it becomes 26-29 and 30-33. For Ethernet with a VLAN tag it becomes 30-33 and 34-37.

### TCP Header
The format for the TCP header is defined in section 3.1 in RFC 793 [3]. 

The source and destination TCP ports are each 16 bits (2 bytes) long in which the source port occupies the first 2 bytes of the TCP header (0-1) and the destination port occupies the next 2 bytes (2-3) of the TCP header. Based on the link header length and a standard 20-byte IPv4 header, the TCP header begins at byte 24, 34 for Ethernet, and 38 for VLAN-tagged Ethernet. Therefore the source port occupies the first 2 bytes of the TCP header and the next 2 for the destination port. For example, Link type 0's source port occupies bytes 24-25 and the destination port occupies bytes 26-27.

The parser uses struct.unpack(">H",....) in order to convert 2 bytes into an unsigned 16-bit integer. H - 2 bytes, B - 1 byte. > specifies big-endian byte order, which is the network byte order used by TCP. 8 bits in a byte therefore 32/8 = 4 and 16/8 = 2

### Timestamp Extraction
Each packet record in a PCAP file begins with a 16-byte record header in which the first 8 bytes contain the timestamp containing 4 bytes of seconds + 4 bytes of microseconds (Both are little-endian) [4]. The parser reads both of these values and combines them into a single float:

timestamp = seconds + (microseconds / 1_000_000)

The timestamp is stored in the `timestamp` field in the parsed message and is used by the timing analysis (`docs/timing.md`).

### Extracted fields
The four fields (src_ip, dst_ip, src_port, dst_port, timestamp) are part of the parsed message described in ADR-002 (`docs/decisions.md`).

### Known limitations
The current parser calculates the IPv4 header length dynamically which means that it is able to account for IPv4 options when attempting to locate the TCP header. However:

- It is unable to validate the IP version or verify that the packet uses TCP which means that non-IPv4 and non-TCP packets could be wrongly interpreted.
- Only link types 0 (loopback) and 1 (Ethernet) are supported. Other link types are rejected.
- Only a single 802.1Q VLAN tag is able to be handled. Frames with stacked VLAN tags (Q-in-Q) are not detected and would be misread.
- Only IPv4 is supported and therefore IPv6 is not handled.

## Modbus TCP message structure
The parser follows the Modbus TCP message structure that is outlined in the "MODBUS MESSAGING ON TCP/IP IMPLEMENTATION GUIDE V1.0b" [6], in which a Modbus TCP message consists of a 7-byte MBAP header which is followed by the PDU (Protocol Data Unit).

## MBAP header parsing
The `parse_header()` function extracts the four fields in the MBAP header which are: Transaction Identifier - 2 bytes, Protocol Identifier - 2 bytes, Length - 2 bytes, and Unit Identifier - 1 byte. The parser also checks the header for malformed conditions such as an Invalid Protocol Identifier, an invalid length, and a mismatch between the lengths.

## PDU Parsing
The structure of the PDU parser and the included function codes are based on information in Modbus Application Protocol Specification V1.1b3 [1]. The PDU starts after the 7-byte MBAP header and its first byte contains the function code which identifies which Modbus operation is occuring.

The `parse_pdu()` function uses each function code to determine how the rest of the PDU data will be read and extracts the register address and value based on the function code.

The Modbus TCP payload consists of:
- Bytes 0-6: MBAP header.
- Byte 7: Function code.
- Byte 8 onwards: Remaining PDU data.

## Packet parsing and payload extraction
The `parse_pcap()` function processes the packets that were extracted from the PCAP file. The parser supports both loopback (link type 0) and Ethernet (link type 1) captures. The link type is read from the PCAP header and is mapped to a link header length which changes based on the type: 4 bytes for loopback, 14 bytes for Ethernet, and 18 bytes for Ethernet with a VLAN tag.

The parser uses the calculated IPv4 and TCP header lengths in order to determine where the Modbus TCP payload begins, in which it then extracts the payload using the calculated payload offset instead of using a fixed byte position,

The parser also checks the source and destination TCP ports against the Modbus port in order to see if the packets actually belong to Modbus TCP communication. The port defaults to port 502 but can be changed dynamically when `parse_pcap()` is called. The parser checks responses by seeing whether the TCP source port is the same as the configured Modbus port. If it is, the message is then treated as a response otherwise it is treated as a request.

## Read Response Validation
For Modbus read responses, the parser will perform a check on the response data by first checking that the byte-count field is there then compares the byte count against the actual number of data bytes that were received. If the byte-count field does not match the received data length or is missing, then the parser will log it with the appropriate `malformed_reason` which therefore allows malformed messages to be kept rather than discarded. The byte count check works by using `data[0]` to tell the parser how many bytes the response says it contains and then uses `len(data) - 1` to tell the parser how many data bytes were actually received. 1 is subtracted due to the fact that the first byte is the byte-count field itself.

## Calculating IP and TCP header lengths
The parser calculates the length of the IP and TCP headers by using information stored within the captured packet. 
For the IP header, the first byte has the version and header length information so therefore using the `% 16` operation will extract the last 4 bits which contains the header length value.

For the TCP header, the Data Offset field is located 12 bytes from the start of the TCP header [3] so therefore the `// 16` operation will extact the first 4 bits of this byte which contains the TCP header value.

16 is used due to the fact that a byte contains 8 bits which is split into 2 groups of 4 bits in which each group can represent a value between 0 and 15. Both TCP and IP store their header lengths in 32-bit words (4-byte units) which is why the extracted values are multiplied by 4 in order to calculate the actual byte lengths which therefore allows the parser to calculcate the beginning of the Modbus data dynamically without locking the lengths of the TCP and IP headers.


## References
Full references are in `docs/references.md`