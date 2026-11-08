# Modbus TCP Parser Documentation

This document provides technical documentation for the Modbus TCP Parser. 

### Malformed reasons

Malformed reason                        Meaning

`frame_too_short` - The received frame is too short to contain the 7-byte MBAP header.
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

### Function codes

The parser reads the following codes:
- 1-4: Read operations (Read Coils, Read Discrete Inputs, Read Holding Registers, Read Input Registers).
- 5-6: Single-write operations (Write Single Coil and Write Single Register).
- 15-16: Multiple-write operations (Write Multiple Coils and Write Multiple Registers).
- 43: Read Device Identification.

Function codes 7, 8, 11, 12, 17, 20 - 24 are not parsed due to the fact that in the Modbus specification, 7, 8, 11, 12, 17 are marked "Serial Line Only" which means that they are not intended for standard Modbus TCP operations. 20 - 24 are: 20 (Read File Record), 21 (Write File Record), 22 (Mask Write Register), 23 (Read/Write Multiple Registers), 24 (Read FIFO Queue) are not used in this project due to the fact that in the Transnet Pipelines SCADA communication plan for the PLC/SCADA communication examined unlike 1-6 and 15-16 [2]. This is a scope decision based on a verified SCADA configuration.

Function codes that aren't supported or unknown to the parser are still recorded but return a `None` since it is still valid Modbus but not something that the parser will extract a field from.

### Scope

The full scope decision is in ADR-001 (`docs/decisions.md`).

### Known limitations

The parser is limited in many ways such as:

- The parser is not able to validate all Modbus function codes or every single malformed request. Unknown function codes return `malformed_reason: None` since they are valid Modbus but outside of the parser's scope.
- 15 and 16 (Multiple-write requests) are not fully validated and the byte count is not checked against the data.
- Exception responses are not identified or handled.
- RDI requests (43) only check the minimum data length and MEI type but not Read Device ID code or Object ID.
- Packet timestamps are currently not extracted from the PCAP file and therefore the field is set to `None`. May be implemented in the future.


## Packet Header Extraction

### Loopback Header 
The parser currently only supports PCAP files that were captured using the loopback link type. The test capture was created using the Windows NPcap Loopback Adapter. The loopback header is 4 bytes long so therefore the IPv4 header begins at offset 4 in the captured packet.

The parser attempts to extract both the source and destination IP addresses and TCP ports from every captured Modbus packet and assumes that the packet will follow the structure of:

Loopback header + IPv4 Header + TCP Header = 4 + 20 + 20 = 44 bytes.

Else, the parser returns `None` and skips the packet. 

### IPv4 Header
The format for the IPv4 header is defined in section 3.1 in RFC 791[5]. The standard IPv4 header is 20 bytes long when no options or padding are added which means that the header could potentially be longer with optional fields.

The source and destination IP addresses are each 32 bits (4 bytes) long in which the source occupies bytes 12-15 and the destination occupies bytes 16-19 of the header. Even when optional fields are included, both of them are fixed at these bytes. However, based on the offset of the loopback header, the source and destination IP shift to 16-19 and 20-23.

### TCP Header
The format for the TCP header is defined in section 3.1 in RFC 793 [3]. 

The source and destination TCP ports are each 16 bits (2 bytes) long in which the source port occupies the first 2 bytes of the TCP header (0-1) and the destination port occupies the next 2 bytes (2-3) of the TCP header. Based on the 4 byte loopback header and a standard 20-byte IPv4 header, the TCP header begins at byte 24 in the captured packet and therefore the source port occupies bytes 24-25 (packet[24:26]) and the destination port occupies bytes 26-27 (packet[26:28]).

The parser uses struct.unpack(">H",....) in order to convert 2 bytes into an unsigned 16-bit integer. H - 2 bytes, B - 1 byte. > specifies big-endian byte order, which is the network byte order used by TCP. 8 bits in a byte therefore 32/8 = 4 and 16/8 = 2

### Extracted fields
The four fields (src_ip, dst_ip, src_port, dst_port) are part of the parsed message described in ADR-002 (`docs/decisions.md`).

### Known limitations
The current parser assumes that the IPv4 header is a standard 20 bytes and doesn't account for options. This therefore has no effect on the positions of the source and destination IP addresses since they remain fixed within the IPv4 header. However, if the IPv4 header has any options, it would shift the bytes for the TCP header and therefore the bytes of the source and destination of the TCP ports. Due to the fact that the parser extracts from fixed bytes, it could cause the ports to be extracted incorrectly. The parser also assumes that the IPv4 packet contains TCP. A non-TCP packet on port 502 would be misparsed.

## Modbus TCP message structure
The parser follows the Modbus TCP message structure that is outlined in the "MODBUS MESSAGING ON TCP/IP IMPLEMENTATION GUIDE V1.0b" [6], in which a Modbus TCP message consists of a 7-byte MBAP header which is followed by the PDU (Protocol Data Unit).

## MBAP header parsing
The `parse_header()` function extracts the four fields in the MBAP header which are: Transaction Identifier - 2 bytes, Protocol Identifier - 2 bytes, Length - 2 bytes, and Unit Identifier - 1 byte. The parser also checks the header for malformed conditions such as an Invalid Protocol Identifier, an invalid length, and a mismatch between the lengths.

## PDU Parsing
The structure of the PDU parser and the included function codes are based on information in Modbus Application Protocol Specification V1.1b3 [1]. The PDU starts after the 7-byte MBAP header and its first byte contains the function code which identifies which Modbus operation is occuring.

The `parse_pdu()` function uses each function code to determine how the rest of the PDU data will be read and extracts the register address and value.

The Modbus TCP payload consists of:
- Bytes 0-6: MBAP header.
- Byte 7: Function code.
- Byte 8 onwards: Remaining PDU data.



## References
Full references are in `docs/references.md`