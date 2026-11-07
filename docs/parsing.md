# Parser reference

This document explains the meanings behind the different malformed reasons returned by the Modbus TCP Parser

## Malformed reasons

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

## Function codes

The parser reads the following codes:
- 1-4: Read operations (Read Coils, Read Discrete Inputs, Read Holding Registers, Read Input Registers).
- 5-6: Single-write operations (Write Single Coil and Write Single Register).
- 15-16: Multiple-write operations (Write Multiple Coils and Write Multiple Registers).
- 43: Read Device Identification.

Function codes 7, 8, 11, 12, 17, 20 - 24 are not parsed due to the fact that in the Modbus specification, 7, 8, 11, 12, 17 are marked "Serial Line Only" which means that they are not intended for standard Modbus TCP operations. 20 - 24 are: 20 (Read File Record), 21 (Write File Record), 22 (Mask Write Register), 23 (Read/Write Multiple Registers), 24 (Read FIFO Queue) are not used in this project due to the fact that in the Transnet Pipelines SCADA communication plan for the PLC/SCADA communication examined unlike 1-6 and 15-16 [2]. This is a scope decision based on a verified SCADA configuration.

Function codes that aren't supported or unknown to the parser are still recorded but return a `None` since it is still valid Modbus but not something that the parser will extract a field from.

## Scope

The full scope decision is in ADR-001 (`docs/decisions.md`).

## Known limitations

The parser is limited in many ways such as:

- The parser is not able to validate all Modbus function codes or every single malformed request. Unknown function codes return      `malformed_reason: None` since they are valid Modbus but outside of the parser's scope.
- 15 and 16 (Multiple-write requests) are not fully validated and the byte count is not checked against the data.
- Exception responses are not identified or handled.
- RDI requests (43) only check the minimum data length and MEI type but not Read Device ID code or Object ID.

