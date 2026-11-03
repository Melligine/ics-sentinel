"""Modbus TCP parser — see ADR-001."""
import struct

MODBUS_PORT = 502
MBAP_HEADER_LEN = 7

def parse_header(payload):
    """Parses the MBAP header of a Modbus TCP frame and returns a dictionary with the parsed fields and any detected malformations.
        Args: payload (bytes): The raw bytes of the Modbus TCP frame.     
        Returns: dict: A dictionary containing the parsed fields and any detected malformations. 
    """
    #If payload is too short to contain valid MBAP header, return a dict indicating the frame is too short.
    if len(payload) < MBAP_HEADER_LEN:
        return {
            "transaction_id": 0,
            "unit_id": 0,
            "malformed_reason": "frame_too_short",
        }
    #Unpack the MBAP header fields from the payload.
    #> - big-endian, H - unsigned short (2 bytes), B - unsigned char (1 byte) - total 7 bytes
    transaction_id, protocol_id, length, unit_id = struct.unpack(
        ">HHHB", payload[:MBAP_HEADER_LEN]
    )

    #Check for malformed conditions: Modbus requires protocol id = 0, payload length mismatch, and return with appropriate reason if any condition is met.
    if protocol_id != 0:
        reason = "invalid_protocol_id"
    elif length < 2:
        reason = "invalid_length"
    elif length + 6 != len(payload):
        reason = "length_mismatch"
    else:
        reason = None

    return {
        "transaction_id": transaction_id,
        "unit_id": unit_id,
        "malformed_reason": reason,
    }