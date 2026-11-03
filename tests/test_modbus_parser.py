"""Tests for the MBAP header parser."""
from src.modbus_parser import parse_header

# TEST 1: Check that a valid Modbus TCP message is parsed correctly
def test_valid_header():
    payload = b"\x00\x01\x00\x00\x00\x06\x01\x03\x00\x64\x00\x03"
    result = parse_header(payload)
    assert result["transaction_id"] == 1
    assert result["unit_id"] == 1
    assert result["malformed_reason"] is None

# TEST 2: Check that a frame that is too short is detected
def test_frame_too_short():
    payload = b"\x00\x01"
    result = parse_header(payload)
    assert result["malformed_reason"] == "frame_too_short"

# TEST 3: Check that an invalid protocol ID is detected
def test_invalid_protocol_id():
    payload = b"\x00\x01\x00\x01\x00\x06\x01\x03\x00\x64\x00\x03"
    result = parse_header(payload)
    assert result["malformed_reason"] == "invalid_protocol_id"

# TEST 4: Check that a length mismatch is detected
def test_length_mismatch():
    payload = b"\x00\x01\x00\x00\x00\x06\x01\x03\x00\x64\x00\x03\xFF"
    result = parse_header(payload)
    assert result["malformed_reason"] == "length_mismatch"

# TEST 5: Check that an invalid length is detected because it cannot contain both a function code and a unit ID
def test_invalid_length():
    payload = b"\x00\x01\x00\x00\x00\x01\x01"
    result = parse_header(payload)
    assert result["malformed_reason"] == "invalid_length"

# Test 6: Check that the minimum valid Modbus TCP message (8 bytes) is accepted
def test_minimum_valid_message():
    payload = b"\x00\x01\x00\x00\x00\x02\x01\x03"
    result = parse_header(payload)
    assert result["malformed_reason"] is None