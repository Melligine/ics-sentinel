"""Tests for the MBAP header parser.

Covers parse_header (valid, too short, invalid protocol ID, invalid length,
length mismatch, minimum valid message) and parse_pdu (each function-code
branch, truncation paths, unknown code).
"""
from src.modbus_parser import parse_header, parse_pdu, read_pcap_packets, extract_ip_tcp_fields, create_message, parse_pcap
import struct


def test_valid_header():
    payload = b"\x00\x01\x00\x00\x00\x06\x01\x03\x00\x64\x00\x03"
    result = parse_header(payload)
    assert result["transaction_id"] == 1
    assert result["unit_id"] == 1
    assert result["malformed_reason"] is None

def test_frame_too_short():
    payload = b"\x00\x01"
    result = parse_header(payload)
    assert result["malformed_reason"] == "frame_too_short"

def test_invalid_protocol_id():
    payload = b"\x00\x01\x00\x01\x00\x06\x01\x03\x00\x64\x00\x03"
    result = parse_header(payload)
    assert result["malformed_reason"] == "invalid_protocol_id"

def test_length_mismatch():
    payload = b"\x00\x01\x00\x00\x00\x06\x01\x03\x00\x64\x00\x03\xFF"
    result = parse_header(payload)
    assert result["malformed_reason"] == "length_mismatch"

def test_invalid_length():
    payload = b"\x00\x01\x00\x00\x00\x01\x01"
    result = parse_header(payload)
    assert result["malformed_reason"] == "invalid_length"

def test_minimum_valid_message():
    payload = b"\x00\x01\x00\x00\x00\x02\x01\x03"
    result = parse_header(payload)
    assert result["malformed_reason"] is None


# --- parse_pdu tests ---

def test_pdu_read():
    result = parse_pdu(3, b"\x00\x64\x00\x03")
    assert result["register_address"] == 100
    assert result["value"] is None
    assert result["malformed_reason"] is None

def test_pdu_single_write():
    result = parse_pdu(6, b"\x00\xc8\x27\x0f")
    assert result["register_address"] == 200
    assert result["value"] == 9999
    assert result["malformed_reason"] is None

def test_pdu_multi_write():
    result = parse_pdu(16, b"\x00\x0a\x00\x02\x04\x00\x01\x00\x02")
    assert result["register_address"] == 10
    assert result["value"] is None
    assert result["malformed_reason"] is None

def test_pdu_device_id():
    result = parse_pdu(43, b"\x0e\x01\x00")
    assert result["register_address"] is None
    assert result["value"] is None
    assert result["malformed_reason"] is None

def test_pdu_invalid_mei_type():
    result = parse_pdu(43, b"\x0d\x01\x00")
    assert result["malformed_reason"] == "invalid_mei_type"

def test_pdu_truncated_read():
    result = parse_pdu(3, b"\x00\x64\x00")
    assert result["malformed_reason"] == "truncated_read"

def test_pdu_oversized_read():
    result = parse_pdu(3, b"\x00\x64\x00\x03\x00")
    assert result["malformed_reason"] == "invalid_read_length"

def test_pdu_truncated_write():
    result = parse_pdu(6, b"\x00\xc8\x27")
    assert result["malformed_reason"] == "truncated_write"

def test_pdu_oversized_write():
    result = parse_pdu(6, b"\x00\xc8\x27\x0f\x00")
    assert result["malformed_reason"] == "invalid_write_length"

def test_pdu_unknown_function_code():
    result = parse_pdu(99, b"")
    assert result["register_address"] is None
    assert result["value"] is None
    assert result["malformed_reason"] is None

# --- read_pcap_packets tests ---

def test_read_pcap_packets():
    link_type, packets = read_pcap_packets("data/modbus_sample.pcap")
    assert link_type is not None
    assert isinstance(packets, list)
    assert len(packets) > 0
    for timestamp, packet in packets:
        assert isinstance(timestamp, float)
        assert timestamp > 0
        assert isinstance(packet, bytes)
        assert len(packet) > 0

def test_extract_ip_tcp_fields():
    packet = (
        b"\x02\x00\x00\x00"           # Loopback header
        + b"\x45" + b"\x00" * 11      # Start of IP header
        + bytes([127, 0, 0, 1])       # Source IP
        + bytes([127, 0, 0, 1])       # Destination IP
        + struct.pack(">H", 50000)    # Source port
        + struct.pack(">H", 5020)     # Destination port
        + b"\x00" * 16                # Rest of TCP header
    )
    result = extract_ip_tcp_fields(packet)
    assert result["src_ip"] == "127.0.0.1"
    assert result["dst_ip"] == "127.0.0.1"
    assert result["src_port"] == 50000
    assert result["dst_port"] == 5020

def test_create_message():

    packet_fields = {
        "src_ip": "127.0.0.1",
        "dst_ip": "127.0.0.1",
        "src_port": 50000,
        "dst_port": 5020
    }
    payload = b"\x00\x01\x00\x00\x00\x06\x01\x06\x00\x0a\x27\x0f"
    result = create_message(packet_fields, payload, 5020, 0.0)
    assert result["unit_id"] == 1
    assert result["function_code"] == 6
    assert result["register_address"] == 10
    assert result["value"] == 9999
    assert result["src_ip"] == "127.0.0.1"
    assert result["dst_port"] == 5020
    assert result["timestamp"] == 0.0
    assert result["malformed_reason"] is None
    assert result["transaction_id"] == 1

def test_create_message_malformed_pdu():
    packet_fields = {
        "src_ip": "127.0.0.1",
        "dst_ip": "127.0.0.1",
        "src_port": 50000,
        "dst_port": 5020
    }

    payload = b"\x00\x01\x00\x00\x00\x05\x01\x06\x00\x0a\x00"
    result = create_message(packet_fields, payload, 5020, 0.0)

    assert result["function_code"] == 6
    assert result["malformed_reason"] == "truncated_write"

def test_parse_pcap():
    result = parse_pcap("data/modbus_sample.pcap", port=5020)
    assert result is not None
    assert len(result) == 16
    first_message = result[0]
    assert first_message["src_ip"] == "127.0.0.1"
    assert first_message["dst_ip"] == "127.0.0.1"
    assert first_message["dst_port"] == 5020
    assert first_message["function_code"] == 3
    assert first_message["malformed_reason"] is None

def test_parse_pcap_write_request():
    result = parse_pcap("data/modbus_sample.pcap", port=5020)
    write_message = next(
        message for message in result
        if message["function_code"] == 6
        and message["src_port"] != 5020
    )
    assert write_message["register_address"] == 10
    assert write_message["value"] == 9999
    assert write_message["malformed_reason"] is None



#Ethernet tests

def test_extract_ip_tcp_fields_ethernet():
    #Ethernet header: 12 bytes MAC + 2 bytes EtherType
    packet = b"\x00" * 12
    packet += b"\x08\x00"          #EtherType (IPv4)
    #IP header: 20 bytes total
    packet += b"\x45" + b"\x00" * 11        #first 12 bytes
    packet += bytes([192, 168, 1, 10])     #src IP at offset 12
    packet += bytes([192, 168, 1, 20])     #dst IP at offset 16
    #TCP header: 20 bytes
    packet += struct.pack(">H", 40000)     #src port
    packet += struct.pack(">H", 502)       #dst port
    packet += b"\x00" * 16                 #rest of TCP header
    result = extract_ip_tcp_fields(packet, link_header_len=14)
    assert result["src_ip"] == "192.168.1.10"
    assert result["dst_ip"] == "192.168.1.20"
    assert result["src_port"] == 40000
    assert result["dst_port"] == 502

def test_extract_ip_tcp_fields_vlan():
    #Ethernet header with 802.1Q VLAN tag: 12 + 4 + 2 = 18 bytes
    packet = b"\x00" * 12
    packet += b"\x81\x00"          #TPID
    packet += b"\x00\x64"          #TCI (VLAN ID 100)
    packet += b"\x08\x00"          #EtherType (IPv4)
    #IP header: 20 bytes total
    packet += b"\x45" + b"\x00" * 11
    packet += bytes([192, 168, 1, 10])
    packet += bytes([192, 168, 1, 20])
    #TCP header: 20 bytes
    packet += struct.pack(">H", 40000)
    packet += struct.pack(">H", 502)
    packet += b"\x00" * 16
    result = extract_ip_tcp_fields(packet, link_header_len=18)
    assert result["src_ip"] == "192.168.1.10"
    assert result["dst_ip"] == "192.168.1.20"
    assert result["src_port"] == 40000
    assert result["dst_port"] == 502

def test_parse_pcap_rejects_unknown_link_type(tmp_path):
    # build a minimal PCAP with link type 99
    global_header = b"\xd4\xc3\xb2\xa1"  #magic
    global_header += b"\x02\x00\x04\x00"  #version
    global_header += b"\x00" * 8          #timezone and sigfigs
    global_header += struct.pack("<I", 65535)  #snaplen
    global_header += struct.pack("<I", 99)     #link type 99
    pcap_path = tmp_path / "unknown.pcap"
    pcap_path.write_bytes(global_header)
    assert parse_pcap(str(pcap_path)) is None