"""Modbus TCP parser — see ADR-001."""
import struct

from scapy import packet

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

"""function to parse the PDU of the Modbus TCP frame based on the function code and the remaining data. returns a dictionary."""
def parse_pdu(function_code, data):
    #checks if the function code is one of the read functions (1, 2, 3, 4)
    if function_code in (1, 2, 3, 4):
        #read request needs 4 bytes for address and quantity (2,2)
        if len(data) < 4:
            #reason for malformed is truncated_read if the data is less than 4 bytes
            return {"register_address": None,
                    "value": None,
                    "malformed_reason": "truncated_read"}
        if len(data) > 4:
            #reason for malformed is invalid_read_length if the data is more than 4 bytes
            return {"register_address": None,
                    "value": None,
                    "malformed_reason": "invalid_read_length"}
        #takes the first 2 bytes and reads them as one big-endian 2 byte integer and [0] unwraps it (address).
        addr = struct.unpack(">H", data[0:2])[0]
        #value is none because reads don't write anything
        return {"register_address": addr,
                "value": None,
                "malformed_reason": None}
    
    #checks if the function code is one of the write functions (5, 6)
    if function_code in (5, 6):
        #write request needs 4 bytes for address and value (2,2)
        if len(data) < 4:
            #reason for malformed is truncated_write if the data is less than 4 bytes
            return {"register_address": None,
                    "value": None,
                    "malformed_reason": "truncated_write"}
        if len(data) > 4:
            #reason for malformed is invalid_write_length if the data is more than 4 bytes
            return {"register_address": None,
                    "value": None,
                    "malformed_reason": "invalid_write_length"}
        #unpacks the first 4 bytes as two big-endian 2 byte integers (address and value).
        addr, val = struct.unpack(">HH", data[0:4])
        return {"register_address": addr, 
                "value": val,
                "malformed_reason": None}

    #checks if the function code is one of the write multiple functions (15, 16)
    if function_code in (15, 16):
        #write multiple request needs at least 5 bytes for address, quantity, and byte count (2,2,1)
        if len(data) < 5:
            return {"register_address": None, 
                    "value": None,
                    "malformed_reason": "truncated_write_multiple"}
        #unpacks the first 2 bytes as a big-endian 2 byte integer (address). the values that follow are variable-length and isn't used by any current rule.
        addr = struct.unpack(">H", data[0:2])[0]
        return {"register_address": addr, 
                "value": None,
                "malformed_reason": None}

    #checks if the function code is 43 (Read Device Identification)
    if function_code == 43:
        #read device id request needs at least 3 bytes for MEI type, Read Device ID code, and Object ID (1,1,1)
        if len(data) < 3:
            return {"register_address": None, 
                    "value": None,
                    "malformed_reason": "truncated_device_id"}
        #MEI type must be 0x0E for Read Device Identification, otherwise it's invalid.
        if data[0] != 0x0E:
            return {"register_address": None, 
                    "value": None,
                    "malformed_reason": "invalid_mei_type"}
        #FC 43 has no register address or value and returns both as None but marks the frame as valid
        return {"register_address": None,
                "value": None,
                "malformed_reason": None}
        
    
    #catch all unknown function codes
    return {"register_address": None, 
            "value": None,
            "malformed_reason": None}

"""Reads a PCAP file and returns a list of raw packets."""
def read_pcap_packets(path):
    packets = []
    #opens file in binary mode and reads and discards the first 24 bytes (PCAP global header).
    with open(path, "rb") as f:
        global_header = f.read(24)
        #file isn't a valid PCAP if the global header is less than 24 bytes.
        if len(global_header) < 24:
            return None, []

        #link type is at bytes 20-24 on the global header.
        link_type = struct.unpack("<I", global_header[20:24])[0]

        #read the next 16 bytes as the packet header and stop if there is no header left.
        while True:
            header = f.read(16)
            if len(header) < 16:
                break

            #extracts the captured packet length from the header from bytes 8-11 (little-endian).
            length = struct.unpack("<I", header[8:12])[0]
            packet = f.read(length)
            #truncated file if the packet is shorter than the captured length.
            if len(packet) < length:
                break

            #adds the raw packet bytes to the packets list.
            packets.append(packet)

    return link_type, packets

"""Extract IP addresses and ports from a loopback packet."""
def extract_ip_tcp_fields(packet):

    #checks if the packet is long enough to contain the IP and TCP headers - minimum for loopback is 44 bytes
    if len(packet) < 44:
        return None

    #extracts the 4 bytes containing the source IP and converts them into a dotted decimal string.
    src_ip = ""
    for byte in packet[16:20]:
        src_ip += str(byte) + "."
    src_ip = src_ip[:-1]

    #extracts the 4 bytes containing the destination IP and converts them into a dotted decimal string. Removes the trailing dot at the end of the string.
    dst_ip = ""
    for byte in packet[20:24]:
        dst_ip += str(byte) + "."
    dst_ip = dst_ip[:-1]

    #extracts the source and destination ports from the packet and unpacks them as big-endian shorts (2 bytes).
    #assumes the packet is a standard 20-byte IPv4 header followed by a 20-byte TCP header.
    src_port = struct.unpack(">H", packet[24:26])[0]
    dst_port = struct.unpack(">H", packet[26:28])[0]

    #returns the extracted fields as a dictionary.
    return {
        "src_ip": src_ip,
        "dst_ip": dst_ip,
        "src_port": src_port,
        "dst_port": dst_port
    }

def create_message(packet_fields, payload):

    #parse the MBAP header from the payload
    header = parse_header(payload)
    #The pdu starts after the 7-byte MBAP header and its first byte is the function code.
    function_code = payload[7]
    #remaining bytes after the function code is the rest of the PDU data.
    pdu = parse_pdu(function_code, payload[8:]) 

    #checks to see if header found a problem. If not, checks to see if pdu found a problem. If neither found a problem, malformed_reason is None.
    if header["malformed_reason"] is not None:
        malformed_reason = header["malformed_reason"]
    elif pdu["malformed_reason"] is not None:
        malformed_reason = pdu["malformed_reason"]
    else:
        malformed_reason = None

    #dictionary represnting the parsed Modbus TCP message.
    message = {
        "unit_id": header["unit_id"],
        "function_code": function_code,
        "register_address": pdu["register_address"],
        "value": pdu["value"],
        "src_ip": packet_fields["src_ip"],
        "dst_ip": packet_fields["dst_ip"],
        "src_port": packet_fields["src_port"],
        "dst_port": packet_fields["dst_port"],
        "timestamp": None,  # placeholder for timestamp, to be filled in later
        "malformed_reason": malformed_reason,
        "transaction_id": header["transaction_id"],
    }

    return message