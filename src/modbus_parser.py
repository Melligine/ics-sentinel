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

"""function to parse the PDU of the Modbus TCP frame based on the function code and the remaining data. returns a dictionary."""
def parse_pdu(function_code, data, modbus_response=False):
    #checks if the function code is one of the read functions (1, 2, 3, 4)
    if function_code in (1, 2, 3, 4):

        #checks that the read response includes the byte count field (how many bytes are included). 
        if modbus_response:
            if len(data) < 1:
                #response is incomplete - didnt't receive the byte count field.
                return {"register_address": None,
                        "value": None,
                        "malformed_reason": "truncated_read_response"}

            #checks that the byte count matches the number of data bytes following it. First byte is the byte count field itself.
            if data[0] != len(data) - 1:
                return {"register_address": None,
                        "value": None,
                        "malformed_reason": "invalid_read_response_length"}

            return {"register_address": None,
                    "value": None,
                    "malformed_reason": None}
        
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

            #first 4 bytes of record header contain the timestamp in seconds.
            seconds = struct.unpack("<I", header[0:4])[0]
            #next 4 bytes contain the microseconds part of the timestamp.
            microseconds = struct.unpack("<I", header[4:8])[0]
            #combines seconds and microseconds into a single float
            timestamp = seconds + (microseconds / 1_000_000)
            
            #extracts the captured packet length from the header from bytes 8-11 (little-endian).
            length = struct.unpack("<I", header[8:12])[0]
            packet = f.read(length)
            #truncated file if the packet is shorter than the captured length.
            if len(packet) < length:
                break

            #adds the raw packet bytes to the packets list along with the tiemstamp.
            packets.append((timestamp, packet))

    return link_type, packets

"""Extract IP addresses and ports from a loopback packet."""
def extract_ip_tcp_fields(packet, link_header_len=4):

    #checks if the packet is long enough to contain the minimum IP and TCP headers. 
    if len(packet) < link_header_len + 40:
        return None

    #IP header starts after the link layer header (4 bytes for loopback).
    ip_start = link_header_len
    #reads first byte of the IP header (packet[ip_start]) and extracts the part of the byte that tells the IP header length (% 16) then converts it into bytes.
    ip_length = (packet[ip_start] % 16) * 4
    #find where TCP starts.
    tcp_start = ip_start + ip_length
    #reads first byte of the TCP header (packet[tcp_start]) and extracts the part of the byte that tells the TCP header length (// 16) then converts it into bytes.
    tcp_length = (packet[tcp_start + 12] // 16) * 4
    #find where Modbus data starts.
    payload_offset = tcp_start + tcp_length

    #extract the source IP address. The source IP is located at bytes 12 - 15.
    src_ip = ""
    for byte in packet[ip_start + 12:ip_start + 16]:
        src_ip += str(byte) + "."
    src_ip = src_ip[:-1]

    #extract the destination IP address. The destination IP is located at bytes 16 - 19.
    dst_ip = ""
    for byte in packet[ip_start + 16:ip_start + 20]: 
        dst_ip += str(byte) + "."
    dst_ip = dst_ip[:-1]

    #extracts the source and destination ports from the packet and unpacks them as big-endian shorts (2 bytes).
    src_port = struct.unpack(">H", packet[tcp_start:tcp_start + 2])[0]
    dst_port = struct.unpack(">H", packet[tcp_start + 2:tcp_start + 4])[0]

    #returns the extracted fields as a dictionary.
    return {
        "src_ip": src_ip,
        "dst_ip": dst_ip,
        "src_port": src_port,
        "dst_port": dst_port,
        "payload_offset": payload_offset
    }

def create_message(packet_fields, payload, port, timestamp):

    #parse the MBAP header from the payload
    header = parse_header(payload)

    #check that the payload contains a function code. Modbus TCP = 7-byte MBAP header + 1-bye function code.
    if len(payload) < 8:
        function_code = None
        pdu = {
            "register_address": None,
            "value": None,
            "malformed_reason": "frame_too_short"
        }
    else:
        #The pdu starts after the 7-byte MBAP header and its first byte is the function code.
        function_code = payload[7]
        #remaining bytes after the function code is the rest of the PDU data.
        if packet_fields["src_port"] == port:
            modbus_response = True
        else:
            modbus_response = False

        pdu = parse_pdu(function_code, payload[8:], modbus_response)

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
        "timestamp": timestamp,
        "malformed_reason": malformed_reason,
        "transaction_id": header["transaction_id"],
    }

    return message

def parse_pcap(path, port=MODBUS_PORT):

    #reads the PCAP file and returns the link type and list of packets.
    link_type, packets = read_pcap_packets(path)

    #Parser supports only loopback (link type 0) and Ethernet (link type 1). If the link type is not supported, return None.
    if link_type == 0:
        link_header_len = 4
    elif link_type == 1:
        link_header_len = 14
    else:
        return None

    messages = []
    #iterates through each packet and timestamp in the list .
    for timestamp, packet in packets:
        #check for ethernet frames that contain a VLAN tag (0x8100) since VLAN tags add 4 bytes to the Ethernet header.
        if link_type == 1 and len(packet) >= 14 and packet[12:14] == b"\x81\x00":
            #VLAN tag detected, so the Ethernet header length is 18 bytes instead of 14.
            header_len = 18
        else:
            #No VLAN tag detected, so the Ethernet header length is 14 bytes.
            header_len = link_header_len

        packet_fields = extract_ip_tcp_fields(packet, header_len)

        #if packet_fields is none it means the packet was too short to contain valid IP and TCP headers, so it is skipped.
        if packet_fields is not None:

            #checks if either the source or destination port matcehs the Modbus port (part of Modbus TCP communication).
            if packet_fields["src_port"] == port or packet_fields["dst_port"] == port:
                #gets the position where the Modbus payload begins
                payload_offset = packet_fields["payload_offset"]
                #extracts the Modbus payload from the position to the end of the packet.
                payload = packet[payload_offset:]

                #skip packets that contain no data.
                if len(payload) == 0:
                    continue

                message = create_message(packet_fields, payload, port, timestamp)

                messages.append(message)

    return messages