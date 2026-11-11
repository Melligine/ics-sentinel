"""Generates simulated Modbus TCP traffic against modbus_server.py.

Run modbus_server.py first, then run this in a second terminal.
Capture on the loopback adapter with the filter set to "tcp port 5020" and save the file as data/evaluation.pcap
"""
import time
import socket
from pymodbus.client import ModbusTcpClient

client = ModbusTcpClient("127.0.0.1", port=5020)
client.connect()

#phase 1 - Normal

#send 5 read requests.
for i in range(5):
    client.read_holding_registers(address=0, count=3, device_id=1)
    time.sleep(0.5)

# Send a write request to change register 10 to 9999.
client.write_register(address=10, value=9999, device_id=1)

#send 2 more read requests.
for i in range(2):
    client.read_holding_registers(address=0, count=3, device_id=1)
    time.sleep(0.5)

#phase 2 - Attack

#unauthorised source.
unauthorised_request = (
    b"\x00\x01"  # transaction ID 1
    b"\x00\x00"  # protocol ID 0 (valid)
    b"\x00\x06"  # length 6
    b"\x01"      # unit ID 1
    b"\x03"      # function code 3 (read holding registers)
    b"\x00\x00"  # start address 0
    b"\x00\x03"  # quantity 3
)
sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
sock.bind(("127.0.0.2", 0))
sock.connect(("127.0.0.1", 5020))
sock.sendall(unauthorised_request)
time.sleep(0.5)
sock.close()

#unexpected function code
fc43_request = (
    b"\x00\x02"  # transaction ID 2
    b"\x00\x00"  # protocol ID 0 (valid)
    b"\x00\x05"  # length 5
    b"\x01"      # unit ID 1
    b"\x2b"      # function code 43 (0x2B)
    b"\x0e"      # MEI type 0x0E (Read Device Identification)
    b"\x01"      # read device ID code
    b"\x00"      # object ID
)
sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
sock.connect(("127.0.0.1", 5020))
sock.sendall(fc43_request)
time.sleep(0.5)
sock.close()

#malformed frame (invalid_protocol_id)
malformed_request = (
    b"\x00\x01"  # transaction ID 1
    b"\x00\x01"  # protocol ID 1 (invalid)
    b"\x00\x06"  # length 6
    b"\x01"      # unit ID 1
    b"\x03"      # function code 3
    b"\x00\x64\x00\x03"  # address 100, quantity 3
)
sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
sock.connect(("127.0.0.1", 5020))
sock.sendall(malformed_request)
time.sleep(0.5)
sock.close()


#phase 3 - Normal

for i in range(3):
    client.read_holding_registers(address=0, count=3, device_id=1)
    time.sleep(0.5)

client.close()
print("done")