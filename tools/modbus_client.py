"""Generates simulated Modbus TCP traffic against modbus_server.py.

Run modbus_server.py first, then run this in a second terminal.
"""
import time
from pymodbus.client import ModbusTcpClient

client = ModbusTcpClient("127.0.0.1", port=5020)
client.connect()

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

client.close()
print("done")