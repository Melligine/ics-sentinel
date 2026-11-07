"""Runs a simulated Modbus TCP PLC for generating test traffic.

Run this first, then run modbus_client.py in a second terminal.
Save captured traffic as data/modbus_sample.pcap for parser tests.
"""
from pymodbus.server import StartTcpServer
from pymodbus.datastore import (
    ModbusSequentialDataBlock,
    ModbusDeviceContext,
    ModbusServerContext,
)

#100 holding registers, all set to 0. ModbusSequentialDataBlock calculates the internal address by subtracting 1 from what is provided
store = ModbusSequentialDataBlock(1, [0] * 100)
device = ModbusDeviceContext(hr=store)
context = ModbusServerContext(devices=device, single=True)

print("PLC running on 127.0.0.1:5020")
StartTcpServer(context=context, address=("127.0.0.1", 5020))