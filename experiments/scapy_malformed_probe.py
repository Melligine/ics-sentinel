"""Probe: does Scapy's Modbus parser reject malformed frames?

Evidence for ADR-001. Run with: python experiments/scapy_malformed_probe.py
"""
from scapy.all import IP, TCP, Raw
from scapy.contrib.modbus import ModbusADURequest

"""Probe() takes a label and a payload, wraps the payload in a TCP/IP packet, and checks
if Scapy's Modbus parser recognizes the Modbus layer. It prints the results to the console."""
def probe(label, payload):
    # Wraps the payload in a TCP/IP packet.
    pkt = IP() / TCP(sport=40000, dport=502) / Raw(load=payload)
    dissected = IP(bytes(pkt))
    # Checks if the dissected packet has a ModbusADURequest layer.
    present = dissected.haslayer(ModbusADURequest)
    print(f"\n=== {label} ===")
    #note: The Modbus layer is present if Scapy's parser recognized the payload as a valid Modbus frame.
    print(f"Modbus layer present: {present}")
    # If the Modbus layer is present, print its fields
    if present:
        adu = dissected[ModbusADURequest]
        print(f"  protocol_id: {adu.protoId}")
        print(f"  length:      {adu.len}")
        try:
            print(f"  function:    {adu.funcCode}")
        except AttributeError:
            print(f"  function:    <missing — payload too short>")

#note: The payloads below are intentionally malformed in order to test Scapy's Modbus parser.
if __name__ == "__main__":
    probe("invalid protocol ID",
          b"\x00\x01\x00\x01\x00\x06\x01\x03\x00\x64\x00\x03")
    probe("length mismatch",
          b"\x00\x01\x00\x00\x00\x06\x01\x03\x00\x64\x00\x03\xFF")
    probe("truncated PDU",
          b"\x00\x01\x00\x00\x00\x05\x01\x03\x00\x64")