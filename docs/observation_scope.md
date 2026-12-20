# Observation scope


## Traffic Observed
The tool reads and analyses Modbus TCP network traffic from PCAP files whilst not modifying or blocking traffic.

## Coverage
The tool focuses on identifying 3 types of activity:

- Source IP addresses that are not in the baseline.
- Function codes that are not observed for a communication pair.
- Malformed Modbus frames.

## Limitations
The current implementation is not able to read or analyse live Modbus traffic. It is only able to read PCAP files from saved traffic, supporting loopback link type 0 and Ethernet link type 1 (including single-tagged 802.1Q VLAN frames). The main purpose is to analyse already captured traffic and basic detection of certain unusual activities rather than a full comprehensive monitor for a network.