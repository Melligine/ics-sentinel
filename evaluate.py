"""Runs the detector on a capture.

Run:
  python evaluate.py            # the project test capture (port 5020)
  python evaluate.py ethernet   # the Ethernet test capture (port 502)
"""
import sys
from src.modbus_parser import parse_pcap
from src.baseline import build_baseline, save_baseline
from src.detection import run_detection_rules
from src.timing import inter_arrival_times, round_trip_times, summarise

#select which capture to run: the project test capture by default, or the Ethernet capture when "ethernet" is passed as an argument.
if len(sys.argv) > 1 and sys.argv[1] == "ethernet":
    CAPTURE = "data/ethernet_test.pcap"
    PORT = 502
    SPLIT = None          #no known phase order - train on the whole capture
else:
    CAPTURE = "data/evaluation.pcap"
    PORT = 5020
    SPLIT = 16

#parse the Modbus messages from the capture.
messages = parse_pcap(CAPTURE, port=PORT)
#a capture with no Modbus traffic on this port produces no messages.
if not messages:
    print(f"No Modbus messages found in {CAPTURE} on port {PORT}.")
    sys.exit(1)

#build the baseline: from the first SPLIT messages when a split is given, otherwise from the whole capture.
if SPLIT is None:
    baseline = build_baseline(messages, port=PORT)
    test_messages = messages
else:
    baseline = build_baseline(messages[:SPLIT], port=PORT)
    test_messages = messages[SPLIT:]

#save the baseline so it can be inspected.
save_baseline(baseline, "data/baseline.json")
#run the detection rules over the test messages.
alerts = run_detection_rules(test_messages, baseline, port=PORT)

#print the parsed message count and the alerts.
print(f"Messages parsed: {len(messages)}")
print(f"Alerts generated: {len(alerts)}")
for alert in alerts:
    print(f"  {alert['rule']}: {alert['reason']}")

#print timing statistics for every communication pair.
print("\n=== Timing ===")
print("Inter-arrival:", summarise(inter_arrival_times(messages, port=PORT)))
print("Round-trip:", summarise(round_trip_times(messages, port=PORT)))