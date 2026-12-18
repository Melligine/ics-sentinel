"""Runs the detector on the evaluation capture.

Run with: python evaluate.py
"""
from src.modbus_parser import parse_pcap
from src.baseline import build_baseline, save_baseline
from src.detection import run_detection_rules
from src.timing import inter_arrival_times, round_trip_times, summarise

PORT = 5020

#parse the Modbus messages from the evaluation PCAP file.
messages = parse_pcap("data/evaluation.pcap", port=PORT)
#use the first 16 message to build the baseline.
baseline = build_baseline(messages[:16], port=PORT)
#save the baseline to a JSON file.
save_baseline(baseline, "data/baseline.json")
#run the detector on the remaining messages.
alerts = run_detection_rules(messages[16:], baseline, port=PORT)

print(f"Messages parsed: {len(messages)}")
print(f"Alerts generated: {len(alerts)}")

for alert in alerts:
    print(f"  {alert['rule']}: {alert['reason']}")

# timing
print("\n=== Timing ===")
print("Inter-arrival:", summarise(inter_arrival_times(messages, port=PORT)))
print("Round-trip:", summarise(round_trip_times(messages, port=PORT)))
