"""Prints the full output of the parser, baseline, and detection pipeline.

Run: python -m scripts.full_pipeline_inspection.py
"""
import json
from src.modbus_parser import parse_pcap
from src.baseline import build_baseline
from src.detection import run_detection_rules
from src.timing import inter_arrival_times, round_trip_times, summarise

PORT = 5020
CAPTURE = "data/evaluation.pcap"

#parser
messages = parse_pcap(CAPTURE, port=PORT)
print(f"=== Parsed messages ({len(messages)}) ===")
for i, m in enumerate(messages):
    print(f"{i}: ts={m['timestamp']} tid={m['transaction_id']} "
          f"src={m['src_ip']}:{m['src_port']} dst={m['dst_ip']}:{m['dst_port']} "
          f"unit={m['unit_id']} fc={m['function_code']} "
          f"reg={m['register_address']} val={m['value']} "
          f"malformed={m['malformed_reason']}")

#baseline
print(f"\n=== Baseline ===")
baseline = build_baseline(messages[:16], port=PORT)
print(json.dumps(baseline, indent=2))

#detection rules
print(f"\n=== Alerts ===")
alerts = run_detection_rules(messages[16:], baseline, port=PORT)
for a in alerts:
    print(f"[{a['severity']}] {a['rule']}: {a['reason']}")

# timing
print(f"\n=== Timing ===")
print("Inter-arrival:", summarise(inter_arrival_times(messages, port=PORT)))
print("Round-trip:", summarise(round_trip_times(messages, port=PORT)))