from src.modbus_parser import parse_pcap
from src.baseline import build_baseline, save_baseline

messages = parse_pcap("data/evaluation.pcap", port=5020)
baseline = build_baseline(messages[:16], port=5020)
save_baseline(baseline, "data/baseline.json")
print("baseline saved")