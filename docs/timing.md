# Timing analysis
The timing module analyses the timestamps that are extracted from a PCAP file of Modbus TCP packets and characterises the communication patterns between devices. It produces two measurements for each communication pair which are the inter-arrival times and the round-trip times. Both measurements are grouped by communication pair which allows the timing behaviour to be analysed separately for different devices. The results themselves can provide a basis for timing-based anomaly detection.

The design decisions behind it are in ADR-008 (`docs/decisions.md`).

## Inter-arrival Times
Inter-arrival time is the time between consecutive requests from the same communication pair which can represent the polling interval between the client and server.

`inter_arrival_times()` groups all requests by source IP, destination IP, and unit ID (src_ip, dst_ip, unit_id). It sorts the timestamps and calculates the gaps between each consecutive request. The function returns a dictionary with each communication pair and its inter-arrival times.

## Round-trip Times
Round-trip time is the gap between a request and its matching response and represents the response latency.

`round_trip_times()` matches messages using the source and destination IP addresses and ports, transaction ID, and unit ID and ensures the transaction IDs are matched with the correct TCP connection. Responses without a matching request are ignored since there is no request timestamp to calculate the RTT.

## Summary statistics
For each communication pair's list of times, `summarise()` returns the count, min, max, mean, and standard deviation. The standard deviation indicates how much the measurements vary since a stable and erratic poller can have the same mean.

## Limitations
- The timing accuracy depends on how the PCAP capture was taken since the timestamps come from the packet record header
- The test capture that was used is short, only contains a single polling device, and uses locally generated traffic so the figures are not representative of real industrial networks.
- Inter-arrival time is only measured between requests and doesn't include responses. A communication pair that sends only a single request has no gap and therefore its inter-arrival summary is set to `None`.

## How to run it
Run `python evaluate.py` or `python -m scripts.full_pipeline_inspection` — the timing summary is printed after the alerts.

## Future work
- Evaluate longer PCAP captures along with traffic from multiple devices.
- Establish timing-based detection rules (such as flagging response times deviating from the baseline or unusual polling intervals) which were rejected in ADR-007 when the parser was not able to extract timestamps. On top of this, the test capture is too short for reliable timing baselines.