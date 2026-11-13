# Modbus Baseline
The Modbus baseline records normal Modbus communication and behaviour to a JSON file. The detection module uses this profile to be able to identify activity that is different to the expected behaviour in order to detect potentially malicious activity.

The design decisions behind the baseline are recorded in ADR-006 (`docs/decisions.md`).

## What is stored
The baseline stores profiles for each communication pair which are identified with a unique key. For each communication pair (`src_ip`, `dst_ip`, `unit_id`), the baseline records:

- `function_codes` - This is the function codes that are used by the pair which are stored as a sorted list with any duplicates removed.
- `register_min` and `register_max` - This is the minimum and maximum starting register addresses that are observed in the communication pair's requests and are both set to `None` if no register addresses were observed. This can happen when function codes that do not use register addresses such as function code 43.

The baseline also stores `sources` which is a flat list of unique source IP addresses that sent requests. It does not separate addresses by destination IP or Modbus unit ID.

## Modbus Port Configuration
The baseline defaults to the standard Modbus TCP port which is port 502. However, the port can be configured when building the baseline in order to support different port numbers such as the test evaluation for the project which uses port 5020. Port 5020 is used in order to avoid requiring administrator privileges which is commonly needed for port 502.

## Exclusions
Only well-formed requests that are sent are included and therefore responses (`message["dst_port"] != port`) and malformed messages (`message["malformed_reason"] is not None`) are excluded. 

## Communication pair key
The `key_pair()` function creates a unique key for a communication pair from the source IP, destination IP, and unit ID.  It is separate from the baseline function rather than being integrated due to its usefulness in detection functions which would reduce code bloat by calling a single function.

## Generating the baseline
Run the evaluation script from the project root which reads the `data/evaluation.pcap` file and trains from the first 16 messages (normal phase) and writes the baseline to data/baseline.json:

- `python -m experiments.evaluation_baseline`

## Limitations
The baseline is only able to describe traffic that it has saved from previous interactions and therefore is not able to establish all legitimate communication patterns. On top of this, register limits only track the starting addresses that were observed instead of all registers that were accessed by each request therefore the baseline is only a simple behavioural profile rather than a complete extensive model of Modbus activity.


## Example JSON structure

{
  "pairs": {
    "127.0.0.1_127.0.0.1_1": {
      "function_codes": [
        3,
        6
      ],
      "register_min": 0,
      "register_max": 10
    }
  },
  "sources": [
    "127.0.0.1"
  ]
}

