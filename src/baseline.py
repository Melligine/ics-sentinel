"""
Builds a baseline profile of normal Modbus communication.

"""

import json

MODBUS_PORT = 502

#creates a unique key for a communication pair.
def key_pair(message):
    return f"{message['src_ip']}_{message['dst_ip']}_{message['unit_id']}"

#builds the baseline profile from a list of parsed messages.
def build_baseline(messages, port=MODBUS_PORT):
    pairs = {}
    #set avoids duplicate values.
    sources = set()

    for message in messages:
        #only requests that have been sent to the Modbus port.
        if message["dst_port"] != port:
            continue

        #includes only well formed messages.
        if message["malformed_reason"] is not None:
            continue

        #creates a new profile for each pair to track function codes and register address limits.
        key = key_pair(message)
        if key not in pairs:
            pairs[key] = {
                "function_codes": set(),
                "register_min": None,
                "register_max": None,
            }

        #gets pair profile and records function code.
        profile = pairs[key]
        profile["function_codes"].add(message["function_code"])

        #updates minimum and maxium register addresses based on message addresses.
        if message["register_address"] is not None:
            addr = message["register_address"]

            #update minimum register if current address is lower.
            if profile["register_min"] is None or addr < profile["register_min"]:
                profile["register_min"] = addr
            #update maximum register if current address is higher.
            if profile["register_max"] is None or addr > profile["register_max"]:
                profile["register_max"] = addr

        #adds source IP to set of sources.
        sources.add(message["src_ip"])

    #convert each function code into a sorted list for JSON.
    for profile in pairs.values():
        profile["function_codes"] = sorted(profile["function_codes"])

    #return pairs and sources.
    return {
        "pairs": pairs,
        "sources": sorted(sources)
    }

#saves the completed baseline to a readable JSON file.
def save_baseline(baseline, path = "data/baseline.json"):
    with open(path, "w") as f:
        json.dump(baseline, f, indent=2)

#loads the JSON baseline into python so that the detection module can use it.
def load_baseline(path="data/baseline.json"):
    with open(path) as f:
        return json.load(f)