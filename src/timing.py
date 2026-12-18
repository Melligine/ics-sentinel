"""Timing analysis of parsed Modbus messages."""
import statistics

from src.baseline import key_pair

MODBUS_PORT = 502


def inter_arrival_times(messages, port=MODBUS_PORT):
    """Calculate the time between consecutive requests from the same communication pair (src_ip, dst_ip, unit_id)."""
    #group messages by communication pair (src_ip, dst_ip, unit_id).
    by_pair = {}
    #loop through the messages and store the timestamps of each request in a dictionary
    for message in messages:
        #only requests from the specified port are relevant.
        if message["dst_port"] != port:
            continue
        #store the timestamp of the request in a dictionary
        key = key_pair(message)
        if key not in by_pair:
            by_pair[key] = []
        #add the timestamp of the request to the list of timestamps for this communication pair
        by_pair[key].append(message["timestamp"])

    #sort the timestamps and calculate the gaps between consecutive requests for each communication pair.
    gaps_by_pair = {}
    for key, timestamps in by_pair.items():
        timestamps.sort()
        gaps = []
        #calculate the gaps between consecutive timestamps for this communication pair
        for i in range(1, len(timestamps)):
            gaps.append(timestamps[i] - timestamps[i - 1])
        gaps_by_pair[key] = gaps

    #return the gaps for each communication pair.
    return gaps_by_pair

