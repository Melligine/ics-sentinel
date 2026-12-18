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

def round_trip_times(messages, port=MODBUS_PORT):
    """Calculate the time between a request and its corresponding response for each communication pair (src_ip, dst_ip, unit_id, transaction_id)."""
    #group messages by communication pair (src_ip, dst_ip, unit_id, transaction_id).
    request_times = {}
    #loop through the messages and store the timestamp of each request in a dictionary
    for message in messages:
        #only requests from the specified port are relevant.
        if message["dst_port"] == port:
            #store the timestamp of the request in a dictionary
            key = (message["src_ip"], message["src_port"], message["dst_ip"],
                   message["dst_port"], message["transaction_id"], message["unit_id"])
            #add the timestamp of the request to the dictionary
            request_times[key] = (message["timestamp"], key_pair(message))

    times_by_pair = {}
    #loop through the messages and calculate the time between a request and its corresponding response
    for message in messages:
        #only responses from the specified port are relevant.
        if message["src_port"] == port:
            key = (message["dst_ip"], message["dst_port"], message["src_ip"],
                   message["src_port"], message["transaction_id"],message["unit_id"])
            #if the request corresponding to this response is in the dictionary, calculate the round trip time and store it in a dictionary by communication pair.
            if key in request_times:
                req_timestamp, req_pair = request_times[key]
                if req_pair not in times_by_pair:
                    times_by_pair[req_pair] = []
                #calculate the round trip time and store it in a dictionary by communication pair.
                times_by_pair[req_pair].append(message["timestamp"] - req_timestamp)

    return times_by_pair

def summarise(times_by_pair):
    """Return summary statistics for each pair's list of times."""
    #if there are no times to summarise, return None.
    if not times_by_pair:
        return None
    result = {}
    #loop through the times for each communication pair and calculate summary statistics.
    for pair, times in times_by_pair.items():
        if not times:
            result[pair] = None
            continue
        #calculate summary statistics for the times for this communication pair and store them in a dictionary.
        #statistics is used to calculate the mean and standard deviation of the times for this communication pair.
        result[pair] = {
            "count": len(times),
            "min": min(times),
            "max": max(times),
            "mean": statistics.mean(times),
            "stdev": statistics.pstdev(times) if len(times) > 1 else 0.0,
        }
    return result