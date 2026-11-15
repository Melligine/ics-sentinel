"""Detection rules that compare any parsed messages against the baseline."""

from src.baseline import key_pair

MODBUS_PORT = 502


#checks if a request comes from a source IP that is not in the baseline.
def check_unauthorised_source(message, baseline, port=MODBUS_PORT):

    #only checks requests that were sent to the Modbus port.
    if message["dst_port"] != port:
        return None
    
    #checks if the source IP is in the baseline.
    if message["src_ip"] in baseline["sources"]:
        return None
    
    #returns alert explaining the that the source is not in the baseline.
    return {
        "rule": "unauthorised_source",
        "severity": "high",
        "message": "Unauthorised source detected",
        "reason": f"source {message['src_ip']} is not in the baseline"
    }

#checks if a request uses a function that is not in the baseline.
def check_unexpected_function_code(message, baseline, port=MODBUS_PORT):

    #only checks requests that were sent to the Modbus port.
    if message["dst_port"] != port:
        return None

    #ignores malformed messages - dealt with in check_malformed_frame.
    if message["malformed_reason"] is not None:
        return None

    #looks up the profile for the pair in the baseline
    profile = baseline["pairs"].get(key_pair(message))

    #ignores communication pairs that are not in the baseline.
    if profile is None:
        return None

    #if the function code is in the baseline then it returns None.
    if message["function_code"] in profile["function_codes"]:
        return None
    
    #returns alert explaining that the function code is not supported by the baseline.
    return {
        "rule": "unexpected_function_code",
        "severity": "medium",
        "message": "Unexpected function code detected",
        "reason": f"Function code {message['function_code']} was not seen for this communication pair."
    }

#checks if a request contains a malformed frame.
def check_malformed_frame(message, baseline, port=MODBUS_PORT):
    #only checks requests that were sent to the Modbus port.
    if message["dst_port"] != port:
        return None
    
    #checks if the message contains a malformed frame.
    if message["malformed_reason"] is None:
        return None
    
    #returns alert explaining that a malformed frame was detected.
    return {
        "rule": "malformed_frame",
        "severity": "high",
        "message": "Malformed Modbus frame detected",
        "reason": message["malformed_reason"]
    }

#runs all three detection rules against a list of parsed messages.
def run_detection_rules(messages, baseline, port=MODBUS_PORT):
    alerts = []

    #goes through each parsed message.
    for message in messages:

        #runs the unauthorised source rule.
        alert = check_unauthorised_source(message, baseline, port)
        if alert is not None:
            alerts.append(alert)

        #runs the unexpected function code rule.
        alert = check_unexpected_function_code(message, baseline, port)
        if alert is not None:
            alerts.append(alert)

        #runs the malformed frame rule.
        alert = check_malformed_frame(message, baseline, port)
        if alert is not None:
            alerts.append(alert)

    #returns all alerts found by the rules.
    return alerts
