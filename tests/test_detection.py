""""Tests for the detection rules."""

from src.baseline import build_baseline
from src.detection import check_unauthorised_source, check_unexpected_function_code, check_malformed_frame, run_detection_rules



def make_message(src="127.0.0.1", 
                 dst="127.0.0.1", 
                 dst_port=502,
                 unit_id=1, 
                 function_code=3, 
                 register_address=0,
                 malformed_reason=None):
    return {
        "src_ip": src,
        "dst_ip": dst,
        "src_port": 40000,
        "dst_port": dst_port,
        "unit_id": unit_id,
        "function_code": function_code,
        "register_address": register_address,
        "malformed_reason": malformed_reason,
    }

def make_baseline():
    return build_baseline([
        make_message(function_code=3, register_address=0),
        make_message(function_code=6, register_address=10),
    ])


def test_detects_unauthorised_source():
    baseline = make_baseline()
    message = make_message(src="10.0.0.99")
    alert = check_unauthorised_source(message, baseline)
    assert alert is not None
    assert alert["rule"] == "unauthorised_source"
    assert alert["severity"] == "high"

def test_ignores_known_source():
    baseline = make_baseline()
    message = make_message(src="127.0.0.1")
    assert check_unauthorised_source(message, baseline) is None


def test_detects_unexpected_function_code():
    baseline = make_baseline()
    message = make_message(function_code=99)
    alert = check_unexpected_function_code(message, baseline)
    assert alert is not None
    assert alert["rule"] == "unexpected_function_code"
    assert alert["severity"] == "medium"

def test_ignores_expected_function_code():
    baseline = make_baseline()
    message = make_message(function_code=3)
    assert check_unexpected_function_code(message, baseline) is None


def test_detects_malformed_frame():
    baseline = make_baseline()
    message = make_message(malformed_reason="invalid_protocol_id")
    alert = check_malformed_frame(message, baseline)
    assert alert is not None
    assert alert["rule"] == "malformed_frame"
    assert alert["severity"] == "high"


def test_ignores_valid_frame():
    baseline = make_baseline()
    message = make_message(malformed_reason=None)
    assert check_malformed_frame(message, baseline) is None


def test_activate_detection_rules():
    baseline = make_baseline()
    messages = [
        make_message(),
        make_message(src="10.0.0.99"),
        make_message(function_code=99),
        make_message(malformed_reason="invalid_protocol_id"),
    ]
    alerts = run_detection_rules(messages, baseline)
    assert len(alerts) == 3
    assert alerts[0]["rule"] == "unauthorised_source"
    assert alerts[1]["rule"] == "unexpected_function_code"
    assert alerts[2]["rule"] == "malformed_frame"

