"""Tests for the baseline"""


from src.baseline import build_baseline, key_pair, save_baseline, load_baseline



#sample parsed Modbus message for testing.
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

def test_build_baseline_profile():
    messages = [
        make_message(function_code=1, register_address=0),
        make_message(function_code=3, register_address=5),
        make_message(function_code=3, register_address=5),
        make_message(function_code=6, register_address=5),
        make_message(function_code=6, register_address=10),
    ]
    baseline = build_baseline(messages, port=502)
    key = key_pair(messages[0])
    profile = baseline["pairs"][key]
    assert profile["function_codes"] == [1, 3, 6]
    assert profile["register_min"] == 0
    assert profile["register_max"] == 10
    assert baseline["sources"] == ["127.0.0.1"]

def test_skips_responses():
    messages = [make_message(dst_port=40000)]
    baseline = build_baseline(messages, port=502)
    assert baseline["pairs"] == {}
    assert baseline["sources"] == []

def test_skips_malformed_messages():
    messages = [make_message(malformed_reason="invalid_protocol_id")]
    baseline = build_baseline(messages, port=502)
    assert baseline["pairs"] == {}
    assert baseline["sources"] == []

def test_handles_no_register_address():
    messages = [
        make_message(function_code=43, register_address=None),
    ]
    baseline = build_baseline(messages, port=502)
    key = key_pair(messages[0])
    profile = baseline["pairs"][key]
    assert profile["function_codes"] == [43]
    assert profile["register_min"] is None
    assert profile["register_max"] is None

def test_save_and_load_baseline(tmp_path):
    baseline = build_baseline([
        make_message(function_code=3, register_address=5),
        make_message(function_code=6, register_address=10),
    ])
    path = tmp_path / "baseline.json"
    save_baseline(baseline, path)
    loaded = load_baseline(path)
    assert loaded == baseline