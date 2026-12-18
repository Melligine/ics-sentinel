"""Tests for the timing analysis module."""
from src.timing import inter_arrival_times, round_trip_times, summarise


def make_message(src="127.0.0.1", dst="127.0.0.1", src_port=50000,
                 dst_port=502, unit_id=1, transaction_id=1,
                 timestamp=0.0):
    return {
        "src_ip": src, "dst_ip": dst,
        "src_port": src_port, "dst_port": dst_port,
        "unit_id": unit_id, "transaction_id": transaction_id,
        "timestamp": timestamp,
    }

def test_inter_arrival_times():
    messages = [
        make_message(timestamp=0.0, transaction_id=1),
        make_message(timestamp=0.5, transaction_id=2),
        make_message(timestamp=1.0, transaction_id=3),
    ]
    gaps = inter_arrival_times(messages, port=502)
    key = "127.0.0.1_127.0.0.1_1"
    assert gaps[key] == [0.5, 0.5]

def test_inter_arrival_times_separates_pairs_and_ignores_responses():
    messages = [
        make_message(timestamp=0.0),
        make_message(timestamp=0.5, unit_id=2),
        make_message(timestamp=1.0),
        make_message(src="127.0.0.2", timestamp=1.5),
        make_message(src_port=502, dst_port=50000, timestamp=2.0),
    ]

    gaps = inter_arrival_times(messages)
    assert gaps["127.0.0.1_127.0.0.1_1"] == [1.0]
    assert gaps["127.0.0.1_127.0.0.1_2"] == []
    assert gaps["127.0.0.2_127.0.0.1_1"] == []

def test_inter_arrival_times_empty_input():
    assert inter_arrival_times([]) == {}


def test_round_trip_times():
    messages = [
        make_message(timestamp=0.0, transaction_id=1, src_port=50000, dst_port=502),
        make_message(timestamp=0.25, transaction_id=1, src_port=502, dst_port=50000),
        make_message(timestamp=0.5, transaction_id=2, src_port=50000, dst_port=502),
        make_message(timestamp=0.75, transaction_id=2, src_port=502, dst_port=50000),
    ]
    rtts = round_trip_times(messages, port=502)
    assert rtts["127.0.0.1_127.0.0.1_1"] == [0.25, 0.25]


def test_round_trip_times_ignores_unmatched_responses():
    messages = [
        make_message(timestamp=0.0, transaction_id=1, src_port=50000, dst_port=502),
        make_message(timestamp=0.25, transaction_id=1, src_port=502, dst_port=50000),
        make_message(timestamp=0.5, transaction_id=99, src_port=502, dst_port=50000),
    ]
    rtts = round_trip_times(messages, port=502)
    assert rtts["127.0.0.1_127.0.0.1_1"] == [0.25]


def test_round_trip_times_separates_pairs():
    messages = [
        make_message(src="127.0.0.1", dst="127.0.0.1", src_port=50000, dst_port=502,
                     timestamp=0.0, transaction_id=1),
        make_message(src="127.0.0.1", dst="127.0.0.1", src_port=502, dst_port=50000,
                     timestamp=0.25, transaction_id=1),
        make_message(src="127.0.0.2", dst="127.0.0.1", src_port=50001, dst_port=502,
                     timestamp=0.5, transaction_id=2),
        make_message(src="127.0.0.1", dst="127.0.0.2", src_port=502, dst_port=50001,
                     timestamp=0.75, transaction_id=2),
    ]
    rtts = round_trip_times(messages, port=502)
    assert rtts["127.0.0.1_127.0.0.1_1"] == [0.25]
    assert rtts["127.0.0.2_127.0.0.1_1"] == [0.25]


def test_summarise():
    result = summarise({"pair": [0.5, 0.5, 0.5]})
    summary = result["pair"]
    assert summary["count"] == 3
    assert summary["min"] == 0.5
    assert summary["max"] == 0.5
    assert summary["mean"] == 0.5
    assert summary["stdev"] == 0.0

def test_summarise_empty_input():
    assert summarise({}) is None

def test_summarise_empty_pair_list():
    result = summarise({"pair": []})
    assert result["pair"] is None
