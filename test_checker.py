import json
import os

from main import validate_url
from analysis import extract_stats, decide_verdict
from output import show_result, save_check


def test_validate_url():
    # https:// is added when missing
    assert validate_url("youtube.com") == "https://youtube.com"
    # spaces are removed
    assert validate_url("  https://www.example.com  ") == "https://www.example.com"

    # wrong inputs raise a ValueError
    wrong_inputs = ["", "hello", "javascript:alert(1)", "http://a b.de"]
    for wrong in wrong_inputs:
        try:
            validate_url(wrong)
            assert False, "this input should be rejected: " + wrong
        except ValueError:
            pass

    print("validate_url: OK")


def test_extract_stats_sample():
    with open("sample_response.json", "r", encoding="utf-8") as file:
        reply = json.load(file)

    stats = extract_stats(reply)
    assert stats["malicious"] == 0
    assert stats["suspicious"] == 0
    assert stats["harmless"] == 60
    assert stats["undetected"] == 33
    assert stats["timeout"] == 0

    print("extract_stats (sample file): OK")


def test_extract_stats_new_scan():
    reply = {"data": {"attributes": {"stats": {"malicious": 3, "harmless": 50}}}}

    stats = extract_stats(reply)
    assert stats["malicious"] == 3
    assert stats["harmless"] == 50
    assert stats["suspicious"] == 0  
    print("extract_stats (new scan): OK")


def test_extract_stats_empty_reply():
    # an empty reply not rated as PROBABLY SAFE
    try:
        extract_stats({})
        assert False, "an empty reply should raise a ValueError"
    except ValueError:
        pass

    print("extract_stats (empty reply): OK")


def test_decide_verdict():
    stats = {"malicious": 2, "suspicious": 0, "harmless": 50, "undetected": 30, "timeout": 0}
    assert decide_verdict(stats) == "DANGEROUS"

    stats = {"malicious": 1, "suspicious": 0, "harmless": 50, "undetected": 30, "timeout": 0}
    assert decide_verdict(stats) == "SUSPICIOUS"

    stats = {"malicious": 0, "suspicious": 1, "harmless": 50, "undetected": 30, "timeout": 0}
    assert decide_verdict(stats) == "SUSPICIOUS"

    stats = {"malicious": 0, "suspicious": 0, "harmless": 50, "undetected": 30, "timeout": 0}
    assert decide_verdict(stats) == "PROBABLY SAFE"

    print("decide_verdict: OK")


def test_show_result():
    # unknown verdict raise a ValueError
    try:
        show_result("https://example.com", "MAYBE", {})
        assert False, "an unknown verdict should raise a ValueError"
    except ValueError:
        pass

    print("show_result: OK")


def test_save_check():
    # save_check writes into results.json
    old_content = "[]"
    if os.path.exists("results.json"):
        with open("results.json", "r", encoding="utf-8") as file:
            old_content = file.read()

    
    with open("results.json", "w", encoding="utf-8") as file:
        file.write("[]")

    stats = {"malicious": 0, "suspicious": 0, "harmless": 60, "undetected": 33, "timeout": 0}
    save_check("https://a.com", "PROBABLY SAFE", stats)
    save_check("https://b.com", "DANGEROUS", stats)

    with open("results.json", "r", encoding="utf-8") as file:
        results = json.load(file)

    assert len(results) == 2
    assert results[1]["url"] == "https://b.com"
    assert results[1]["verdict"] == "DANGEROUS"
    assert results[1]["counts"]["harmless"] == 60

    # put the real results.json back
    with open("results.json", "w", encoding="utf-8") as file:
        file.write(old_content)

    print("save_check: OK")


test_validate_url()
test_extract_stats_sample()
test_extract_stats_new_scan()
test_extract_stats_empty_reply()
test_decide_verdict()
test_show_result()
test_save_check()
print()
print("All 7 tests passed.")
