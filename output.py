import json
from datetime import datetime


def show_result(url, verdict, stats):

    if verdict == "DANGEROUS":
        advice = "Do not open. Delete the email and tell the owner."
    elif verdict == "SUSPICIOUS":
        advice = "Do not open the link. Ask the owner to check it."
    elif verdict == "PROBABLY SAFE":
        advice = (
            "No known threat was detected. Stay careful with passwords "
            "and payments."
        )
    else:
        raise ValueError("Invalid verdict.")

    print("\nURL CHECK RESULT")
    print("----------------")
    print("URL:", url)
    print("Verdict:", verdict)
    print("Advice:", advice)

    print("\nVirusTotal engine counts:")
    print("Malicious:", stats.get("malicious", 0))
    print("Suspicious:", stats.get("suspicious", 0))
    print("Harmless:", stats.get("harmless", 0))
    print("Undetected:", stats.get("undetected", 0))
    print("Timeout:", stats.get("timeout", 0))


def save_check(url, verdict, stats):

    if verdict not in ["DANGEROUS", "SUSPICIOUS", "PROBABLY SAFE"]:
        raise ValueError("Invalid verdict. Check was not saved.")

    try:
        with open("results.json", "r", encoding="utf-8") as file:
            results = json.load(file)

        if not isinstance(results, list):
            results = []

    except (FileNotFoundError, json.JSONDecodeError):
        results = []

    check_time = datetime.now()

    new_check = {
        "url": url,
        "date": check_time.strftime("%Y-%m-%d"),
        "time": check_time.strftime("%H:%M:%S"),
        "verdict": verdict,
        "counts": {
            "malicious": stats.get("malicious", 0),
            "suspicious": stats.get("suspicious", 0),
            "harmless": stats.get("harmless", 0),
            "undetected": stats.get("undetected", 0),
            "timeout": stats.get("timeout", 0)
        }
    }


    results.append(new_check)


    with open("results.json", "w", encoding="utf-8") as file:
        json.dump(results, file, indent=4)
