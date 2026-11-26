"""URL Phishing Checker main module (Owner: Tim)
for the API key use an environment variable likes this|
1. export VT_API_KEY="type key here".            <----|
2. start with: python3 main.py
"""

import os
from urllib.parse import urlparse

from vt_client import get_report, request_scan
from vt_client import VTError, VTConnectionError, VTAuthError, VTQuotaError
from analysis import extract_stats, decide_verdict
from output import show_result, save_check

MAX_URL_LENGTH = 2048


def validate_url(url):                 #Returns clean URL or raises ValueError
    url = url.strip()

    if url == "":
        raise ValueError("Please enter a link.")

    # add https:// if the user forgot it
    if not url.startswith("http://") and not url.startswith("https://"):
        url = "https://" + url

    if len(url) > MAX_URL_LENGTH:
        raise ValueError("The link is too long (max. 2048 characters).")

    parsed = urlparse(url)

    if parsed.scheme not in ("http", "https"):
        raise ValueError("Only http and https links can be checked.")

    domain = parsed.hostname
    if domain is None or "." not in domain or " " in url:
        raise ValueError("This is not a valid link (no domain found).")

    return url


def main():
    api_key = os.environ.get("VT_API_KEY")
    if not api_key:
        print("Error: no API key found. Please set the environment variable VT_API_KEY.")
        return

    print("URL Phishing Checker")
    print("Note: do not check links that contain personal data or passwords.")
    print("Type 'q' to quit.\n")

    while True:
        user_input = input("Paste a link: ")

        if user_input.strip().lower() == "q":
            print("Goodbye!")
            break

        #check the input, if its wrong nothing is sent
        try:
            url = validate_url(user_input)
        except ValueError as error:
            print(error)
            print()
            continue

        try:
            # 3. function from module 2. asks VirusTotal for existing report
            reply = get_report(url, api_key)

            # 4. function from module 2. checks for unknown URL and submits new scan
            if reply is None:
                print("Link is unknown to VirusTotal, scanning... please wait.")
                reply = request_scan(url, api_key)

            # 5. 6. function from module 3. gets counts and the verdict
            stats = extract_stats(reply)
            verdict = decide_verdict(stats)

            # 7. and 8. function from module 4. shows and saves the results
            show_result(url, verdict, stats)
            save_check(url, verdict, stats)

        except TimeoutError:
            print("The scan took too long. Please try again later.")
        except VTConnectionError:
            print("No internet connection. Please check your network.")
        except VTAuthError:
            print("The API key is invalid. Please check VT_API_KEY.")
        except VTQuotaError:
            print("The daily limit of VirusTotal is used up. Please try again later.")
        except VTError:
            print("The check did not work. Please try again later.")
        except ValueError:
            print("VirusTotal sent no usable result. The link was not rated.")

        print()


if __name__ == "__main__":
    main()
