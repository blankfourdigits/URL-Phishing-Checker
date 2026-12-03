# URL Phishing Checker

A command-line tool that checks a link with VirusTotal and shows a simple verdict
(DANGEROUS, SUSPICIOUS or PROBABLY SAFE) with one sentence of advice.

It is made for small businesses (about 5–50 employees) without an IT security
person: before opening a link from an email, an employee can check it in a few
seconds. Every check is saved to `results.json`.


## Demo

https://github.com/user-attachments/assets/72d5dbad-1e60-40f2-a233-50a2aa5f24bc

The video shows a complete run (checking a link and saving the result)
and one handled error (an invalid link).

## Setup

1. Install Python 3.9 or newer.
2. Install the package:

   ```bash
   pip install requests
   ```

3. Get a free API key from a VirusTotal Community account and set it as an
   environment variable (never write the key into the code):

   ```bash
   export VT_API_KEY="your-api-key"      # macOS / Linux
   set VT_API_KEY=your-api-key           # Windows
   ```

4. Start the program:

   ```bash
   python3 main.py
   ```

Paste a link and press Enter. Type `q` to quit.

## Example session

The first input is not a link and is rejected; the second one is checked.

```text
$ python3 main.py
URL Phishing Checker
Note: do not check links that contain personal data or passwords.
Type 'q' to quit.

Paste a link: hallo
This is not a valid link (no domain found).

Paste a link: www.youtube.com

URL CHECK RESULT
----------------
URL: https://www.youtube.com
Verdict: PROBABLY SAFE
Advice: No known threat was detected. Stay careful with passwords and payments.

VirusTotal engine counts:
Malicious: 0
Suspicious: 0
Harmless: 60
Undetected: 33
Timeout: 0

Paste a link: q
Goodbye!
```

After this session, `results.json` contains a new entry:

```json
{
    "url": "https://www.youtube.com",
    "date": "2026-12-02",
    "time": "16:01:12",
    "verdict": "PROBABLY SAFE",
    "counts": {
        "malicious": 0,
        "suspicious": 0,
        "harmless": 60,
        "undetected": 33,
        "timeout": 0
    }
}
```

The `results.json` in this repository is a sample output file from a real run.

## Tests

The tests use the saved VirusTotal reply in `sample_response.json`,
so they need no internet connection and no API key.

```bash
python3 test_checker.py
```

Expected output: `All 7 tests passed.`

## Files and authors

| File | Content | Written by |
| --- | --- | --- |
| `main.py` | `main()`, `validate_url()` | Tim |
| `vt_client.py` | `get_report()`, `request_scan()` | Taimi |
| `analysis.py` | `extract_stats()`, `decide_verdict()` | Lydia |
| `output.py` | `show_result()`, `save_check()` | John |
| `test_checker.py` | assert tests | Team |
| `sample_response.json` | VirusTotal reply for the tests | |
| `results.json` | sample output file (saved checks) | |
| `demo.mp4` | demo video | |

## Verdict rules

| Verdict | Rule |
| --- | --- |
| DANGEROUS | 2 or more engines say malicious |
| SUSPICIOUS | 1 engine says malicious, or any say suspicious |
| PROBABLY SAFE | no engine flags the link |

## Known limitations

- **"Probably safe" is not 100% safe.** A brand-new phishing page may not be
  known to any VirusTotal engine yet.
- **Links are shared.** VirusTotal shares checked links with its partners. Do
  not check links that contain personal data or passwords.
- **Free API limits.** The free key allows 4 requests per minute and 500 per
  day. The message for HTTP 429 always says "daily limit", even when only the
  per-minute limit is reached.
- **Not for commercial use.** The free Public API may not be used in commercial
  products; a real roll-out would need the paid Premium API.
- **New scans are slow.** A link unknown to VirusTotal is scanned first, which
  can take up to 2 minutes.
- **One link at a time, terminal only.** There is no graphical interface and no
  way to check all links of an email at once.
- **Plain text log.** `results.json` is not protected; anyone with access to the
  computer can read which links were checked.
- **No automated tests for `vt_client.py`**, because it needs the live API.

AI was used for translation
