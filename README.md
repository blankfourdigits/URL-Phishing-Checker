# URL Phishing Checker

A command-line tool that checks a link with VirusTotal and shows a simple verdict
(DANGEROUS, SUSPICIOUS or PROBABLY SAFE) with one sentence of advice.

**Team:** Tim, Taimi, Lydia, John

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

## Tests

The tests use the saved VirusTotal reply in `sample_response.json`,
so they need no internet connection and no API key.

```bash
python3 test_checker.py
```

Expected output: `All 7 tests passed.`

## Files

| File | Content | Owner |
| --- | --- | --- |
| `main.py` | `main()`, `validate_url()` | Tim |
| `vt_client.py` | `get_report()`, `request_scan()` | Taimi |
| `analysis.py` | `extract_stats()`, `decide_verdict()` | Lydia |
| `output.py` | `show_result()`, `save_check()` | John |
| `test_checker.py` | assert tests | |
| `sample_response.json` | VirusTotal reply for the tests | |
| `results.json` | saved checks from the program | |
| `demo.mp4` | demo video | |

## Verdict rules

| Verdict | Rule |
| --- | --- |
| DANGEROUS | 2 or more engines say malicious |
| SUSPICIOUS | 1 engine says malicious, or any say suspicious |
| PROBABLY SAFE | no engine flags the link |

"Probably safe" is not 100% safe: a new phishing page may not be known
to any engine yet.
