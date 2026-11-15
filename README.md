# ISA Project

## Develop

1. Initialize a Python virtual environment:
  ```sh
  python3 -m venv .venv
  source .venv/bin/activate
  ```
2. Install dependencies:
  ```sh
  pip install -r requirements.txt
  ```
3. Run:
  ```sh
  python -m src.main <ARGS>
  ```
4. Test:
  ```sh
  python -m pytest <ARGS>
  ```

Note: running PyTest strictly requires using `python -m pytest` instead of raw
`pytest` so that it finds the sources.

## References

TODO Reference formatting style

- [RFC 4035](https://www.rfc-editor.org/info/rfc4035/)
- [RFC 3655](https://www.rfc-editor.org/info/rfc3655/)
- [RFC 6891](TODO)
- [RFC 1034](TODO)
- [RFC 1035](TODO)
- [RFC 3597](TODO)

## Use of AI

- Gemini with ISA Project Gem:
  + Makefile; result reviewed and corrected
  + code review & bug fixing
  + work planning (completed/pending task points, time-to-finish estimation)
  + study of DNS, used RFCs, and the task
  + study of Python language and its standard libraries (argparse, asyncio)
  + naming (code identifiers and modules)
  + mentoring questions (including checking my answers)
- Gemini:
  + study of used libraries (dnspython, pytest) and their code
- GitHub Copilot
  + code review & bug fixing
  + test data generation
- ChatGPT:
  + tech stack selection
    (based on DNS library ecosystem and language async features)