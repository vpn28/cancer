# Expected indicators

This toy target is intentionally noisy so Cancer can surface evidence during the demo.

Expected string indicators include:

- `Content-Length`
- `upload`
- `token`
- `debug`
- `/api/demo`

Expected suspicious-pattern examples include:

- unchecked copy behavior in the toy parser
- a controlled toy crash path when the payload starts with `!!`
- parsing of a tiny custom format with a `CANCER` magic header

These indicators are for local demo validation only. The program is not intended for deployment.