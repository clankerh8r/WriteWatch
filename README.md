# WriteWatch

A free, open-source (MIT) Windows tool that shows which programs are writing to
files, which files, and warns when a program keeps writing heavily.

## Use
1. Double-click `writewatch.exe` and approve the administrator prompt.
2. The interface opens in your browser. Keep the console window open.
3. Click **Stop WriteWatch**, or close the console window, to quit.

Needs 64-bit x86 Windows 10 or 11. The `.exe` is not code-signed, so Windows may
warn about it.

Hover over headings, names and statuses for explanations. Hover over a row to
search Google for its name, or check its SHA-256 fingerprint on VirusTotal.

A **warning** means the average over 10 minutes reached 1 GB/hour and each fifth
of that period reached at least half of it. A short burst does not warn.

## Limits
- This does not measure SSD wear. Cached data may never reach the drive.
- Rates and warnings use normal file writes. Memory-mapped writes show only
  under Paging and do not warn. Paging may repeat normal writes.
- Some files have no known name. Tracing can miss some pipes.
- All I/O is a different Windows counter; the columns need not add up.
- Programs with the same exe name are added together. Very short-lived
  processes may show as a process number or be missed by All I/O.
- If file tracing cannot start, rates and warnings use All I/O, which can
  include writes that do not go to disk.

## Privacy and security
- No telemetry. WriteWatch makes no internet connections itself.
- Google and VirusTotal pages open only when you click the link. Google gets the
  name; VirusTotal gets the fingerprint. Files are never uploaded.
- The interface listens on this PC only (127.0.0.1), behind a random address
  made for each run. Do not share that address while WriteWatch runs; it also
  stays in browser history, but stops working when WriteWatch closes.
- WriteWatch runs as administrator. It asks Explorer to open the browser so the
  browser does not inherit those rights.
- History is off by default. `-history` saves CSV files, including file paths,
  in `%LocalAppData%\WriteWatch`.

## Options
| Flag | Default | Meaning |
|---|---|---|
| -alert | 1.0 | threshold in GB/hour, 0 = off |
| -sustain | 10m | how long writing must continue before a warning |
| -window | 5m | rolling window for GB/hour |
| -files | true | trace files; `-files=false` turns it off |
| -history | false | save CSV history |
| -no-browser | false | only print the interface address |
| -selftest | | check file tracing, then exit |

If a killed run leaves tracing active: `logman stop WriteWatch-Files -ets`

## Build
    ./build.sh
On Windows: `go build -trimpath -o writewatch.exe .`

`test-writes.ps1` writes at a known rate so you can check the warnings.
