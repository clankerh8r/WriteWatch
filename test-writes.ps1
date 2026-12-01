# Writes to one temp file at a steady, known rate to test WriteWatch.
param(
    [ValidateRange(0.1, 20)][double]$GBPerHour = 2,
    [ValidateRange(1, 60)][int]$Minutes = 6
)

$ErrorActionPreference = 'Stop'
$chunk = New-Object byte[] 1000000
(New-Object Random).NextBytes($chunk)
$path = Join-Path ([IO.Path]::GetTempPath()) "writewatch-test-$PID.bin"
$secondsPerChunk = $chunk.Length / ($GBPerHour * 1e9 / 3600)
$stream = $null

try {
    # WriteThrough asks Windows to send each write to disk, not just cache it.
    $stream = New-Object IO.FileStream($path, [IO.FileMode]::CreateNew,
        [IO.FileAccess]::Write, [IO.FileShare]::None, 4096, [IO.FileOptions]::WriteThrough)
    Write-Host "Writing at $GBPerHour GB/hour for $Minutes minutes. Ctrl+C to stop."
    Write-Host "File: $path"

    $clock = [Diagnostics.Stopwatch]::StartNew()
    $count = 0
    $nextReport = 30
    while ($clock.Elapsed.TotalMinutes -lt $Minutes) {
        # Overwrite the same 1 MB, so the file never grows.
        $stream.Position = 0
        $stream.Write($chunk, 0, $chunk.Length)
        $stream.Flush()
        $count++

        if ($clock.Elapsed.TotalSeconds -ge $nextReport) {
            $rate = $count * $chunk.Length / 1e9 / $clock.Elapsed.TotalHours
            Write-Host ("{0,4:N0} s   written {1} MB   actual {2:N2} GB/hour" -f $clock.Elapsed.TotalSeconds, $count, $rate)
            $nextReport += 30
        }

        # Schedule against the clock so delays do not add up.
        $wait = $count * $secondsPerChunk - $clock.Elapsed.TotalSeconds
        if ($wait -gt 0) { Start-Sleep -Milliseconds ([int]($wait * 1000)) }
    }
    Write-Host "Done. Total written: $count MB"
}
finally {
    if ($stream) {
        $stream.Dispose()
        Remove-Item $path
    }
}
