package main

import (
	"fmt"
	"time"
)

const (
	silentAfter = time.Minute
	silentIO    = 10_000_000 // bytes of All I/O that should have produced events
)

// traceHealth decides whether file tracing can be trusted for rates and
// warnings. good and bad count the write events understood and not understood,
// ioBytes is the All I/O seen by all programs since tracing started. It returns
// an explanation when the answer is no.
func traceHealth(good, bad, ioBytes uint64, age time.Duration) (bool, string) {
	const fallback = " Rates and warnings now use All I/O, which can include writes that do not go to disk. " +
		"File details may be missing or incomplete."
	switch {
	case bad > 0:
		return false, fmt.Sprintf("File tracing could not read %d write events (%d were read). "+
			"This Windows version may use a format WriteWatch does not support.", bad, good) + fallback
	case good == 0 && age >= silentAfter && ioBytes >= silentIO:
		return false, "File tracing is running but has received no write events, although programs are writing." + fallback
	}
	return true, ""
}
