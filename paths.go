package main

import "strings"

func isPipe(p string) bool {
	return strings.HasPrefix(strings.ToLower(p), `\device\namedpipe`)
}

// translatePath maps a kernel path to a drive path. drives maps a lower-case
// device name to a drive letter. Pipes and other non-drive objects are rejected.
func translatePath(drives map[string]string, p string) (string, bool) {
	if len(p) >= 2 && p[1] == ':' {
		return p, true
	}
	low := strings.ToLower(p)
	for dev, letter := range drives {
		if strings.HasPrefix(low, dev+`\`) {
			return letter + p[len(dev):], true
		}
	}
	if strings.HasPrefix(low, `\device\harddiskvolume`) {
		return p, true // a volume without a drive letter
	}
	return "", false
}
