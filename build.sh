#!/bin/sh
# Builds writewatch.exe. Needs Go 1.21+. The .syso file (administrator manifest
# and version info) is made from winres/ with:
#   x86_64-w64-mingw32-windres --preprocessor=cat -O coff -i winres/app.rc -o rsrc_windows_amd64.syso
set -e
go test ./...
CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -buildvcs=false -trimpath -ldflags="-s -w -buildid=" -o writewatch.exe .
