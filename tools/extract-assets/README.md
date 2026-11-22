# tools/extract-assets

Pulls the **compiled eBPF objects** out of a Go project that embeds them with
`go-bindata` (e.g. ebpfkit's `pkg/assets/probe.go`), so we can statically analyze the
real rootkit bytecode **without building or running the project**.

Only the generated `probe.go` (gzip'd bytecode + stdlib helpers) is compiled, inside a
throwaway container. None of the target project's own packages are built or executed.

## Use

```sh
./extract.sh <path/to/probe.go> <out-dir> [asset-name ...]
```

Example — ebpfkit (from this directory):

```sh
./extract.sh ../../rootkits/ebpfkit/pkg/assets/probe.go \
             ../../rootkits/ebpfkit/extracted /main.o /bootstrap.o
```

Asset names are the keys in the project's `_bindata` map (grep `probe.go` for `.o"`).
ebpfkit uses `/main.o` and `/bootstrap.o` (leading slash). Defaults to those if omitted.

## Files

- `main.go` — the extractor (`package main`, stdlib only); calls `Asset(name)` and writes
  each object to the current dir.
- `go.mod` — standalone module, no external deps.
- `extract.sh` — copies the target `probe.go` beside `main.go` (flipping its package to
  `main`), runs `go run .` in `golang:1.18`, and copies the `.o` files to the output dir.

Requires Docker (see `../../detectors/ENVIRONMENT.md`).
