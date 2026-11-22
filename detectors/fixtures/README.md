# fixtures/

Small eBPF ELF objects used to validate and demonstrate the detector — **not** rootkits.

- `demo.bpf.c` — source. Deliberately calls two flagged helpers (`bpf_probe_read_user`,
  `bpf_probe_write_user`) so the detector has a known positive to catch. Does nothing
  useful and is never loaded into a kernel.
- `demo.bpf.o` — committed compiled object (needs BTF, so built with `-g`). The one `.o`
  exempted from `.gitignore`.

Rebuild:

```sh
clang -O2 -g -target bpf -c demo.bpf.c -o demo.bpf.o
# or, with no local clang, in a container:
docker run --rm -v "$PWD:/w" -w /w alpine:3.20 \
  sh -c "apk add --no-cache clang llvm && clang -O2 -g -target bpf -c demo.bpf.c -o demo.bpf.o"
```

See `../ENVIRONMENT.md` for the detector run and expected output.
