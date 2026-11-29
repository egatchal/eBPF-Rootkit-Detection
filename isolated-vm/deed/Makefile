# deed/Makefile — thin, shell-agnostic wrapper (repo rule: docker-only toolchain).
# The real build happens in the Dockerfile's deed-build stage (clang for the .bpf.o,
# gcc -static for the driver); nothing is compiled on the host.
#
#   make image   (re)build the isolated-vm image (includes the deed-build stage)
#   make test    run the deed-driver manifest tests
#                 (rejection: plain Docker; happy path: disposable guest via run-vm.sh)
#
DEED_DIR := $(dir $(lastword $(MAKEFILE_LIST)))
ISOLATED_VM := $(patsubst %/,%,$(dir $(DEED_DIR:%/=%)))

.PHONY: image test

image:
	docker build -t isolated-vm $(ISOLATED_VM)

test:
	python $(DEED_DIR)tests/test_driver_manifest.py