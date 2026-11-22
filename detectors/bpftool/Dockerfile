# bpftool detector — official kernel BPF inspection CLI.
# Static/live, helper-visible: `prog dump xlated` shows each helper `call`.
FROM debian:12-slim
RUN apt-get update \
 && apt-get install -y --no-install-recommends bpftool \
 && rm -rf /var/lib/apt/lists/*
ENTRYPOINT ["bpftool"]
