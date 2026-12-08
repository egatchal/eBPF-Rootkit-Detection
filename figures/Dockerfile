# Reproducible figure rendering — no host Python/matplotlib needed.
# Pinned so a rebuild produces byte-comparable output.
FROM python:3.12-slim-bookworm
RUN pip install --no-cache-dir "matplotlib==3.9.2"
WORKDIR /figures
ENTRYPOINT ["python", "make_figures.py"]
