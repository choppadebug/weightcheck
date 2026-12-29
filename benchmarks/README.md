# Measurement protocol

Run `python -I -S -B benchmarks/run.py` after manually approving scanners. Save stdout with OS, CPU, filesystem, Python build and scanner provenance. The script runs three wall-clock samples per installed adapter and three through the combined local CLI for each of two generated GGUF files. One has a simple template and the other refers to tools. There is no network traffic. Per-adapter time includes trust validation and subprocess startup. The combined measurement adds orchestration, hashing, metadata inventory and reporting. The parent interpreter startup is excluded.

Report availability, raw samples, medians, coverage and inconclusive decisions separately. Fixed ordering and warmed caches can bias results. Empty versions means only the missing-capability path ran. The corpus is too small for detection-rate, memory, precision, recall or real model throughput claims.
