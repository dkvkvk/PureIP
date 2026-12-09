"""Collect independent work within one shared time budget."""

import time
from concurrent.futures import ThreadPoolExecutor, wait


def parallel(jobs, timeout):
    if not jobs:
        return []
    pool = ThreadPoolExecutor(max_workers=min(6, len(jobs)))
    futures = []
    deadline = time.monotonic() + timeout
    try:
        futures = [pool.submit(job) for job in jobs]
        done, _ = wait(futures, timeout=max(0, deadline - time.monotonic()))
        return [future.result() if future in done else None for future in futures]
    finally:
        for future in futures:
            future.cancel()
        pool.shutdown(wait=False)
