# Copyright 2026 Carlos Ganoza
# SPDX-License-Identifier: Apache-2.0
"""
In-process asyncio scan queue.
N workers pull jobs in order. A scan job runs the sync scanner orchestrator
via asyncio.to_thread, with persistence in the async runner callback supplied
by main.py; other background work (the vulnerability feed refresh) takes a
turn in the same queue.
"""
import asyncio
import logging
import os
from typing import Any, Awaitable, Callable

logger = logging.getLogger("asm.queue")

QueueItem = tuple[str, Callable[[], Awaitable[Any]]]  # label, job
Runner = Callable[[str, str, int | None], Awaitable[Any]]


class ScanQueue:
    def __init__(self) -> None:
        self.queue: asyncio.Queue[QueueItem] = asyncio.Queue()
        self.workers: list[asyncio.Task] = []

    async def start(self, runner: Runner) -> None:
        self.runner = runner
        worker_count = int(os.getenv("SCAN_WORKERS", "1"))
        for idx in range(worker_count):
            self.workers.append(asyncio.create_task(self._worker(idx)))
        logger.info(f"Scan queue started with {worker_count} worker(s)")

    async def enqueue(self, scan_id: str, domain: str, domain_id: int | None = None) -> None:
        await self.enqueue_job(f"[{scan_id}] scan for {domain}",
                               lambda: self.runner(scan_id, domain, domain_id))

    async def enqueue_job(self, label: str, job: Callable[[], Awaitable[Any]]) -> None:
        await self.queue.put((label, job))
        logger.info(f"Enqueued {label}")

    async def _worker(self, idx: int) -> None:
        while True:
            label, job = await self.queue.get()
            try:
                logger.info(f"Worker {idx} picked up {label}")
                await job()
            except asyncio.CancelledError:
                raise
            except Exception:
                logger.exception(f"Worker {idx} crashed on {label}")
            finally:
                self.queue.task_done()

    async def stop(self) -> None:
        for w in self.workers:
            w.cancel()
        await asyncio.gather(*self.workers, return_exceptions=True)
        self.workers.clear()
