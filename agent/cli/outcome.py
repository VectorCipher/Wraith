"""Map a finished or interrupted run to one persisted terminal outcome."""
import asyncio


EXIT_CODES = {"completed": 0, "partial": 2, "failed": 1, "aborted": 130, "timed_out": 124}


def _failed(node):
    return node.status.value == "failed" or any(_failed(child) for child in node.children)


async def _bounded(run, seconds):
    task = asyncio.create_task(run.run())
    try:
        done, _ = await asyncio.wait({task}, timeout=seconds)
        if not done:
            return "timed_out"
        state = task.result()
        status = state.status.value
        if status == "completed" and (state.errors or _failed(run.task_tree.root)):
            return "partial"
        return status if status in EXIT_CODES else "failed"
    finally:
        if not task.done():
            task.cancel()
            await asyncio.gather(task, return_exceptions=True)


def finish_run(run, db, seconds):
    try:
        status = asyncio.run(_bounded(run, seconds))
    except (KeyboardInterrupt, asyncio.CancelledError):
        status = "aborted"
    except Exception:
        status = "failed"
    db.update_scan_status(run.scan_id, status, complete=True)
    return status, EXIT_CODES[status]
