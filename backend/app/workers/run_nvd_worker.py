# backend/app/workers/run_nvd_worker.py

import asyncio
import logging
import os

from app.services.nvd_ingest import ingest_recent_and_modified

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s - [%(levelname)s] - %(message)s"
)

# Default interval = 6 hours (21600 seconds)
INTERVAL = int(os.getenv("NVD_POLL_INTERVAL", "21600"))


async def runner():
    logging.info(f"NVD worker started. Poll interval = {INTERVAL} seconds.")

    while True:
        try:
            await ingest_recent_and_modified()
        except Exception as e:
            logging.exception("Error in NVD ingestion cycle: %s", e)

        logging.info(f"Sleeping for {INTERVAL} seconds before next run...")
        await asyncio.sleep(INTERVAL)


if __name__ == "__main__":
    asyncio.run(runner())
