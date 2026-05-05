"""
Structured logger setup for NetRecon.
"""

from __future__ import annotations

import logging
from datetime import datetime
from pathlib import Path

from rich.logging import RichHandler


def setup_logger(output_dir: str = "output", level: str = "INFO") -> logging.Logger:
    log_dir = Path(output_dir) / "logs"
    log_dir.mkdir(parents=True, exist_ok=True)
    logfile = log_dir / f"netrecon-{datetime.now().strftime('%Y%m%d')}.log"

    logger = logging.getLogger("netrecon")
    logger.setLevel(getattr(logging, level.upper(), logging.INFO))
    logger.propagate = False

    if logger.handlers:
        return logger

    formatter = logging.Formatter(
        "%(asctime)s %(levelname)s %(name)s %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S",
    )

    file_handler = logging.FileHandler(logfile)
    file_handler.setFormatter(formatter)

    rich_handler = RichHandler(rich_tracebacks=False, markup=True, show_path=False)
    rich_handler.setFormatter(formatter)

    logger.addHandler(file_handler)
    logger.addHandler(rich_handler)
    return logger
