# backend/tasks.py
# © 2026 CYBERDUDEBIVASH Ecosystem (Bivash Kumar) – All Rights Reserved
# Celery Task Queue – Async Job Processing

from celery import Celery
from loguru import logger
import os

REDIS_HOST = os.getenv("REDIS_HOST", "redis")
REDIS_PORT = os.getenv("REDIS_PORT", "6379")
REDIS_PASS = os.getenv("REDIS_PASS", "")
BROKER_URL = f"redis://:{REDIS_PASS}@{REDIS_HOST}:{REDIS_PORT}/0" if REDIS_PASS else f"redis://{REDIS_HOST}:{REDIS_PORT}/0"

celery = Celery(
    "mcp_tasks",
    broker=BROKER_URL,
    backend=BROKER_URL,
)

celery.conf.update(
    task_serializer="json",
    accept_content=["json"],
    result_serializer="json",
    timezone="UTC",
    enable_utc=True,
    task_track_started=True,
    task_acks_late=True,
    worker_prefetch_multiplier=1,
)


@celery.task(bind=True, max_retries=3)
def run_task(self, task_type: str, target: str, params: dict):
    logger.info(f"[Celery] Task started: {task_type} | target={target}")
    try:
        from agents.core_agents import run_soc_triage, run_pentest, run_malware_analysis, ml_anomaly_detection

        if task_type == "soc_triage":
            result = run_soc_triage(target)
        elif task_type == "pentest":
            result = run_pentest(target)
        elif task_type == "malware_scan":
            result = run_malware_analysis(target, params.get("rules_path", "rules/default.yar"))
        elif task_type == "anomaly_detection":
            logs = params.get("logs", [])
            result = ml_anomaly_detection(logs)
        else:
            result = {"status": "unknown_task_type", "task_type": task_type}

        logger.info(f"[Celery] Task complete: {task_type}")
        return result

    except Exception as exc:
        logger.error(f"[Celery] Task failed: {task_type} | error={exc}")
        raise self.retry(exc=exc, countdown=5)
