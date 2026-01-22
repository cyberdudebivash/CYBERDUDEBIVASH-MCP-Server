# backend/database.py
# © 2026 CYBERDUDEBIVASH – All Rights Reserved

from sqlalchemy import create_engine, Column, Integer, String, Text
from sqlalchemy.ext.declarative import declarative_base
from sqlalchemy.orm import sessionmaker
from redis import Redis
from dotenv import load_dotenv
import os
import loguru

load_dotenv()
logger = loguru.logger

SQLALCHEMY_DATABASE_URL = os.getenv("DB_URL", "postgresql://user:pass@db:5432/cyberagent")
engine = create_engine(SQLALCHEMY_DATABASE_URL)

SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
Base = declarative_base()

class ThreatLog(Base):
    __tablename__ = "threat_logs"
    id = Column(Integer, primary_key=True, index=True)
    endpoint = Column(String, index=True)
    category = Column(String)
    risk = Column(String)
    details = Column(Text)
    remediation = Column(Text)
    timestamp = Column(String, default=str(datetime.utcnow()))

Base.metadata.create_all(bind=engine)

redis = Redis(host=os.getenv("REDIS_HOST", "redis"), port=6379, password=os.getenv("REDIS_PASS"))

def store_log(log_data: dict):
    logger.info("Storing log entry")
    db = SessionLocal()
    log = ThreatLog(**log_data)
    db.add(log)
    db.commit()
    db.refresh(log)
    db.close()
    return log.id

def cache_result(key: str, value: str, ttl=3600):
    redis.setex(key, ttl, value)
    logger.info(f"Cached result for key: {key}")