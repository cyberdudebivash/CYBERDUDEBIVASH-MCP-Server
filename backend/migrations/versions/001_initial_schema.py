"""Initial schema: all tables v4.0

Revision ID: 001_initial_schema
Revises:
Create Date: 2026-04-13
"""

from typing import Sequence, Union
from alembic import op
import sqlalchemy as sa

revision: str = "001_initial"
down_revision: Union[str, None] = None
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    # ── tenants ──────────────────────────────────────────────────────────────
    op.create_table(
        "tenants",
        sa.Column("id",            sa.Integer,     primary_key=True),
        sa.Column("tenant_id",     sa.String(64),  nullable=False, unique=True),
        sa.Column("name",          sa.String(256), nullable=False),
        sa.Column("plan",          sa.String(32),  server_default="free"),
        sa.Column("active",        sa.Boolean,     server_default="1"),
        sa.Column("contact_email", sa.String(256)),
        sa.Column("rate_limit",    sa.Integer,     server_default="100"),
        sa.Column("max_api_keys",  sa.Integer,     server_default="3"),
        sa.Column("monthly_quota", sa.BigInteger,  server_default="10000"),
        sa.Column("created_at",    sa.DateTime(timezone=True)),
        sa.Column("updated_at",    sa.DateTime(timezone=True)),
    )
    op.create_index("ix_tenants_tenant_id", "tenants", ["tenant_id"])
    op.create_index("ix_tenants_name",      "tenants", ["name"])

    # ── api_keys ─────────────────────────────────────────────────────────────
    op.create_table(
        "api_keys",
        sa.Column("id",            sa.Integer,     primary_key=True),
        sa.Column("key_prefix",    sa.String(12),  nullable=False, unique=True),
        sa.Column("key_hash",      sa.String(128), nullable=False, unique=True),
        sa.Column("tenant_id",     sa.String(64),  sa.ForeignKey("tenants.tenant_id"), nullable=False),
        sa.Column("label",         sa.String(128)),
        sa.Column("tier",          sa.String(32),  server_default="free"),
        sa.Column("scopes",        sa.JSON),
        sa.Column("usage_count",   sa.BigInteger,  server_default="0"),
        sa.Column("monthly_usage", sa.BigInteger,  server_default="0"),
        sa.Column("rate_limit",    sa.Integer,     server_default="60"),
        sa.Column("active",        sa.Boolean,     server_default="1"),
        sa.Column("expires_at",    sa.DateTime(timezone=True)),
        sa.Column("last_used_at",  sa.DateTime(timezone=True)),
        sa.Column("created_at",    sa.DateTime(timezone=True)),
    )
    op.create_index("ix_apikey_tenant_tier", "api_keys", ["tenant_id", "tier"])
    op.create_index("ix_api_keys_key_prefix", "api_keys", ["key_prefix"])

    # ── usage_records ─────────────────────────────────────────────────────────
    op.create_table(
        "usage_records",
        sa.Column("id",          sa.Integer,     primary_key=True),
        sa.Column("key_prefix",  sa.String(12),  index=True),
        sa.Column("tenant_id",   sa.String(64),  index=True),
        sa.Column("endpoint",    sa.String(256), index=True),
        sa.Column("tool",        sa.String(128), index=True),
        sa.Column("status_code", sa.Integer),
        sa.Column("duration_ms", sa.Integer),
        sa.Column("ip_address",  sa.String(64)),
        sa.Column("timestamp",   sa.DateTime(timezone=True), index=True),
    )
    op.create_index("ix_usage_tenant_ts", "usage_records", ["tenant_id", "timestamp"])

    # ── threat_logs ───────────────────────────────────────────────────────────
    op.create_table(
        "threat_logs",
        sa.Column("id",             sa.Integer,    primary_key=True),
        sa.Column("tenant_id",      sa.String(64), index=True),
        sa.Column("endpoint",       sa.String(512), index=True),
        sa.Column("source_ip",      sa.String(64),  index=True),
        sa.Column("category",       sa.String(128), index=True),
        sa.Column("risk",           sa.String(64),  index=True),
        sa.Column("risk_score",     sa.Float,       server_default="0.0"),
        sa.Column("details",        sa.Text),
        sa.Column("remediation",    sa.Text),
        sa.Column("ioc_data",       sa.JSON),
        sa.Column("resolved",       sa.Boolean,     server_default="0"),
        sa.Column("false_positive", sa.Boolean,     server_default="0"),
        sa.Column("analyst_notes",  sa.Text),
        sa.Column("timestamp",      sa.DateTime(timezone=True), index=True),
    )
    op.create_index("ix_threat_risk_ts", "threat_logs", ["risk", "timestamp"])

    # ── task_logs ─────────────────────────────────────────────────────────────
    op.create_table(
        "task_logs",
        sa.Column("id",           sa.Integer,    primary_key=True),
        sa.Column("tenant_id",    sa.String(64), index=True),
        sa.Column("task_id",      sa.String(64), unique=True, index=True),
        sa.Column("task_type",    sa.String(128), index=True),
        sa.Column("target",       sa.String(512)),
        sa.Column("status",       sa.String(64),  index=True),
        sa.Column("priority",     sa.String(32),  server_default="normal"),
        sa.Column("details",      sa.Text),
        sa.Column("result_data",  sa.JSON),
        sa.Column("duration_ms",  sa.Integer),
        sa.Column("triggered_by", sa.String(128)),
        sa.Column("timestamp",    sa.DateTime(timezone=True), index=True),
    )

    # ── mcp_execution_logs ────────────────────────────────────────────────────
    op.create_table(
        "mcp_execution_logs",
        sa.Column("id",             sa.Integer,    primary_key=True),
        sa.Column("execution_id",   sa.String(64), unique=True, index=True),
        sa.Column("tenant_id",      sa.String(64), index=True),
        sa.Column("tool_name",      sa.String(128), index=True),
        sa.Column("user",           sa.String(128), index=True),
        sa.Column("args_hash",      sa.String(64)),
        sa.Column("status",         sa.String(32),  server_default="success"),
        sa.Column("duration_ms",    sa.Integer),
        sa.Column("result_summary", sa.Text),
        sa.Column("source_ip",      sa.String(64)),
        sa.Column("timestamp",      sa.DateTime(timezone=True), index=True),
    )

    # ── user_sessions ─────────────────────────────────────────────────────────
    op.create_table(
        "user_sessions",
        sa.Column("id",         sa.Integer,    primary_key=True),
        sa.Column("username",   sa.String(128), index=True),
        sa.Column("session_id", sa.String(128), unique=True, index=True),
        sa.Column("source_ip",  sa.String(64)),
        sa.Column("user_agent", sa.String(512)),
        sa.Column("is_active",  sa.Boolean,    server_default="1"),
        sa.Column("created_at", sa.DateTime(timezone=True)),
        sa.Column("expires_at", sa.DateTime(timezone=True)),
        sa.Column("last_seen",  sa.DateTime(timezone=True)),
    )

    # ── alert_rules ───────────────────────────────────────────────────────────
    op.create_table(
        "alert_rules",
        sa.Column("id",          sa.Integer,    primary_key=True),
        sa.Column("tenant_id",   sa.String(64), index=True),
        sa.Column("name",        sa.String(256), unique=True),
        sa.Column("description", sa.Text),
        sa.Column("condition",   sa.JSON),
        sa.Column("severity",    sa.String(32), server_default="medium"),
        sa.Column("enabled",     sa.Boolean,    server_default="1"),
        sa.Column("webhook_url", sa.String(512)),
        sa.Column("created_at",  sa.DateTime(timezone=True)),
    )

    # ── ioc_entries ───────────────────────────────────────────────────────────
    op.create_table(
        "ioc_entries",
        sa.Column("id",           sa.Integer,    primary_key=True),
        sa.Column("tenant_id",    sa.String(64), index=True),
        sa.Column("indicator",    sa.String(512), index=True),
        sa.Column("ioc_type",     sa.String(64),  index=True),
        sa.Column("threat_class", sa.String(128)),
        sa.Column("confidence",   sa.Float,       server_default="0.5"),
        sa.Column("source",       sa.String(128)),
        sa.Column("tags",         sa.JSON),
        sa.Column("active",       sa.Boolean,     server_default="1"),
        sa.Column("first_seen",   sa.DateTime(timezone=True)),
        sa.Column("last_seen",    sa.DateTime(timezone=True)),
        sa.Column("expiry",       sa.DateTime(timezone=True)),
    )
    op.create_index("ix_ioc_type_indicator", "ioc_entries", ["ioc_type", "indicator"])


def downgrade() -> None:
    for table in [
        "ioc_entries", "alert_rules", "user_sessions", "mcp_execution_logs",
        "task_logs", "threat_logs", "usage_records", "api_keys", "tenants",
    ]:
        op.drop_table(table)
