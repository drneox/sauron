from tortoise import BaseDBAsyncClient

RUN_IN_TRANSACTION = True


async def upgrade(db: BaseDBAsyncClient) -> str:
    return """
        CREATE TABLE IF NOT EXISTS "vuln_alerts" (
    "id" SERIAL NOT NULL PRIMARY KEY,
    "cve_id" VARCHAR(24) NOT NULL UNIQUE,
    "title" VARCHAR(255) NOT NULL,
    "description" TEXT NOT NULL,
    "summary" TEXT NOT NULL,
    "conditions" TEXT NOT NULL,
    "mitigation" TEXT NOT NULL,
    "ai_model" VARCHAR(64),
    "cvss" DOUBLE PRECISION,
    "epss" DOUBLE PRECISION,
    "kev" BOOL NOT NULL,
    "kev_added" VARCHAR(10),
    "published" TIMESTAMPTZ,
    "affected" JSONB NOT NULL,
    "manual" BOOL NOT NULL,
    "dismissed" BOOL NOT NULL,
    "check_status" VARCHAR(16) NOT NULL,
    "check_source" VARCHAR(16),
    "check_template" TEXT NOT NULL,
    "check_hash" VARCHAR(64),
    "check_note" TEXT NOT NULL,
    "check_by" VARCHAR(255),
    "check_at" TIMESTAMPTZ,
    "created_at" TIMESTAMPTZ NOT NULL,
    "updated_at" TIMESTAMPTZ NOT NULL
);
COMMENT ON TABLE "vuln_alerts" IS 'A critical or exploited CVE whose product matches the inventory (see';
        CREATE TABLE IF NOT EXISTS "vuln_check_results" (
    "id" SERIAL NOT NULL PRIMARY KEY,
    "host" VARCHAR(255) NOT NULL,
    "status" VARCHAR(16) NOT NULL,
    "detail" TEXT NOT NULL,
    "template_hash" VARCHAR(64),
    "checked_at" TIMESTAMPTZ NOT NULL,
    "alert_id" INT NOT NULL REFERENCES "vuln_alerts" ("id") ON DELETE CASCADE,
    CONSTRAINT "uid_vuln_check__alert_i_40cd5d" UNIQUE ("alert_id", "host")
);
COMMENT ON TABLE "vuln_check_results" IS 'Outcome of an approved check on one host. \"not_confirmed\" is not \"safe\".';"""


async def downgrade(db: BaseDBAsyncClient) -> str:
    return """
        DROP TABLE IF EXISTS "vuln_alerts";
        DROP TABLE IF EXISTS "vuln_check_results";"""


MODELS_STATE = (
    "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"
    "8="
)
