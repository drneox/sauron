from tortoise import BaseDBAsyncClient

RUN_IN_TRANSACTION = True


async def upgrade(db: BaseDBAsyncClient) -> str:
    return """
        ALTER TABLE "assets" DROP CONSTRAINT IF EXISTS "uid_assets_domain__aab5b3";
        ALTER TABLE "assets" ADD "host" VARCHAR(255) NOT NULL DEFAULT '';
        CREATE UNIQUE INDEX IF NOT EXISTS "uid_assets_domain__fd3b63" ON "assets" ("domain_id", "type", "value", "host");"""


async def downgrade(db: BaseDBAsyncClient) -> str:
    return """
        DROP INDEX IF EXISTS "uid_assets_domain__fd3b63";
        ALTER TABLE "assets" DROP COLUMN "host";
        CREATE UNIQUE INDEX IF NOT EXISTS "uid_assets_domain__aab5b3" ON "assets" ("domain_id", "type", "value");"""


MODELS_STATE = (
    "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"
)
