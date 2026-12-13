"""Add the pgvector column + HNSW index. No-op on non-Postgres databases (e.g. SQLite in tests)."""
from django.db import migrations

DIM = 256


def forwards(apps, schema_editor):
    if schema_editor.connection.vendor != "postgresql":
        return
    schema_editor.execute("CREATE EXTENSION IF NOT EXISTS vector")
    schema_editor.execute(f"ALTER TABLE memory_alertmemory ADD COLUMN IF NOT EXISTS embedding_vec vector({DIM})")
    schema_editor.execute(
        "CREATE INDEX IF NOT EXISTS memory_alertmemory_vec_hnsw "
        "ON memory_alertmemory USING hnsw (embedding_vec vector_cosine_ops)"
    )


def backwards(apps, schema_editor):
    if schema_editor.connection.vendor != "postgresql":
        return
    schema_editor.execute("DROP INDEX IF EXISTS memory_alertmemory_vec_hnsw")
    schema_editor.execute("ALTER TABLE memory_alertmemory DROP COLUMN IF EXISTS embedding_vec")


class Migration(migrations.Migration):
    dependencies = [("memory", "0001_initial")]
    operations = [migrations.RunPython(forwards, backwards)]
