from alembic import context

from relictra.models import Base

# The application always hands over an open connection (see db.Database.migrate).
connection = context.config.attributes["connection"]
context.configure(connection=connection, target_metadata=Base.metadata)
with context.begin_transaction():
    context.run_migrations()
