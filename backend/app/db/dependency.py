# Re-export for backwards compatibility
# The actual implementation is in app.db.session
from app.db.session import get_db_session

__all__ = ["get_db_session"]