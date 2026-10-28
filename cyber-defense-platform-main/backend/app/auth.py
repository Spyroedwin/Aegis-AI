# Shim — bridges new routers (app.auth) to the actual auth module (app.api.deps)
from app.api.deps import require_role, get_current_user

# require_any_role: accepts any authenticated user regardless of role
# Used by read-only endpoints in the new routers
require_any_role = get_current_user
