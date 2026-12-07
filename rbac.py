from functools import wraps

from flask import abort, flash, redirect, session, url_for

import config
import database


def current_role() -> str | None:
    user_id = session.get("user_id")
    if not user_id:
        return None
    user = database.get_user_by_id(user_id)
    return user["role"] if user else None


def has_permission(permission: str) -> bool:
    role = current_role()
    if not role:
        return False
    allowed = config.PERMISSIONS.get(permission, set())
    return role in allowed


def role_required(permission: str):
    def decorator(view):
        @wraps(view)
        def wrapped(*args, **kwargs):
            if not session.get("user_id"):
                flash("Please log in to access MedSecurePlus.", "warning")
                return redirect(url_for("login"))
            if not has_permission(permission):
                flash("Your role is not authorized for this action.", "danger")
                abort(403)
            return view(*args, **kwargs)

        return wrapped

    return decorator
