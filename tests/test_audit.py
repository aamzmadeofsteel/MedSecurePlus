import database


def test_audit_chain_detects_tamper(client):
    database.add_audit_log(1, "admin", "ping", "ok", "127.0.0.1", "success")
    database.add_audit_log(1, "admin", "pong", "ok", "127.0.0.1", "success")
    healthy = database.verify_audit_chain()
    assert healthy["intact"] is True
    with database.get_connection() as conn:
        conn.execute("UPDATE audit_logs SET details = 'rewritten' WHERE action = 'ping'")
    broken = database.verify_audit_chain()
    assert broken["intact"] is False
