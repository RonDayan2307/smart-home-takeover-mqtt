from app.config import settings
from app.services import sessions


def test_create_and_get():
    sid = sessions.create("yoav", "pw")
    s = sessions.get(sid)
    assert s is not None
    assert s.username == "yoav"
    assert s.password.get_secret_value() == "pw"


def test_password_is_not_exposed_in_repr():
    sid = sessions.create("yoav", "hunter2")
    assert "hunter2" not in repr(sessions.get(sid))


def test_unknown_or_missing_sid():
    assert sessions.get("nope") is None
    assert sessions.get(None) is None
    assert sessions.get("") is None


def test_ids_are_unique_and_unguessable():
    ids = {sessions.create("yoav", "pw") for _ in range(50)}
    assert len(ids) == 50
    assert all(len(i) >= 32 for i in ids)


def test_destroy():
    sid = sessions.create("yoav", "pw")
    sessions.destroy(sid)
    assert sessions.get(sid) is None
    sessions.destroy(sid)  # idempotent
    sessions.destroy(None)  # tolerated


def test_idle_session_expires():
    sid = sessions.create("yoav", "pw")
    sessions._sessions[sid].last_seen -= settings.session_max_age + 1
    assert sessions.get(sid) is None
    assert sid not in sessions._sessions


def test_get_touches_but_touch_false_does_not():
    sid = sessions.create("yoav", "pw")
    sessions._sessions[sid].last_seen -= 100
    before = sessions._sessions[sid].last_seen
    sessions.get(sid, touch=False)
    assert sessions._sessions[sid].last_seen == before
    sessions.get(sid)
    assert sessions._sessions[sid].last_seen > before


def test_create_purges_expired_sessions():
    old = sessions.create("old", "pw")
    sessions._sessions[old].last_seen -= settings.session_max_age + 1
    sessions.create("new", "pw")
    assert old not in sessions._sessions