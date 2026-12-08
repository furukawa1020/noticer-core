from noticer_core.notification_store import delivered_at, record


def test_first_durable_application_delivery_is_not_replaced(tmp_path):
    path = tmp_path / "lane.sqlite"
    assert delivered_at(path) is None
    assert record(path, 3)
    assert not record(path, 5)
    assert delivered_at(path) == 3
