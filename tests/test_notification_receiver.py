from noticer_core.notification_receiver import receiver
from noticer_core.notification_run import exchange
from noticer_core.notification_store import delivered_at


def test_unconfirmed_store_and_confirmed_retry_are_separate(tmp_path):
    path = tmp_path / "primary.sqlite"
    with receiver(path, {2: "unavailable", 3: "no-confirmation"}) as lane:
        statuses = []
        for slot in (2, 3, 4):
            lane.slot = slot
            statuses.append(exchange(lane.port)[0])
    assert statuses == [503, 202, 200]
    assert lane.observed == [(2, 503), (3, 202), (4, 200)]
    assert delivered_at(path) == 3
