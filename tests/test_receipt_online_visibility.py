from noticer_core.receipt_limit_observer import Observer
from noticer_core.receipt_online_fixtures import JOINT, SINGLE, swapped_traces
from noticer_core.receipt_online_solve import solve_online


def test_balanced_law_protects_single_receiver_but_not_joint_view():
    game = swapped_traces()
    single = solve_online(game, SINGLE)
    joint = solve_online(game, JOINT)
    failure = solve_online(game, Observer(SINGLE.receivers, True))
    assert single.certificate is not None and single.certificate.value == 1
    assert joint.certificate is not None and joint.certificate.value == 0
    assert failure.certificate is not None and failure.certificate.value == 1
