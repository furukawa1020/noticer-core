"""Compile local laws to conditional decisions on observed prefix and own memory."""

from fractions import Fraction

from noticer_core.receipt_glue_contract import GlueGame
from noticer_core.receipt_glue_replay import attained
from noticer_core.receipt_glue_tokens import truncate
from noticer_core.receipt_glue_tree import Word, word
from noticer_core.receipt_limit_distribution import PlanLaw
from noticer_core.receipt_limit_schedule import Schedule

Kernel = dict[tuple[Word, Schedule], dict[tuple[str, ...], Fraction]]


def compile_policy(game: GlueGame, laws: tuple[PlanLaw, ...]) -> Kernel:
    """Select one conditional distribution per reachable information state."""
    attained(game, laws)
    result: Kernel = {}
    for world, law in zip(game.problem.worlds, laws, strict=True):
        local: Kernel = {}
        observations = word(world)
        for plan, mass in law:
            if not mass:
                continue
            for t in range(len(observations)):
                row = local.setdefault((observations[:t + 1], truncate(plan, t)), {})
                move = tuple(a for a, at in plan if t == at)
                row[move] = row.get(move, Fraction()) + mass
        for info, row in local.items():
            z = sum(row.values())
            conditional = {move: mass / z for move, mass in row.items()}
            if info in result and result[info] != conditional:
                raise ValueError("reachable prefix has two different conditional choices")
            result[info] = conditional
    return result


def replay_policy(observations: Word, kernel: Kernel) -> dict[Schedule, Fraction]:
    """Unroll one history, preserving the full unconditional probability law."""
    state: dict[Schedule, Fraction] = {(): Fraction(1)}
    for slot in range(len(observations)):
        next_state: dict[Schedule, Fraction] = {}
        for prefix, prob in state.items():
            for move, conditional in kernel[observations[:slot + 1], prefix].items():
                plan = tuple(sorted((*prefix, *((a, slot) for a in move))))
                next_state[plan] = next_state.get(plan, Fraction()) + prob * conditional
        state = next_state
    return state
