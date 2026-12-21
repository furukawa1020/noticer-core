import assert from "node:assert/strict";
import { test } from "node:test";
import { projectTraceCase } from "./notification-trace-ledger-project.mjs";
import { serializeLedger, summarizeLedger } from "./notification-trace-ledger-encode.mjs";

const lane = (receiver, events) => ({
  receiver, events, delivered: events.find((event) => event[1] !== 503)?.[0] ?? null,
});
const example = (early, late, equal, complete) => ({
  schema: "notification-observation-excerpt.v1", synthetic: true, observation_unit: "logical-slot",
  policy: "immediate", trial: "healthy", traces_equal: equal, complete_worlds: complete,
  worlds: [early, late],
});
const key = "immediate/healthy";

test("earliest differing slot considers both receivers and missing suffixes", () => {
  const a = [lane("primary", [[6, 201]]), lane("secondary", [])];
  const b = [lane("primary", [[7, 201]]), lane("secondary", [[3, 201]])];
  assert.deepEqual(projectTraceCase(key, example(a, b, false, [false, true])), {
    case: key, first_slot: 3, different: ["primary", "secondary"], early_missing: ["secondary"], late_missing: [],
  });
});

test("equal observation and no receipt remain separate", () => {
  const world = [lane("primary", [[2, 503]]), lane("secondary", [[2, 201]])];
  const row = projectTraceCase(key, example(world, world, true, [false, false]));
  assert.equal(serializeLedger([row]).split("\n")[1], key + "\t-\t-\tprimary\tprimary");
  assert.deepEqual(summarizeLedger([row]), {
    rows: 1, observations_equal: 1, both_complete: 0, equal_with_missing: 1,
  });
});

test("published completion cannot be supplied independently of receipts", () => {
  const world = [lane("primary", []), lane("secondary", [])];
  assert.throws(() => projectTraceCase(key, example(world, world, true, [true, false])));
  assert.throws(() => serializeLedger([{ case: "invalid\tcell" }]));
});
