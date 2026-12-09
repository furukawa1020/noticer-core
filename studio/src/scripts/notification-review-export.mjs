export function publicExcerpt(policy, item) {
  return JSON.stringify({
    schema: "notification-observation-excerpt.v1",
    synthetic: true,
    observation_unit: "logical-slot",
    policy,
    trial: item.trial,
    traces_equal: item.equal,
    complete_worlds: item.done,
    worlds: item.worlds.map((lanes) => lanes.map(({ receiver, events, delivered }) => ({
      receiver, events, delivered,
    }))),
  }, null, 2) + "\n";
}
