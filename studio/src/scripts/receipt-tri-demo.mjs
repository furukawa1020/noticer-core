export const values = {
  pair: "1", offline: "1", unrestricted: "1",
  common: "3/4", seedwise: "1/2", failure: "1/2", coalition: "inconclusive",
};
export const modes = [
  { id: "pair", label: "Any pair, optimized separately" },
  { id: "common", label: "All three, one common law" },
  { id: "seedwise", label: "All three, same trace on each seed" },
  { id: "failure", label: "All three, failure is visible" },
  { id: "coalition", label: "Coalition, direct check exceeds the work bound" },
];
