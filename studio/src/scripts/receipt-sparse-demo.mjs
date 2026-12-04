// Frozen display values for the registered separable evidence.
export const sparseCases = Object.freeze({
  early: Object.freeze({
    reveal: 1, all: 101, active: 53, rounds: 12, method: "Column generation",
    value: "3/4", status: "Independently verified",
  }),
  middle: Object.freeze({
    reveal: 2, all: 181, active: 64, rounds: 14, method: "Column generation",
    value: "3/4", status: "Independently verified",
  }),
  late: Object.freeze({
    reveal: 3, all: 601, active: 100, rounds: 43, method: "Column generation and separate history extension",
    value: "3/4", status: "Dense cutoff; two independently checked certificates",
  }),
});
