export async function readBounded(response, limit) {
  if (!response.ok || !response.body) throw new Error("Evidence unavailable");
  const reader = response.body.getReader();
  let length = 0;
  const pieces = [];
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      length += value.length;
      if (length > limit) {
        await reader.cancel();
        throw new Error("Evidence exceeds byte budget");
      }
      pieces.push(value);
    }
  } finally {
    reader.releaseLock();
  }
  if (!length) throw new Error("Empty evidence file");
  const contents = new Uint8Array(length);
  let offset = 0;
  for (const piece of pieces) {
    contents.set(piece, offset);
    offset += piece.length;
  }
  return contents;
}
