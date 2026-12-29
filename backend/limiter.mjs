// A single Durable Object reserves all slots synchronously for each provider.
// Only timestamps and numeric slots persist. The provider's 429 is global.
export function reserve(state, provider, slots, now) {
  const vt = provider === "vt";
  const cap = vt ? 4 : 12;
  const active = (t) => t > now - 60000;
  // Old timestamps have no slot. Charge them to every window for their
  // remaining lifetime, so upgrading cannot accidentally grant a fresh burst.
  if (state.times) {
    const legacy = state.times.filter(active);
    state.windows = Array.from({ length: vt ? 3 : 1 }, () => [...legacy]);
    delete state.times;
    delete state.last;
  }
  state.windows ??= [];
  const eligible = slots.filter(
    (n) =>
      Number.isInteger(n) &&
      n >= 0 &&
      n < (vt ? 3 : 1) &&
      !(state.auth?.[n] > now),
  );
  if (!eligible.length) return { status: "unauthorized" };
  if (state.until > now) return { status: "limited" };
  for (const slot of eligible) {
    const window = (state.windows[slot] ?? []).filter(active);
    if (window.length >= cap) continue;
    window.push(now);
    state.windows[slot] = window;
    return { status: "ok", slot };
  }
  return { status: "limited" };
}

export function pause(state, slot, reason, until) {
  if (reason === "auth") {
    state.auth ??= {};
    state.auth[slot] = Math.max(state.auth[slot] ?? 0, until);
  } else {
    state.until = Math.max(state.until ?? 0, until);
  }
}
