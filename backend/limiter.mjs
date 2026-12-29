// One shared window per provider. Only timestamps and numeric slot identifiers
// are stored. No credentials, indicators or client identifiers enter storage.
export function reserve(state, provider, slots, now) {
  const cap = provider === "vt" ? 4 : 12;
  state.times = (state.times ?? []).filter((t) => t > now - 60000);
  const eligible = slots.filter((n) => !(state.auth?.[n] > now));
  if (!eligible.length) return { status: "unauthorized" };
  if (state.until > now || state.times.length >= cap)
    return { status: "limited" };
  const slot = eligible.find((n) => n > (state.last ?? -1)) ?? eligible[0];
  state.last = slot;
  state.times.push(now);
  return { status: "ok", slot };
}

export function pause(state, slot, reason, until) {
  if (reason === "auth") {
    state.auth ??= {};
    state.auth[slot] = Math.max(state.auth[slot] ?? 0, until);
  } else {
    state.until = Math.max(state.until ?? 0, until);
  }
}
