// Retain the partially overlapping hour too, so no rolling 24-hour interval
// can exceed 20,000 reservations. Bound persisted data to 25 hourly counts
// and 30 recent timestamps, with no client or query identifiers.
function reserveForum(state, now) {
  if (state.until > now) return { status: "limited" };
  const hour = Math.floor(now / 3600000);
  const hours = (state.hours ?? []).filter(([h]) => h >= hour - 24);
  const recent = (state.recent ?? []).filter((t) => t > now - 60000);
  if (
    recent.length >= 30 ||
    hours.reduce((n, [, used]) => n + used, 0) >= 20000
  )
    return { status: "limited" };
  const current = hours.find(([h]) => h === hour);
  if (current) current[1]++;
  else hours.push([hour, 1]);
  recent.push(now);
  state.recent = recent;
  state.hours = hours;
  return { status: "ok", slot: 0 };
}

// A separate Durable Object reserves capacity synchronously for each provider.
export function reserve(state, provider, slots, now) {
  if (provider === "forum-spam") return reserveForum(state, now);
  const vt = provider === "vt";
  const cap = vt ? 4 : 12;
  const active = (t) => t > now - 60000;
  // Old timestamps have no slot. Charge them to every window for their
  // remaining lifetime, so upgrading cannot accidentally grant a fresh burst.
  if (state.times) {
    const legacy = state.times.filter(active);
    state.windows = Array.from({ length: vt ? 4 : 1 }, () => [...legacy]);
    delete state.times;
    delete state.last;
  }
  state.windows ??= [];
  const eligible = slots.filter(
    (n) =>
      Number.isInteger(n) &&
      n >= 0 &&
      n < (vt ? 4 : 1) &&
      !(state.auth?.[n] > now),
  );
  if (!eligible.length) return { status: "unauthorized" };
  if (state.until > now) return { status: "limited" };
  // UTC day is separate from the rolling minute. Reserve before sending,
  // including failures, so concurrent requests cannot overbook a key.
  const day = Math.floor(now / 86400000);
  if (vt && (!state.daily || state.daily.day < day)) {
    state.daily = {
      day,
      used: Array.from(
        { length: 4 },
        (_, i) =>
          (state.windows[i] ?? []).filter(
            (t) => Math.floor(t / 86400000) === day,
          ).length,
      ),
    };
  }
  // Store the cursor with the reservations, independently of the day/window.
  // A declined request never advances it. Slot numbers stay stable across gaps.
  const start = vt ? (state.nextSlot ?? 0) : 0;
  for (let offset = 0; offset < (vt ? 4 : 1); offset++) {
    const slot = (start + offset) % 4;
    if (!eligible.includes(slot)) continue;
    if (vt && state.daily.used[slot] >= 500) continue;
    const window = (state.windows[slot] ?? []).filter(active);
    if (window.length >= cap) continue;
    window.push(now);
    if (vt) {
      state.daily.used[slot]++;
      state.nextSlot = (slot + 1) % 4;
    }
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
