const idleMs = 5 * 60 * 1000;
const backgroundGraceMs = 60_000;
const activityEvents = ["pointerdown", "keydown", "input", "click"];

const now = () => ({ wall: Date.now(), elapsed: performance.now() });
function elapsedSince(checkpoint) {
  const wall = Date.now() - checkpoint.wall;
  return wall < 0 ? Infinity : Math.max(wall, performance.now() - checkpoint.elapsed);
}

export function createVaultAutoLock(onLock, mayDelayBackgroundLock = () => false) {
  let checkpoint;
  let background;
  let accessDeadline;
  let timer;

  function stop({ keepAccessDeadline = false } = {}) {
    checkpoint = undefined;
    background = undefined;
    if (!keepAccessDeadline) accessDeadline = undefined;
    scheduleDeadline();
  }

  function lock(reason) {
    stop({ keepAccessDeadline: reason !== "expired" });
    onLock(reason);
    return false;
  }

  function check() {
    if (accessDeadline !== undefined && Date.now() >= accessDeadline) return lock("expired");
    if (background && elapsedSince(background) >= backgroundGraceMs) return lock("background");
    if (checkpoint && elapsedSince(checkpoint) >= idleMs) return lock("idle");
    return true;
  }

  function scheduleDeadline() {
    clearTimeout(timer);
    if (!checkpoint && !background && accessDeadline === undefined) return;
    const idleRemaining = checkpoint ? idleMs - elapsedSince(checkpoint) : Infinity;
    const backgroundRemaining = background ? backgroundGraceMs - elapsedSince(background) : Infinity;
    const accessRemaining = accessDeadline === undefined ? Infinity : accessDeadline - Date.now();
    timer = setTimeout(() => {
      if (check()) scheduleDeadline();
    }, Math.max(1, Math.min(idleRemaining, backgroundRemaining, accessRemaining)));
  }

  function start() {
    checkpoint = now();
    scheduleDeadline();
  }

  function setAccessDeadline(until) {
    accessDeadline = until;
    if (!check()) return false;
    scheduleDeadline();
    return true;
  }

  function interacted(event) {
    if (!event.isTrusted || (!checkpoint && !background && accessDeadline === undefined)) return;
    if (check()) {
      if (checkpoint) start();
    } else {
      event.preventDefault();
      event.stopImmediatePropagation();
    }
  }

  for (const type of activityEvents) document.addEventListener(type, interacted, { capture: true });
  document.addEventListener("visibilitychange", () => {
    const touchscreen = navigator.maxTouchPoints > 0 || window.matchMedia("(pointer: coarse)").matches;
    const installedOnTouchDevice = navigator.standalone === true ||
      (window.matchMedia("(display-mode: standalone)").matches && touchscreen);
    if (document.hidden && installedOnTouchDevice) {
      if (mayDelayBackgroundLock()) {
        if (!background) background = now();
        if (check()) scheduleDeadline();
      } else {
        lock("background");
      }
    } else if (check() && background) {
      background = undefined;
      scheduleDeadline();
    }
  });
  window.addEventListener("focus", check);
  return { start, stop, check, setAccessDeadline };
}
