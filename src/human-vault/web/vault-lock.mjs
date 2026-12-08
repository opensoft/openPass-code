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
  let timer;

  function stop() {
    checkpoint = undefined;
    background = undefined;
    clearTimeout(timer);
  }

  function lock(reason) {
    stop();
    onLock(reason);
    return false;
  }

  function check() {
    if (background && elapsedSince(background) >= backgroundGraceMs) return lock("background");
    if (checkpoint && elapsedSince(checkpoint) >= idleMs) return lock("idle");
    return true;
  }

  function scheduleDeadline() {
    clearTimeout(timer);
    if (!checkpoint && !background) return;
    const idleRemaining = checkpoint ? idleMs - elapsedSince(checkpoint) : Infinity;
    const backgroundRemaining = background ? backgroundGraceMs - elapsedSince(background) : Infinity;
    timer = setTimeout(() => {
      if (check()) scheduleDeadline();
    }, Math.max(1, Math.min(idleRemaining, backgroundRemaining)));
  }

  function start() {
    checkpoint = now();
    scheduleDeadline();
  }

  function interacted(event) {
    if (!event.isTrusted || (!checkpoint && !background)) return;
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
  return { start, stop, check };
}
