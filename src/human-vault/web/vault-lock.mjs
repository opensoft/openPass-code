
const idleMs = 5 * 60 * 1000;
const activityEvents = ["pointerdown", "keydown", "input", "click"];

export function createVaultAutoLock(onLock) {
  let checkpoint;
  let timer;

  function stop() {
    checkpoint = undefined;
    clearTimeout(timer);
  }

  function check() {
    if (!checkpoint) return true;
    const wall = Date.now() - checkpoint.wall;
    const elapsed = performance.now() - checkpoint.elapsed;
    if (wall >= 0 && Math.max(wall, elapsed) < idleMs) return true;
    stop();
    onLock();
    return false;
  }

  function start() {
    checkpoint = { wall: Date.now(), elapsed: performance.now() };
    clearTimeout(timer);
    timer = setTimeout(checkDeadline, idleMs);
  }

  function checkDeadline() {
    if (!checkpoint || !check()) return;
    const elapsed = Math.max(Date.now() - checkpoint.wall, performance.now() - checkpoint.elapsed);
    timer = setTimeout(checkDeadline, Math.max(1, idleMs - elapsed));
  }

  function interacted(event) {

    if (!event.isTrusted || !checkpoint) return;
    if (check()) start();
    else {
      event.preventDefault();
      event.stopImmediatePropagation();
    }
  }

  for (const type of activityEvents) document.addEventListener(type, interacted, { capture: true });
  document.addEventListener("visibilitychange", check);
  window.addEventListener("focus", check);
  return { start, stop, check };
}
