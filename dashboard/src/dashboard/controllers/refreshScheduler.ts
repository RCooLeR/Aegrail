// Each refresh reads all apps. Share one trailing refresh between the event
// stream, the polling timer and tab changes, even during a stream of findings.
export function createRefreshScheduler(refresh: () => void, minimumGapMs: number) {
  // The controller starts the initial load as it subscribes.
  let nextAllowed = Date.now() + minimumGapMs;
  let timer: ReturnType<typeof setTimeout> | undefined;

  function run() {
    timer = undefined;
    nextAllowed = Date.now() + minimumGapMs;
    refresh();
  }

  return {
    request(delayMs = 0) {
      if (timer !== undefined) return;
      const wait = Math.max(delayMs, nextAllowed - Date.now());
      if (wait > 0) {
        timer = setTimeout(run, wait);
      } else {
        run();
      }
    },
    cancel() {
      clearTimeout(timer);
      timer = undefined;
    }
  };
}
