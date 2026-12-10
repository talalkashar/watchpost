// A window can move to a different-density display without changing its CSS size.
export function observeCanvasSize(box, resize) {
  let density;
  const measure = () => {
    const ratio = Math.min(2, window.devicePixelRatio || 1);
    if (box.clientWidth && box.clientHeight) resize(box.clientWidth, box.clientHeight, ratio);
  };
  function watchDensity() {
    density?.removeEventListener("change", watchDensity);
    density = matchMedia(`(resolution: ${window.devicePixelRatio || 1}dppx)`);
    density.addEventListener("change", watchDensity);
    measure();
  }
  const observer = new ResizeObserver(measure);
  observer.observe(box);
  watchDensity();
  return () => {
    observer.disconnect();
    density.removeEventListener("change", watchDensity);
  };
}
