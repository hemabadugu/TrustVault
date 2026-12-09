import { useEffect, useRef } from "react";

const DEFAULT_EASE = 0.2;
const SETTLE_THRESHOLD_PX = 0.25;
const DESKTOP_MOUSE_QUERY =
  "(min-width: 768px) and (any-hover: hover) and (any-pointer: fine)";
const REDUCED_MOTION_QUERY = "(prefers-reduced-motion: reduce)";

const addMediaListener = (mediaQueryList, handler) => {
  if (typeof mediaQueryList.addEventListener === "function") {
    mediaQueryList.addEventListener("change", handler);
    return () => mediaQueryList.removeEventListener("change", handler);
  }
  mediaQueryList.addListener(handler);
  return () => mediaQueryList.removeListener(handler);
};

/**
 * Global non-intrusive flashlight reveal overlay.
 * Renders a nearly opaque black screen with a soft transparent spotlight
 * centered on --spotlight-x and --spotlight-y, interpolated smoothly via
 * requestAnimationFrame without triggering React re-renders.
 * When `enabled` is false, renders nothing and cleans up all listeners/frames.
 */
export default function CursorSpotlight({
  enabled = true,
  initialOrigin = null,
  ease = DEFAULT_EASE,
  className = "",
}) {
  const overlayRef = useRef(null);

  useEffect(() => {
    if (!enabled) {
      return undefined;
    }

    const overlay = overlayRef.current;
    if (!overlay || typeof window === "undefined") {
      return undefined;
    }

    const desktopMouseMql = window.matchMedia(DESKTOP_MOUSE_QUERY);
    const reducedMotionMql = window.matchMedia(REDUCED_MOTION_QUERY);

    let rafId = null;
    let isListening = false;

    const initialX =
      typeof initialOrigin?.x === "number"
        ? initialOrigin.x
        : window.innerWidth / 2;
    const initialY =
      typeof initialOrigin?.y === "number"
        ? initialOrigin.y
        : window.innerHeight / 2;
    const target = { x: initialX, y: initialY };
    const current = { x: initialX, y: initialY };

    const updateCssPosition = (x, y) => {
      overlay.style.setProperty("--spotlight-x", `${x.toFixed(1)}px`);
      overlay.style.setProperty("--spotlight-y", `${y.toFixed(1)}px`);
    };

    const stopAnimation = () => {
      if (rafId !== null) {
        window.cancelAnimationFrame(rafId);
        rafId = null;
      }
    };

    const tick = () => {
      const dx = target.x - current.x;
      const dy = target.y - current.y;

      if (
        Math.abs(dx) <= SETTLE_THRESHOLD_PX &&
        Math.abs(dy) <= SETTLE_THRESHOLD_PX
      ) {
        current.x = target.x;
        current.y = target.y;
        updateCssPosition(current.x, current.y);
        rafId = null;
        return;
      }

      current.x += dx * ease;
      current.y += dy * ease;
      updateCssPosition(current.x, current.y);
      rafId = window.requestAnimationFrame(tick);
    };

    const handlePointerMove = (event) => {
      if (event.pointerType && event.pointerType !== "mouse") {
        return;
      }

      target.x = event.clientX;
      target.y = event.clientY;
      overlay.setAttribute("data-active", "true");

      if (rafId === null) {
        rafId = window.requestAnimationFrame(tick);
      }
    };

    const attachPointerListeners = () => {
      if (isListening) return;
      updateCssPosition(current.x, current.y);
      overlay.setAttribute("data-active", "true");
      window.addEventListener("pointermove", handlePointerMove, {
        passive: true,
      });
      window.addEventListener("blur", stopAnimation, { passive: true });
      isListening = true;
    };

    const detachPointerListeners = () => {
      if (!isListening) return;
      window.removeEventListener("pointermove", handlePointerMove);
      window.removeEventListener("blur", stopAnimation);
      overlay.removeAttribute("data-active");
      stopAnimation();
      isListening = false;
    };

    const syncCapabilityState = () => {
      const canRun = desktopMouseMql.matches && !reducedMotionMql.matches;
      if (canRun) {
        attachPointerListeners();
      } else {
        detachPointerListeners();
      }
    };

    syncCapabilityState();

    const removeDesktopListener = addMediaListener(
      desktopMouseMql,
      syncCapabilityState
    );
    const removeMotionListener = addMediaListener(
      reducedMotionMql,
      syncCapabilityState
    );

    return () => {
      removeDesktopListener();
      removeMotionListener();
      detachPointerListeners();
      stopAnimation();
    };
  }, [enabled, ease, initialOrigin]);

  if (!enabled) {
    return null;
  }

  return (
    <div
      ref={overlayRef}
      aria-hidden="true"
      className={`cursor-spotlight ${className}`.trim()}
    />
  );
}
