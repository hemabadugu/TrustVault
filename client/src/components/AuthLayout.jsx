import { useEffect, useRef, useState } from "react";
import { Outlet } from "react-router-dom";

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
 * Persistent layout wrapper for /login and /register.
 * Keeps the full-screen background video mounted across auth route transitions
 * so Repeater-Animation.mp4 is never re-downloaded or reset when switching
 * between Sign In and Create Account.
 */
export default function AuthLayout() {
  const videoRef = useRef(null);
  const [videoFailed, setVideoFailed] = useState(false);
  const [reducedMotion, setReducedMotion] = useState(() => {
    if (
      typeof window === "undefined" ||
      typeof window.matchMedia !== "function"
    ) {
      return false;
    }
    return window.matchMedia(REDUCED_MOTION_QUERY).matches;
  });

  useEffect(() => {
    if (
      typeof window === "undefined" ||
      typeof window.matchMedia !== "function"
    ) {
      return undefined;
    }

    const mql = window.matchMedia(REDUCED_MOTION_QUERY);
    setReducedMotion(mql.matches);
    return addMediaListener(mql, (event) => setReducedMotion(event.matches));
  }, []);

  const showVideo = !reducedMotion && !videoFailed;

  useEffect(() => {
    if (!showVideo || !videoRef.current) return;
    const playPromise = videoRef.current.play();
    if (playPromise && typeof playPromise.catch === "function") {
      playPromise.catch(() => {
        // Ignore browser autoplay restrictions cleanly while keeping visual layer intact
      });
    }
  }, [showVideo]);

  return (
    <div className="relative min-h-[100dvh] w-full overflow-x-hidden bg-[#050505]">
      {/* Fixed full-viewport animated video layer + graceful dark static fallback */}
      <div
        aria-hidden="true"
        className="pointer-events-none fixed inset-0 z-0 overflow-hidden select-none auth-fallback-bg"
      >
        {showVideo && (
          <video
            ref={videoRef}
            autoPlay
            muted
            loop
            playsInline
            preload="auto"
            onError={() => setVideoFailed(true)}
            className="h-full w-full object-cover object-center"
          >
            <source src="/Repeater-Animation.mp4" type="video/mp4" />
          </video>
        )}

        {/* Semi-transparent dark & deep-maroon vignette for card contrast */}
        <div className="auth-video-scrim absolute inset-0" />
      </div>

      {/* Centered auth content layer */}
      <div className="relative z-10 flex min-h-[100dvh] w-full flex-col justify-center px-4 py-10">
        <Outlet />
      </div>
    </div>
  );
}
