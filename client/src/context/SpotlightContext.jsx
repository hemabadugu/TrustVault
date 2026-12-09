import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useState,
} from "react";

const STORAGE_KEY = "trustvault_flashlight_enabled";
const DESKTOP_MOUSE_QUERY =
  "(min-width: 768px) and (any-hover: hover) and (any-pointer: fine)";
const REDUCED_MOTION_QUERY = "(prefers-reduced-motion: reduce)";

const SpotlightContext = createContext(null);

const readStoredPreference = () => {
  if (typeof window === "undefined") return true;
  try {
    const saved = window.localStorage.getItem(STORAGE_KEY);
    if (saved === "false") return false;
    if (saved === "true") return true;
  } catch {
    // Ignore storage access errors (e.g. restricted private browsing)
  }
  // Default ON on first visit
  return true;
};

const evaluateDeviceSupport = () => {
  if (typeof window === "undefined" || typeof window.matchMedia !== "function") {
    return false;
  }
  const desktopMouse = window.matchMedia(DESKTOP_MOUSE_QUERY).matches;
  const reducedMotion = window.matchMedia(REDUCED_MOTION_QUERY).matches;
  return desktopMouse && !reducedMotion;
};

const addMediaListener = (mediaQueryList, handler) => {
  if (typeof mediaQueryList.addEventListener === "function") {
    mediaQueryList.addEventListener("change", handler);
    return () => mediaQueryList.removeEventListener("change", handler);
  }
  mediaQueryList.addListener(handler);
  return () => mediaQueryList.removeListener(handler);
};

export function SpotlightProvider({ children }) {
  const [enabled, setEnabled] = useState(readStoredPreference);
  const [isSupported, setIsSupported] = useState(evaluateDeviceSupport);
  const [activationOrigin, setActivationOrigin] = useState(null);

  useEffect(() => {
    if (typeof window === "undefined" || typeof window.matchMedia !== "function") {
      return undefined;
    }

    const desktopMouseMql = window.matchMedia(DESKTOP_MOUSE_QUERY);
    const reducedMotionMql = window.matchMedia(REDUCED_MOTION_QUERY);

    const syncSupport = () => {
      setIsSupported(desktopMouseMql.matches && !reducedMotionMql.matches);
    };

    syncSupport();
    const removeDesktop = addMediaListener(desktopMouseMql, syncSupport);
    const removeMotion = addMediaListener(reducedMotionMql, syncSupport);

    return () => {
      removeDesktop();
      removeMotion();
    };
  }, []);

  const toggleFlashlight = useCallback(
    (event) => {
      const next = !enabled;
      const clickX = event?.clientX;
      const clickY = event?.clientY;

      if (
        next &&
        typeof clickX === "number" &&
        typeof clickY === "number" &&
        (clickX > 0 || clickY > 0)
      ) {
        setActivationOrigin({ x: clickX, y: clickY });
      }

      setEnabled(next);
      try {
        window.localStorage.setItem(STORAGE_KEY, String(next));
      } catch {
        // Ignore storage write errors
      }
    },
    [enabled]
  );

  return (
    <SpotlightContext.Provider
      value={{
        enabled,
        isSupported,
        isActive: enabled && isSupported,
        activationOrigin,
        toggleFlashlight,
      }}
    >
      {children}
    </SpotlightContext.Provider>
  );
}

export const useSpotlight = () => {
  const ctx = useContext(SpotlightContext);
  if (!ctx) {
    throw new Error("useSpotlight must be used inside SpotlightProvider");
  }
  return ctx;
};
