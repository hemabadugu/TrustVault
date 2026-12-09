import { Flashlight, FlashlightOff } from "lucide-react";
import { useSpotlight } from "../context/SpotlightContext";

/**
 * Accessible header flashlight toggle that stays pinned above the spotlight
 * overlay (z-70 > z-60) so users can always see and control it on desktop.
 * Automatically hides on touch-only devices, small screens, and reduced motion.
 */
export default function FlashlightToggle() {
  const { enabled, isSupported, toggleFlashlight } = useSpotlight();

  if (!isSupported) {
    return null;
  }

  const label = enabled ? "Flashlight ON" : "Flashlight OFF";
  const tooltip = enabled
    ? "Flashlight is ON — click to reveal full interface"
    : "Flashlight is OFF — click to enable flashlight mode";

  return (
    <div className="fixed top-3.5 right-4 z-[70] sm:right-6">
      <button
        type="button"
        onClick={toggleFlashlight}
        aria-pressed={enabled}
        aria-label={tooltip}
        title={tooltip}
        className={`inline-flex h-9 items-center gap-2 rounded-full border px-3.5 text-xs font-semibold tracking-wide transition focus:outline-none focus:ring-2 ${
          enabled
            ? "border-[#C1123F] bg-[#141414] text-[#F9FAFB] shadow-[0_0_16px_rgba(193,18,63,0.32)] hover:bg-[#1f1216] focus:ring-[#C1123F]/40"
            : "border-[#353535] bg-[#101010] text-[#D1D5DB] shadow-[0_6px_18px_rgba(0,0,0,0.6)] hover:border-[#4B5563] hover:bg-[#252525] focus:ring-[#D1D5DB]/25"
        }`}
      >
        {enabled ? (
          <Flashlight className="h-3.5 w-3.5 text-[#FB7185]" />
        ) : (
          <FlashlightOff className="h-3.5 w-3.5 text-[#9CA3AF]" />
        )}
        <span>{label}</span>
        <span
          className={`h-1.5 w-1.5 rounded-full ${
            enabled ? "bg-[#C1123F]" : "bg-[#52525B]"
          }`}
        />
      </button>
    </div>
  );
}
