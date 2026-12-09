import {
  AlertCircle,
  AlertTriangle,
  CheckCircle2,
  Info,
  X,
} from "lucide-react";

const VARIANT_STYLES = {
  success: {
    container: "border-emerald-200 bg-emerald-50 text-emerald-900",
    icon: CheckCircle2,
    iconColor: "text-emerald-600",
  },
  error: {
    container: "border-red-200 bg-red-50 text-red-900",
    icon: AlertCircle,
    iconColor: "text-red-600",
  },
  warning: {
    container: "border-amber-200 bg-amber-50 text-amber-900",
    icon: AlertTriangle,
    iconColor: "text-amber-600",
  },
  info: {
    container: "border-blue-200 bg-blue-50 text-slate-900",
    icon: Info,
    iconColor: "text-blue-600",
  },
};

export default function AlertBanner({
  variant = "info",
  title,
  message,
  onDismiss,
  className = "",
}) {
  if (!message && !title) return null;

  const style = VARIANT_STYLES[variant] || VARIANT_STYLES.info;
  const Icon = style.icon;

  return (
    <div
      role="alert"
      className={`flex items-start gap-3 rounded-lg border px-4 py-3 text-sm ${style.container} ${className}`}
    >
      <Icon className={`mt-0.5 h-4 w-4 shrink-0 ${style.iconColor}`} />
      <div className="min-w-0 flex-1">
        {title && <p className="font-semibold">{title}</p>}
        {message && <p className={title ? "mt-0.5" : ""}>{message}</p>}
      </div>
      {onDismiss && (
        <button
          type="button"
          onClick={onDismiss}
          className="rounded p-0.5 opacity-70 transition hover:opacity-100"
          aria-label="Dismiss alert"
        >
          <X className="h-4 w-4" />
        </button>
      )}
    </div>
  );
}
