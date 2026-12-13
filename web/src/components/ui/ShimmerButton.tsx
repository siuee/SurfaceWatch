import { motion } from "motion/react";
import type { ButtonHTMLAttributes, ReactNode } from "react";
import { cn } from "../../lib/utils";

/** Primary call-to-action with a rotating gradient border and a shimmer sweep. */
export function ShimmerButton({
  children,
  className,
  disabled,
  ...props
}: ButtonHTMLAttributes<HTMLButtonElement> & { children: ReactNode }) {
  return (
    <motion.button
      whileHover={disabled ? undefined : { scale: 1.03 }}
      whileTap={disabled ? undefined : { scale: 0.97 }}
      disabled={disabled}
      className={cn(
        "group relative inline-flex items-center justify-center overflow-hidden rounded-xl p-px font-semibold text-white",
        "disabled:cursor-not-allowed disabled:opacity-50",
        className,
      )}
      {...(props as object)}
    >
      <span className="absolute inset-[-150%] animate-spin-slow bg-[conic-gradient(from_0deg,#22d3ee,#a855f7,#ec4899,#22d3ee)]" />
      <span className="relative inline-flex h-full w-full items-center justify-center gap-2 rounded-[11px] bg-ink-900 px-6 py-3">
        <span className="pointer-events-none absolute inset-0 animate-shimmer rounded-[11px] bg-[linear-gradient(110deg,transparent_25%,rgba(255,255,255,0.12)_50%,transparent_75%)] bg-[length:200%_100%]" />
        {children}
      </span>
    </motion.button>
  );
}
