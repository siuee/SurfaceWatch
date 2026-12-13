import { motion, useMotionTemplate, useMotionValue } from "motion/react";
import type { PointerEvent, ReactNode } from "react";
import { cn } from "../../lib/utils";

/** Card whose border and surface light up where the cursor is (spotlight card). */
export function GlowCard({
  children,
  className,
  glow = "rgba(34,211,238,0.18)",
  delay = 0,
  as = "div",
}: {
  children: ReactNode;
  className?: string;
  glow?: string;
  delay?: number;
  as?: "div" | "section" | "article";
}) {
  const mx = useMotionValue(-400);
  const my = useMotionValue(-400);
  const bg = useMotionTemplate`radial-gradient(360px circle at ${mx}px ${my}px, ${glow}, transparent 70%)`;
  const onMove = (e: PointerEvent<HTMLElement>) => {
    const rect = e.currentTarget.getBoundingClientRect();
    mx.set(e.clientX - rect.left);
    my.set(e.clientY - rect.top);
  };
  const Comp = motion[as];
  return (
    <Comp
      onPointerMove={onMove}
      onPointerLeave={() => {
        mx.set(-400);
        my.set(-400);
      }}
      initial={{ opacity: 0, y: 18 }}
      whileInView={{ opacity: 1, y: 0 }}
      viewport={{ once: true, margin: "-40px" }}
      transition={{ duration: 0.55, delay, ease: [0.22, 1, 0.36, 1] }}
      className={cn("group relative overflow-hidden rounded-2xl glass", className)}
    >
      <motion.div className="pointer-events-none absolute inset-0 opacity-0 transition-opacity duration-300 group-hover:opacity-100" style={{ background: bg }} />
      <div className="relative">{children}</div>
    </Comp>
  );
}
