import { motion, useMotionTemplate, useMotionValue, useSpring } from "motion/react";
import { useEffect, useMemo } from "react";

/** Aurora blobs + masked grid + cursor spotlight + meteors (aceternity-style). */
export function Background() {
  const x = useMotionValue(-1000);
  const y = useMotionValue(-1000);
  const sx = useSpring(x, { stiffness: 120, damping: 20 });
  const sy = useSpring(y, { stiffness: 120, damping: 20 });
  const spotlight = useMotionTemplate`radial-gradient(520px circle at ${sx}px ${sy}px, rgba(34,211,238,0.10), transparent 70%)`;

  useEffect(() => {
    const move = (e: PointerEvent) => {
      x.set(e.clientX);
      y.set(e.clientY);
    };
    window.addEventListener("pointermove", move);
    return () => window.removeEventListener("pointermove", move);
  }, [x, y]);

  const meteors = useMemo(
    () =>
      Array.from({ length: 14 }, (_, i) => ({
        id: i,
        left: `${(i * 137) % 100}%`,
        delay: (i * 1.7) % 9,
        duration: 6 + ((i * 3) % 7),
      })),
    [],
  );

  return (
    <div aria-hidden className="pointer-events-none fixed inset-0 -z-10 overflow-hidden">
      <div className="absolute inset-0 bg-ink-950" />
      <div className="absolute -top-1/3 left-1/2 h-[70vh] w-[90vw] -translate-x-1/2 opacity-60 blur-3xl">
        <div className="absolute inset-0 animate-aurora rounded-full bg-[conic-gradient(from_120deg,rgba(34,211,238,0.35),rgba(168,85,247,0.30),rgba(236,72,153,0.22),rgba(34,211,238,0.35))]" />
      </div>
      <div className="absolute bottom-[-30%] right-[-10%] h-[60vh] w-[60vw] animate-aurora rounded-full bg-violet-600/10 blur-3xl [animation-delay:-6s]" />
      <div className="grid-bg absolute inset-0" />
      <motion.div className="absolute inset-0" style={{ background: spotlight }} />
      {meteors.map((m) => (
        <span
          key={m.id}
          className="absolute top-0 h-px w-24 rotate-[215deg] bg-gradient-to-r from-cyan-300/70 to-transparent opacity-0"
          style={{
            left: m.left,
            animation: `meteor ${m.duration}s linear ${m.delay}s infinite`,
          }}
        />
      ))}
    </div>
  );
}
