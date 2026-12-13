import { motion } from "motion/react";

/** Words blur-fade in one after another. */
export function TextGenerate({
  text,
  className,
  wordClassName,
  delay = 0,
}: {
  text: string;
  className?: string;
  /** Applied to every word. Use this for gradient text: background-clip does not
   * reach children that animate a CSS filter, so the gradient must be per word. */
  wordClassName?: string;
  delay?: number;
}) {
  const words = text.split(" ");
  return (
    <span className={className}>
      {words.map((word, i) => (
        <motion.span
          key={`${word}-${i}`}
          initial={{ opacity: 0, filter: "blur(8px)", y: 6 }}
          animate={{ opacity: 1, filter: "blur(0px)", y: 0 }}
          transition={{ duration: 0.5, delay: delay + i * 0.06 }}
          className={`inline-block ${wordClassName ?? ""}`}
        >
          {word}&nbsp;
        </motion.span>
      ))}
    </span>
  );
}
