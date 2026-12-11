"use client";

import { AskAIButton } from "@vercel/geistdocs/controls";
import { useEffect, useState } from "react";
import { createPortal } from "react-dom";

export function FloatingAskAI() {
  const [mounted, setMounted] = useState(false);
  useEffect(() => setMounted(true), []);

  return mounted
    ? createPortal(
        <AskAIButton
          className="floating-ask-ai"
          size="medium"
          variant="default"
        >
          <span>Ask AI</span>
          <kbd>⌘I</kbd>
        </AskAIButton>,
        document.body,
      )
    : null;
}
