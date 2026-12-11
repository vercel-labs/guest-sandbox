import { createMdxComponents } from "@vercel/geistdocs/mdx";
import type { MDXComponents } from "mdx/types";
import {
  ReferenceList,
  TerminalPreview,
  TrustBoundaryDiagram,
} from "../docs-visuals";
import { CliHelp, InstallInstructions, ProjectIntro } from "../project-content";

export const getMDXComponents = (components?: MDXComponents): MDXComponents =>
  createMdxComponents({
    CliHelp,
    InstallInstructions,
    ProjectIntro,
    ReferenceList,
    TerminalPreview,
    TrustBoundaryDiagram,
    ...components,
  });
