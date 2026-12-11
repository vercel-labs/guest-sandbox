import { cliHelp, installationContent } from "@/lib/installation";
import { project } from "@/lib/site";

export function ProjectIntro() {
  return <p>{project.description}</p>;
}

export async function InstallInstructions() {
  const content = await installationContent();
  return (
    <>
      <p>{content.message}</p>
      {content.command && (
        <pre>
          <code>{content.command}</code>
        </pre>
      )}
    </>
  );
}

export function CliHelp() {
  return (
    <pre>
      <code>{cliHelp}</code>
    </pre>
  );
}
