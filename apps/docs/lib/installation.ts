import { project } from "./site";

export async function installationContent() {
  if (project.packagePrivate)
    return {
      message:
        "This CLI is being prepared. Installation instructions will appear after its package is configured and a release is verified.",
      command: null,
    };
  try {
    const response = await fetch(
      `https://registry.npmjs.org/${encodeURIComponent(project.packageName)}/${encodeURIComponent(project.packageVersion)}`,
      {
        signal: AbortSignal.timeout(5000),
        next: { revalidate: 60 },
        redirect: "error",
      },
    );
    if (response.ok) {
      const result = await response.json();
      if (
        result.name === project.packageName &&
        result.version === project.packageVersion
      )
        return {
          message: "Install the verified release:",
          command: `npm install --global ${project.packageName}@${project.packageVersion}\n${project.command} --help`,
        };
    }
  } catch {}
  return {
    message: `Publication of ${project.packageName}@${project.packageVersion} has not been verified. Check the npm package for available releases before installing.`,
    command: null,
  };
}

export const cliHelp = `${project.command} --help\n${project.command} --version`;
