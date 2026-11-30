// CUSTOM: addhosts. The Add hosts dialog's Windows command, turned into ours: built with
// our own fleetctl, with our tray app inside, and therefore with agent updates off
// (Fleet's agent would otherwise replace the tray app with Fleet's own).
//
// Not changed: macOS (our Mac tray app is not built yet), Linux, servers (no tray app)
// and the Advanced tab. They keep Fleet's standard command.
import React from "react";

/**
 * Paths on the machine that builds installers: the fleet folder in the admin PC's WSL.
 * Change them here when that machine or the server's certificate changes.
 */
export const BUILD_MACHINE = {
  fleetctl: "./build/fleetctl",
  windowsTrayApp: "build/custom/fleet-desktop.exe",
  serverCertificate: "/mnt/c/Users/admin/fleet-deployment/rootCA.pem",
  windowsOutfile: "/mnt/c/Users/admin/Downloads/fleet-custom.msi",
};

const TRAY_APP_FLAG = "--fleet-desktop ";

const isCustomInstaller = (packageType: string, fleetCommand: string) =>
  packageType === "msi" &&
  fleetCommand.startsWith("fleetctl package") &&
  fleetCommand.includes(TRAY_APP_FLAG);

/** fleetCommand is the command Fleet's dialog would show. */
export const customInstallerCommand = (
  packageType: string,
  fleetCommand: string
): string => {
  if (!isCustomInstaller(packageType, fleetCommand)) return fleetCommand;
  const {
    fleetctl,
    windowsTrayApp,
    serverCertificate,
    windowsOutfile,
  } = BUILD_MACHINE;
  return `${fleetCommand
    .replace(
      /^fleetctl package/,
      `CUSTOM_FLEET_DESKTOP=${windowsTrayApp} ${fleetctl} package`
    )
    .replace(
      TRAY_APP_FLAG,
      `${TRAY_APP_FLAG}--disable-updates `
    )} --fleet-certificate=${serverCertificate} --outfile ${windowsOutfile}`;
};

/** fleetHelp is the help text Fleet's dialog would show under the command. */
export const customInstallerHelp = (
  packageType: string,
  fleetCommand: string,
  fleetHelp: React.ReactNode
): React.ReactNode =>
  isCustomInstaller(packageType, fleetCommand) ? (
    <>
      Run this in the Linux (WSL) terminal on the admin PC, from the fleet
      folder, with Docker running. It builds the agent with our tray app; that
      agent does not update itself. The installer is saved as{" "}
      <code>{BUILD_MACHINE.windowsOutfile}</code>.
    </>
  ) : (
    fleetHelp
  );
