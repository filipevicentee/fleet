// CUSTOM: appcatalog
import { CustomAppPlatform } from "./customAppCatalogAPI";

export const PLATFORM_NAMES: Record<CustomAppPlatform, string> = {
  windows: "Windows",
  darwin: "macOS",
};

/** A file's size as people read it: "812 KB", "94.3 MB", "1.2 GB". */
export const formatSize = (bytes: number) => {
  if (bytes < 1024) return `${bytes} B`;
  const units = ["KB", "MB", "GB", "TB"];
  let value = bytes / 1024;
  let unit = 0;
  while (value >= 1024 && unit < units.length - 1) {
    value /= 1024;
    unit += 1;
  }
  return `${
    value >= 100 || unit === 0 ? Math.round(value) : value.toFixed(1)
  } ${units[unit]}`;
};

/** The kind of installer a file name says it is, or "". */
export const kindOfFile = (name: string) => {
  const ext = name.toLowerCase().split(".").pop() ?? "";
  return ["msi", "exe", "msix", "pkg"].includes(ext) ? ext : "";
};
